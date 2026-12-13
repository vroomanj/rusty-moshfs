//! The client cache: a persistent local copy of what this client has seen of
//! the remote tree, and the queue of local changes not yet on the server.
//!
//! Layout under ~/.cache/moshfs/<id>/, where <id> identifies host and export:
//!
//!   cache.db    SQLite: one row per known path (attributes, whether the
//!               directory listing is complete, which object holds the
//!               file's content), the upload queue, and object sizes
//!   objects/    cached file contents, one file per object id
//!   recovered/  local versions that could not be uploaded
//!   lock        held while mounted, so two mounts can't share a cache
//!
//! Paths are byte strings relative to the export root ("" is the root).
//! A file's content object is immutable once an upload of it is queued
//! ("frozen"); later writes go to a copy, so uploads never see a file change
//! underneath them.

use crate::proto::{self, Attr, Kind, Patch, Request, Version};
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::cell::{Cell, RefCell};
use foldhash::{HashMap, HashMapExt, HashSet};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

/// What the cache knows about one path.
#[derive(Clone, Debug)]
pub struct Node {
    /// A permanent id for this item, kept across renames, so a queued
    /// change's result finds its item wherever it has moved since. 0 when
    /// creating a node: `put` assigns one.
    pub nid: u64,
    /// Last known attributes: the server's, plus any local changes.
    pub attr: Attr,
    /// The server version that the cached content (and any local changes)
    /// started from. An upload only replaces the server's file if it is
    /// still at this version; otherwise that's a conflict.
    pub version: Option<Version>,
    /// When the server last confirmed `attr` (Unix milliseconds).
    pub fetched_at: i64,
    /// Directories: every child is in the cache, so a missing name doesn't
    /// exist (as of `fetched_at`).
    pub listing: bool,
    /// The object holding this file's content, if cached.
    pub object: Option<u64>,
    /// The content was changed locally and not all of it is uploaded yet.
    pub dirty: bool,
}

/// A queued change. Paths are as they were when the change was made (the
/// server's namespace catches up by applying changes in order); `node` and
/// `other` are the cached items concerned (0 for none), whose results are
/// recorded on them wherever they are by then.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum Op {
    /// Upload `object` as the new content of `path`.
    Store { path: Vec<u8>, object: u64, node: u64 },
    /// Any other change. `node` is the item it creates or acts on; for a
    /// rename or link, `other` is the item at the destination (if any) or
    /// the link's source.
    Request { request: Request, node: u64, other: u64 },
}

impl Op {
    /// The paths whose state this change depends on or alters.
    pub fn paths(&self) -> Vec<Vec<u8>> {
        match self {
            Op::Store { path, .. } => vec![path.clone()],
            Op::Request { request: r, .. } => match r {
                Request::Rename { from, to, .. } | Request::Link { from, to } => vec![from.clone(), to.clone()],
                Request::SetAttr { path, .. }
                | Request::Mkdir { path, .. }
                | Request::Mknod { path, .. }
                | Request::Unlink { path, .. }
                | Request::Rmdir { path }
                | Request::Symlink { path, .. }
                | Request::CreateFile { path, .. } => vec![path.clone()],
                _ => vec![],
            },
        }
    }

    /// `paths`, borrowed rather than copied.
    pub fn path_slices(&self) -> Vec<&[u8]> {
        match self {
            Op::Store { path, .. } => vec![path],
            Op::Request { request: r, .. } => match r {
                Request::Rename { from, to, .. } | Request::Link { from, to } => vec![from, to],
                Request::SetAttr { path, .. }
                | Request::Mkdir { path, .. }
                | Request::Mknod { path, .. }
                | Request::Unlink { path, .. }
                | Request::Rmdir { path }
                | Request::Symlink { path, .. }
                | Request::CreateFile { path, .. } => vec![path],
                _ => vec![],
            },
        }
    }

    pub fn object(&self) -> Option<u64> {
        match self {
            Op::Store { object, .. } => Some(*object),
            Op::Request { .. } => None,
        }
    }

    /// For log messages, e.g. "upload of notes/todo.txt".
    pub fn describe(&self) -> String {
        let show = |p: &[u8]| String::from_utf8_lossy(p).into_owned();
        match self {
            Op::Store { path, .. } => format!("upload of {}", show(path)),
            Op::Request { request: r, .. } => match r {
                Request::Rename { from, to, .. } => format!("rename of {} to {}", show(from), show(to)),
                Request::Link { from, to } => format!("link of {} to {}", show(from), show(to)),
                other => match self.paths().first() {
                    Some(p) => format!("{} of {}", request_name(other), show(p)),
                    None => request_name(other).to_string(),
                },
            },
        }
    }
}

fn request_name(r: &Request) -> &'static str {
    match r {
        Request::SetAttr { .. } => "attribute change",
        Request::Mkdir { .. } => "mkdir",
        Request::Mknod { .. } => "mknod",
        Request::Unlink { .. } => "delete",
        Request::Rmdir { .. } => "rmdir",
        Request::Symlink { .. } => "symlink",
        Request::CreateFile { .. } => "create",
        _ => "change",
    }
}

/// Run SQL through the connection's statement cache: preparing a statement
/// (parsing its SQL) costs more than running it, and these run constantly.
trait CachedSql {
    fn run<P: rusqlite::Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize>;
    fn row<T, P: rusqlite::Params, F: FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>>(
        &self,
        sql: &str,
        params: P,
        f: F,
    ) -> rusqlite::Result<T>;
}

impl CachedSql for Connection {
    fn run<P: rusqlite::Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize> {
        self.prepare_cached(sql)?.execute(params)
    }

    fn row<T, P: rusqlite::Params, F: FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>>(
        &self,
        sql: &str,
        params: P,
        f: F,
    ) -> rusqlite::Result<T> {
        self.prepare_cached(sql)?.query_row(params, f)
    }
}

/// Files are fetched in pieces of this size, as they are read.
pub const BLOCK: u64 = 256 << 10;

/// Which BLOCK-sized pieces of a file are present.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blocks {
    bits: Vec<u8>,
    count: u64,
}

impl Blocks {
    /// None present, for a file of `size` bytes.
    pub fn none(size: u64) -> Self {
        let count = size.div_ceil(BLOCK);
        Blocks { bits: vec![0; count.div_ceil(8) as usize], count }
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn has(&self, i: u64) -> bool {
        i >= self.count || self.bits[(i / 8) as usize] & (1 << (i % 8)) != 0
    }

    pub fn set(&mut self, i: u64) {
        if i < self.count {
            self.bits[(i / 8) as usize] |= 1 << (i % 8);
        }
    }

    pub fn all(&self) -> bool {
        (0..self.count).all(|i| self.has(i))
    }

    pub fn present(&self) -> u64 {
        (0..self.count).filter(|&i| self.has(i)).count() as u64
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = self.count.to_le_bytes().to_vec();
        out.extend_from_slice(&self.bits);
        out
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        let count = u64::from_le_bytes(raw.get(..8)?.try_into().ok()?);
        let bits = raw[8..].to_vec();
        (bits.len() as u64 == count.div_ceil(8)).then_some(Blocks { bits, count })
    }
}

/// Bumped whenever the database layout changes.
const SCHEMA: i64 = 3;

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// A row of the nodes table: (path, node); None if unreadable.
fn node_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Option<(Vec<u8>, Node)>> {
    let attr: Vec<u8> = row.get(2)?;
    let version: Option<Vec<u8>> = row.get(3)?;
    let Ok(attr) = proto::decode(&attr) else { return Ok(None) };
    Ok(Some((
        row.get(0)?,
        Node {
            nid: row.get::<_, i64>(1)? as u64,
            attr,
            version: version.and_then(|v| proto::decode(&v).ok()),
            fetched_at: row.get(4)?,
            listing: row.get(5)?,
            object: row.get::<_, Option<i64>>(6)?.map(|o| o as u64),
            dirty: row.get(7)?,
        },
    )))
}

/// "a/b/c" -> "a/b", "a" -> "", "" -> None.
fn parent_of(path: &[u8]) -> Option<Vec<u8>> {
    if path.is_empty() {
        return None;
    }
    Some(match path.iter().rposition(|&b| b == b'/') {
        Some(i) => path[..i].to_vec(),
        None => Vec::new(),
    })
}

/// A file linked before it reached the server has no server inode number
/// yet: its names share this stand-in (the high bit and a node id) until
/// the server's answer replaces it. Server inode numbers don't use the
/// high bit.
pub const LOCAL_INO: u64 = 1 << 63;

/// Changes are written to disk this long after the first one, together
/// (sooner when someone waits for them: fsync, sync, unmount).
const SAVE_DELAY: Duration = Duration::from_millis(5);

/// Everything the cache knows, in memory. File operations work on this
/// alone; a background thread saves changes to the database (see `Saver`).
/// (Hash maps use foldhash, seeded per process: much faster than the
/// standard SipHash for paths, and still not predictable from outside.)
#[derive(Default)]
struct Mem {
    nodes: HashMap<Vec<u8>, Node>,
    /// nid -> path.
    by_nid: HashMap<u64, Vec<u8>>,
    /// Directory path -> names under it that are cached, or have cached
    /// items below them (so every cached item can be reached from every
    /// directory above it, cached or not: `subtree` walks this).
    children: HashMap<Vec<u8>, BTreeSet<Vec<u8>>>,
    /// Server inode -> nids (the names of a hard-linked file).
    by_ino: HashMap<u64, HashSet<u64>>,
    /// Object -> nids of the nodes whose content it holds.
    by_object: HashMap<u64, HashSet<u64>>,
    objects: HashMap<u64, Object>,
    queue: BTreeMap<u64, Queued>,
    /// Objects referenced by queued uploads, with counts: immutable.
    frozen: HashMap<u64, usize>,
    /// Objects open by the FUSE layer, with counts; never evicted.
    open: HashMap<u64, usize>,
    /// The last ids handed out. Never reused: a queued change may still
    /// name a deleted node.
    last_nid: u64,
    last_object: u64,
    last_op: u64,
    /// What changed since the last save.
    unsaved: Unsaved,
}

#[derive(Clone)]
struct Object {
    size: u64,
    used_at: i64,
    /// Which pieces are present; None if all of them.
    blocks: Option<Blocks>,
}

#[derive(Clone)]
struct Queued {
    op: Op,
    patch: Option<Patch>,
}

#[derive(Default)]
struct Unsaved {
    nodes: HashSet<Vec<u8>>,
    objects: HashSet<u64>,
    queue: HashSet<u64>,
    counters: bool,
}

/// The current state of everything changed since the last save (None:
/// deleted), taken under the lock and written outside it.
struct Snapshot {
    nodes: Vec<(Vec<u8>, Option<Node>)>,
    objects: Vec<(u64, Option<Object>)>,
    queue: Vec<(u64, Option<Queued>)>,
    counters: Option<(u64, u64, u64)>,
}

fn join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    if dir.is_empty() {
        return name.to_vec();
    }
    let mut p = Vec::with_capacity(dir.len() + 1 + name.len());
    p.extend_from_slice(dir);
    p.push(b'/');
    p.extend_from_slice(name);
    p
}

/// "a/b" -> "a", "a" -> "" (the root), "" -> None.
fn parent_slice(path: &[u8]) -> Option<&[u8]> {
    if path.is_empty() {
        return None;
    }
    Some(path.iter().rposition(|&b| b == b'/').map_or(&b""[..], |i| &path[..i]))
}

fn name_of(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/') {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

impl Mem {
    /// Add a node at a free path, with a nid no other node has.
    fn insert(&mut self, path: Vec<u8>, node: Node) {
        self.link(&path);
        if node.attr.ino != 0 {
            self.by_ino.entry(node.attr.ino).or_default().insert(node.nid);
        }
        if let Some(object) = node.object {
            self.by_object.entry(object).or_default().insert(node.nid);
        }
        self.by_nid.insert(node.nid, path.clone());
        self.note_unsaved(&path);
        self.nodes.insert(path, node);
    }

    /// `path` changed since the last save (copied only the first time).
    fn note_unsaved(&mut self, path: &[u8]) {
        if !self.unsaved.nodes.contains(path) {
            self.unsaved.nodes.insert(path.to_vec());
        }
    }

    /// Record `path` under its parent, and the parent under its own, up to
    /// the first directory that was already linked.
    fn link(&mut self, path: &[u8]) {
        let mut p = path;
        while let Some(parent) = parent_slice(p) {
            let name = name_of(p);
            let parent_was_linked = match self.children.get_mut(parent) {
                Some(names) if !names.is_empty() => {
                    if !names.contains(name) {
                        names.insert(name.to_vec());
                    }
                    true
                }
                _ => {
                    self.children.entry(parent.to_vec()).or_default().insert(name.to_vec());
                    false
                }
            };
            if parent_was_linked {
                break;
            }
            p = parent;
        }
    }

    /// Undo `link` for `path` (which no longer has a node) as far up as
    /// nothing else needs it.
    fn unlink(&mut self, path: &[u8]) {
        let mut p = path;
        loop {
            if self.nodes.contains_key(p) || self.children.get(p).is_some_and(|n| !n.is_empty()) {
                return; // still a node, or still has items below
            }
            self.children.remove(p);
            let Some(parent) = parent_slice(p) else { return };
            if let Some(names) = self.children.get_mut(parent) {
                names.remove(name_of(p));
            }
            p = parent;
        }
    }

    fn remove(&mut self, path: &[u8]) -> Option<Node> {
        let node = self.nodes.remove(path)?;
        self.unlink(path);
        if let Some(nids) = self.by_ino.get_mut(&node.attr.ino) {
            nids.remove(&node.nid);
            if nids.is_empty() {
                self.by_ino.remove(&node.attr.ino);
            }
        }
        if let Some(object) = node.object {
            self.unlink_object_ref(object, node.nid);
        }
        if self.by_nid.get(&node.nid).is_some_and(|p| p == path) {
            self.by_nid.remove(&node.nid);
        }
        self.note_unsaved(path);
        Some(node)
    }

    fn unlink_object_ref(&mut self, object: u64, nid: u64) {
        if let Some(nids) = self.by_object.get_mut(&object) {
            nids.remove(&nid);
            if nids.is_empty() {
                self.by_object.remove(&object);
            }
        }
    }

    /// The paths of `path` and everything below it that are cached.
    fn subtree(&self, path: &[u8]) -> Vec<Vec<u8>> {
        let mut found = Vec::new();
        let mut todo = vec![path.to_vec()];
        while let Some(p) = todo.pop() {
            if let Some(names) = self.children.get(&p) {
                todo.extend(names.iter().map(|name| join(&p, name)));
            }
            if self.nodes.contains_key(&p) {
                found.push(p);
            }
        }
        found
    }

    fn put(&mut self, path: &[u8], mut node: Node, unlink: &mut Vec<u64>) -> u64 {
        if node.nid == 0 {
            self.last_nid += 1;
            node.nid = self.last_nid;
            self.unsaved.counters = true;
        }
        let nid = node.nid;
        // The same node moving here from elsewhere: it isn't there any more.
        if let Some(other) = self.by_nid.get(&nid).filter(|p| p.as_slice() != path).cloned() {
            self.remove(&other);
        }
        // Whatever was here is replaced.
        let old_object = self.remove(path).and_then(|n| n.object);
        let new_object = node.object;
        self.insert(path.to_vec(), node);
        if let Some(old) = old_object.filter(|&o| Some(o) != new_object) {
            self.release_object(old, unlink);
        }
        nid
    }

    /// Change a node where it is; returns false if it isn't cached.
    fn update(&mut self, path: &[u8], f: impl FnOnce(&mut Node), unlink: &mut Vec<u64>) -> bool {
        let Some(node) = self.nodes.get_mut(path) else { return false };
        let (nid, ino, object) = (node.nid, node.attr.ino, node.object);
        f(node);
        node.nid = nid; // permanent
        let (new_ino, new_object) = (node.attr.ino, node.object);
        if new_ino != ino {
            if let Some(nids) = self.by_ino.get_mut(&ino) {
                nids.remove(&nid);
                if nids.is_empty() {
                    self.by_ino.remove(&ino);
                }
            }
            if new_ino != 0 {
                self.by_ino.entry(new_ino).or_default().insert(nid);
            }
        }
        if new_object != object {
            if let Some(new) = new_object {
                self.by_object.entry(new).or_default().insert(nid);
            }
            if let Some(old) = object {
                self.unlink_object_ref(old, nid);
                self.release_object(old, unlink);
            }
        }
        self.note_unsaved(path);
        true
    }

    /// Delete an object if nothing refers to it any more; its file is
    /// added to `unlink`, for deleting once the lock is released.
    fn release_object(&mut self, id: u64, unlink: &mut Vec<u64>) {
        if self.frozen.contains_key(&id) || self.open.contains_key(&id) || self.by_object.contains_key(&id) {
            return;
        }
        if self.objects.remove(&id).is_some() {
            self.unsaved.objects.insert(id);
            unlink.push(id);
        }
    }

    fn take_snapshot(&mut self) -> Snapshot {
        let unsaved = std::mem::take(&mut self.unsaved);
        Snapshot {
            nodes: unsaved.nodes.into_iter().map(|p| { let n = self.nodes.get(&p).cloned(); (p, n) }).collect(),
            objects: unsaved.objects.into_iter().map(|id| (id, self.objects.get(&id).cloned())).collect(),
            queue: unsaved.queue.into_iter().map(|id| (id, self.queue.get(&id).cloned())).collect(),
            counters: unsaved.counters.then_some((self.last_nid, self.last_object, self.last_op)),
        }
    }

    /// A save failed: what it held is still unsaved.
    fn restore_unsaved(&mut self, s: &Snapshot) {
        self.unsaved.nodes.extend(s.nodes.iter().map(|(p, _)| p.clone()));
        self.unsaved.objects.extend(s.objects.iter().map(|(id, _)| *id));
        self.unsaved.queue.extend(s.queue.iter().map(|(id, _)| *id));
        self.unsaved.counters |= s.counters.is_some();
    }
}

pub struct Cache {
    shared: Arc<Shared>,
    objects: PathBuf,
    pub recovered: PathBuf,
    limit: u64,
    saver: Mutex<Option<std::thread::JoinHandle<()>>>,
    _lock: File,
}

struct Shared {
    mem: Mutex<Mem>,
    /// Set by the first change since the saver last looked (see `changed`).
    flagged: std::sync::atomic::AtomicBool,
    save: Mutex<SaveState>,
    saved: Condvar,
}

#[derive(Default)]
struct SaveState {
    /// Something changed since the saver last looked.
    changed: bool,
    /// Saves asked for (by `flush`), and the last one done.
    requested: u64,
    done: u64,
    /// Whether the last save worked.
    ok: bool,
    stop: bool,
}

/// The cache open in this process, so it can be saved before exiting
/// without unwinding (`save_before_exit`).
static OPEN: Mutex<Option<std::sync::Weak<Shared>>> = Mutex::new(None);

/// Write what the open cache hasn't saved yet; for exiting the process
/// without dropping it (std::process::exit).
pub fn save_before_exit() {
    let shared = OPEN.lock().unwrap().as_ref().and_then(|w| w.upgrade());
    if let Some(shared) = shared {
        shared.flush();
    }
}

impl Shared {
    /// Wake the saver: something changed.
    fn changed(&self) {
        // Once flagged, later changes needn't take the lock: the saver
        // clears the flag before it looks, so it will see them.
        if self.flagged.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let mut s = self.save.lock().unwrap();
        if !s.changed {
            s.changed = true;
            self.saved.notify_all();
        }
    }

    /// Save everything changed so far, and wait for it. False if the
    /// database write failed.
    fn flush(&self) -> bool {
        let mut s = self.save.lock().unwrap();
        if s.stop {
            return s.ok;
        }
        s.requested += 1;
        let ticket = s.requested;
        self.saved.notify_all();
        while s.done < ticket && !s.stop {
            s = self.saved.wait(s).unwrap();
        }
        s.ok
    }
}

/// The saver thread: writes changes to the database, a few milliseconds'
/// worth at a time, each save one transaction holding the state as of one
/// moment (so a crash leaves a consistent cache, just slightly behind).
fn saver(shared: Arc<Shared>, db: Connection) {
    loop {
        let (ticket, stop) = {
            let mut s = shared.save.lock().unwrap();
            while !s.changed && s.requested == s.done && !s.stop {
                s = shared.saved.wait(s).unwrap();
            }
            if s.requested == s.done && !s.stop {
                // Let more changes gather, unless someone is waiting.
                s = shared.saved.wait_timeout_while(s, SAVE_DELAY, |s| s.requested == s.done && !s.stop).unwrap().0;
            }
            s.changed = false;
            shared.flagged.store(false, std::sync::atomic::Ordering::SeqCst);
            (s.requested, s.stop)
        };
        let ok = save(&shared, &db);
        {
            let mut s = shared.save.lock().unwrap();
            s.done = s.done.max(ticket);
            s.ok = ok;
            shared.saved.notify_all();
        }
        if stop {
            if ok {
                let _ = db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)");
            }
            return;
        }
        if !ok {
            // Disk full or similar: don't spin; it stays unsaved meanwhile.
            std::thread::sleep(Duration::from_secs(1));
            shared.changed();
        }
    }
}

/// Write what changed since the last save, in one transaction.
fn save(shared: &Shared, db: &Connection) -> bool {
    let snap = shared.mem.lock().unwrap().take_snapshot();
    if snap.nodes.is_empty() && snap.objects.is_empty() && snap.queue.is_empty() && snap.counters.is_none() {
        return true;
    }
    let result = (|| -> rusqlite::Result<()> {
        db.run("BEGIN", [])?;
        // Deletions first: a node moved since keeps its nid (unique).
        for (path, node) in &snap.nodes {
            if node.is_none() {
                db.run("DELETE FROM nodes WHERE path = ?1", [path])?;
            }
        }
        for (path, node) in &snap.nodes {
            let Some(node) = node else { continue };
            db.run(
                "INSERT OR REPLACE INTO nodes (path, parent, nid, ino, attr, version, fetched_at, listing, object, dirty)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    path,
                    parent_of(path),
                    node.nid as i64,
                    node.attr.ino as i64,
                    proto::encode(&node.attr),
                    node.version.map(|v| proto::encode(&v)),
                    node.fetched_at,
                    node.listing,
                    node.object.map(|o| o as i64),
                    node.dirty,
                ],
            )?;
        }
        for (id, object) in &snap.objects {
            let id = *id as i64;
            match object {
                Some(o) => {
                    db.run(
                        "INSERT OR REPLACE INTO objects (id, size, used_at) VALUES (?1, ?2, ?3)",
                        params![id, o.size as i64, o.used_at],
                    )?;
                    match &o.blocks {
                        Some(b) => db.run(
                            "INSERT OR REPLACE INTO partial (object, blocks) VALUES (?1, ?2)",
                            params![id, b.encode()],
                        )?,
                        None => db.run("DELETE FROM partial WHERE object = ?1", [id])?,
                    };
                }
                None => {
                    db.run("DELETE FROM objects WHERE id = ?1", [id])?;
                    db.run("DELETE FROM partial WHERE object = ?1", [id])?;
                }
            }
        }
        for (id, queued) in &snap.queue {
            let id = *id as i64;
            match queued {
                Some(q) => {
                    db.run(
                        "INSERT OR REPLACE INTO queue (id, op, object) VALUES (?1, ?2, ?3)",
                        params![id, proto::encode(&q.op), q.op.object().map(|o| o as i64)],
                    )?;
                    match &q.patch {
                        Some(p) => db.run(
                            "INSERT OR REPLACE INTO patches (op, patch) VALUES (?1, ?2)",
                            params![id, proto::encode(p)],
                        )?,
                        None => db.run("DELETE FROM patches WHERE op = ?1", [id])?,
                    };
                }
                None => {
                    db.run("DELETE FROM queue WHERE id = ?1", [id])?;
                    db.run("DELETE FROM patches WHERE op = ?1", [id])?;
                }
            }
        }
        if let Some((nid, object, op)) = snap.counters {
            for (name, value) in [("nid", nid), ("object", object), ("op", op)] {
                db.run(
                    "INSERT INTO counters (name, value) VALUES (?1, ?2)
                     ON CONFLICT(name) DO UPDATE SET value = MAX(value, ?2)",
                    params![name, value as i64],
                )?;
            }
        }
        db.run("COMMIT", [])?;
        Ok(())
    })();
    match result {
        Ok(()) => true,
        Err(e) => {
            say!("moshfs: cannot save the cache: {e}");
            let _ = db.run("ROLLBACK", []);
            shared.mem.lock().unwrap().restore_unsaved(&snap);
            false
        }
    }
}

thread_local! {
    /// Whether this thread is inside `Cache::write`. The cache's lock is
    /// then held, so a direct call into the cache (instead of through the
    /// Tx) would deadlock: it panics with a message instead.
    static IN_TX: Cell<bool> = const { Cell::new(false) };
}

struct InTx;

impl InTx {
    fn enter() -> InTx {
        IN_TX.set(true);
        InTx
    }
}

impl Drop for InTx {
    fn drop(&mut self) {
        IN_TX.set(false);
    }
}

impl Cache {
    pub fn open(dir: &Path, limit: u64) -> Result<Cache> {
        let objects = dir.join("objects");
        let recovered = dir.join("recovered");
        for d in [dir, &objects, &recovered] {
            fs::create_dir_all(d).with_context(|| format!("cannot create {}", d.display()))?;
        }
        let lock = OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("lock"))?;
        // SAFETY: flock on a descriptor we own.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            bail!("the cache {} is in use by another moshfs mount of the same directory", dir.display());
        }

        let db = Connection::open(dir.join("cache.db"))?;
        // WAL with synchronous=NORMAL: commits don't wait for the disk; a
        // power cut may lose the last moments, like a local disk.
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "NORMAL")?;
        // Only this process uses the database (the lock file sees to that).
        db.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
        db.set_prepared_statement_cache_capacity(64);
        let schema: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if schema != SCHEMA && schema != 0 {
            let queued: i64 = db.row("SELECT COUNT(*) FROM queue", [], |r| r.get(0)).unwrap_or(0);
            if queued > 0 {
                bail!(
                    "the cache {} was written by an older moshfs and still holds {queued} change(s) not \
                     uploaded; mount once with that version to upload them, or move the directory away",
                    dir.display()
                );
            }
            // Nothing pending: start the cache afresh.
            db.execute_batch(
                "DROP TABLE IF EXISTS nodes; DROP TABLE IF EXISTS queue; DROP TABLE IF EXISTS objects;
                 DROP TABLE IF EXISTS patches; DROP TABLE IF EXISTS partial;",
            )?;
        }
        db.pragma_update(None, "user_version", SCHEMA)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS nodes (
                 path BLOB PRIMARY KEY, parent BLOB, nid INTEGER NOT NULL UNIQUE,
                 ino INTEGER NOT NULL DEFAULT 0, attr BLOB NOT NULL, version BLOB,
                 fetched_at INTEGER NOT NULL, listing INTEGER NOT NULL,
                 object INTEGER, dirty INTEGER NOT NULL);
             CREATE INDEX IF NOT EXISTS nodes_parent ON nodes(parent);
             CREATE INDEX IF NOT EXISTS nodes_object ON nodes(object);
             CREATE INDEX IF NOT EXISTS nodes_ino ON nodes(ino);
             CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS queue (
                 id INTEGER PRIMARY KEY AUTOINCREMENT, op BLOB NOT NULL, object INTEGER);
             -- For a queued upload: which parts of the file changed since the
             -- version it started from, so only those need sending.
             CREATE TABLE IF NOT EXISTS patches (op INTEGER PRIMARY KEY, patch BLOB NOT NULL);
             -- Objects holding only some of a file: a bitmap of the BLOCK-sized
             -- pieces fetched so far. Objects not listed here are complete.
             CREATE TABLE IF NOT EXISTS partial (object INTEGER PRIMARY KEY, blocks BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS objects (
                 id INTEGER PRIMARY KEY AUTOINCREMENT, size INTEGER NOT NULL DEFAULT 0,
                 used_at INTEGER NOT NULL DEFAULT 0);
             CREATE INDEX IF NOT EXISTS objects_used ON objects(used_at);",
        )?;
        collect_garbage(&db, &objects)?;
        let mem = load(&db)?;

        let shared = Arc::new(Shared {
            mem: Mutex::new(mem),
            flagged: std::sync::atomic::AtomicBool::new(false),
            save: Mutex::new(SaveState { ok: true, ..SaveState::default() }),
            saved: Condvar::new(),
        });
        *OPEN.lock().unwrap() = Some(Arc::downgrade(&shared));
        let saver = {
            let shared = shared.clone();
            std::thread::Builder::new().name("moshfs-cache".into()).spawn(move || saver(shared, db))?
        };
        Ok(Cache { shared, objects, recovered, limit, saver: Mutex::new(Some(saver)), _lock: lock })
    }

    /// The in-memory state, for one quick look or change. Not from inside
    /// a transaction on this thread: that holds the lock already.
    fn mem(&self) -> MutexGuard<'_, Mem> {
        assert!(
            !IN_TX.get(),
            "moshfs bug: the cache was called directly from inside one of its transactions (use the Tx)"
        );
        self.shared.mem.lock().unwrap()
    }

    /// Run `f` as one transaction, holding the cache's lock throughout:
    /// nothing else sees it half done, and it is saved as a whole. Object
    /// files it frees are deleted afterwards, outside the lock.
    pub fn write<T>(&self, f: impl FnOnce(&Tx<'_>) -> T) -> T {
        let tx = Tx { mem: RefCell::new(self.mem()), unlink: RefCell::new(Vec::new()) };
        let result = {
            let _inside = InTx::enter();
            f(&tx)
        };
        let unlink = tx.unlink.into_inner();
        drop(tx.mem);
        self.shared.changed();
        for id in unlink {
            let _ = fs::remove_file(self.object_path(id));
        }
        result
    }

    /// A quick change outside any transaction.
    fn change<T>(&self, f: impl FnOnce(&mut Mem, &mut Vec<u64>) -> T) -> T {
        let mut unlink = Vec::new();
        let result = f(&mut self.mem(), &mut unlink);
        self.shared.changed();
        for id in unlink {
            let _ = fs::remove_file(self.object_path(id));
        }
        result
    }

    /// Save everything changed so far to disk, and wait for it (fsync,
    /// sync). False if that failed.
    pub fn flush(&self) -> bool {
        self.shared.flush()
    }

    // ----- nodes -----------------------------------------------------------

    pub fn get(&self, path: &[u8]) -> Option<Node> {
        self.mem().nodes.get(path).cloned()
    }

    /// The node with this nid, and where it is now.
    pub fn get_by_nid(&self, nid: u64) -> Option<(Vec<u8>, Node)> {
        let mem = self.mem();
        let path = mem.by_nid.get(&nid)?;
        Some((path.clone(), mem.nodes.get(path)?.clone()))
    }

    /// Store a node at `path`; returns its nid (assigning one if it had none).
    pub fn put(&self, path: &[u8], node: &Node) -> u64 {
        self.write(|tx| tx.put(path, node))
    }

    /// See `Tx::update`.
    pub fn update(&self, path: &[u8], f: impl FnOnce(&mut Node)) -> bool {
        self.write(|tx| tx.update(path, f))
    }

    /// See `Tx::update_file`.
    pub fn update_file(&self, path: &[u8], f: impl Fn(&mut Node)) -> bool {
        self.write(|tx| tx.update_file(path, f))
    }

    /// The other cached names of the file at `path` (hard links: the same
    /// server inode), with their nodes. None for a directory.
    pub fn other_names(&self, path: &[u8]) -> Vec<(Vec<u8>, Node)> {
        let mem = self.mem();
        let Some(node) = mem.nodes.get(path).filter(|n| n.attr.kind != Kind::Dir && n.attr.ino != 0) else {
            return Vec::new();
        };
        let Some(nids) = mem.by_ino.get(&node.attr.ino).filter(|nids| nids.len() > 1) else { return Vec::new() };
        nids.iter()
            .filter(|&&nid| nid != node.nid)
            .filter_map(|nid| mem.by_nid.get(nid))
            .filter_map(|p| mem.nodes.get(p).map(|n| (p.clone(), n.clone())))
            .collect()
    }

    /// A name holding content `object` (hard links share it), if any.
    pub fn name_of_object(&self, object: u64) -> Option<Vec<u8>> {
        let mem = self.mem();
        let nids = mem.by_object.get(&object)?;
        nids.iter().filter_map(|nid| mem.by_nid.get(nid)).min().cloned()
    }

    /// The cached children of `path`: (name, node), by name.
    pub fn children(&self, path: &[u8]) -> Vec<(Vec<u8>, Node)> {
        let mem = self.mem();
        let Some(names) = mem.children.get(path) else { return Vec::new() };
        names
            .iter()
            .filter_map(|name| mem.nodes.get(&join(path, name)).map(|n| (name.clone(), n.clone())))
            .collect()
    }

    /// See `Tx::remove_tree`.
    pub fn remove_tree(&self, path: &[u8]) {
        self.write(|tx| tx.remove_tree(path))
    }

    /// See `Tx::rename_tree`.
    pub fn rename_tree(&self, from: &[u8], to: &[u8]) {
        self.write(|tx| tx.rename_tree(from, to))
    }

    /// See `Tx::exchange_trees`.
    pub fn exchange_trees(&self, a: &[u8], b: &[u8]) {
        self.write(|tx| tx.exchange_trees(a, b))
    }

    // ----- objects ---------------------------------------------------------

    pub fn object_path(&self, id: u64) -> PathBuf {
        self.objects.join(id.to_string())
    }

    /// A new, empty object.
    pub fn new_object(&self) -> std::io::Result<(u64, File)> {
        let id = self.change(|m, _| {
            m.last_object += 1;
            m.unsaved.counters = true;
            let id = m.last_object;
            m.objects.insert(id, Object { size: 0, used_at: now_ms(), blocks: None });
            m.unsaved.objects.insert(id);
            id
        });
        let file = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(self.object_path(id))?;
        Ok((id, file))
    }

    /// A new object with the same content as `id` (copy-on-write for a
    /// frozen object). Uses a reflink where the filesystem supports it.
    pub fn copy_object(&self, id: u64) -> std::io::Result<(u64, File)> {
        let (new, file) = self.new_object()?;
        if let Some(blocks) = self.blocks(id) {
            self.set_blocks(new, Some(&blocks));
        }
        let src = File::open(self.object_path(id))?;
        // SAFETY: FICLONE between two descriptors we own; falls back on error.
        const FICLONE: libc::c_ulong = 0x40049409;
        if unsafe { libc::ioctl(file.as_raw_fd(), FICLONE, src.as_raw_fd()) } != 0 {
            std::io::copy(&mut &src, &mut &file)?;
        }
        Ok((new, file))
    }

    /// A new object standing for a file of `size` bytes of which nothing is
    /// fetched yet (sparse, so it takes no space until pieces arrive).
    pub fn new_partial_object(&self, size: u64) -> std::io::Result<(u64, File)> {
        let (id, file) = self.new_object()?;
        file.set_len(size)?;
        if size > 0 {
            self.set_blocks(id, Some(&Blocks::none(size)));
        }
        Ok((id, file))
    }

    /// Which pieces of an object are present; None if it's complete.
    pub fn blocks(&self, id: u64) -> Option<Blocks> {
        self.mem().objects.get(&id).and_then(|o| o.blocks.clone())
    }

    /// Record which pieces are present (None: all of them).
    pub fn set_blocks(&self, id: u64, blocks: Option<&Blocks>) {
        self.change(|m, _| {
            if let Some(o) = m.objects.get_mut(&id) {
                o.blocks = blocks.filter(|b| !b.all()).cloned();
                m.unsaved.objects.insert(id);
            }
        })
    }

    pub fn set_object_size(&self, id: u64, size: u64) {
        self.change(|m, _| {
            if let Some(o) = m.objects.get_mut(&id) {
                o.size = size;
                o.used_at = now_ms();
                m.unsaved.objects.insert(id);
            }
        })
    }

    pub fn touch_object(&self, id: u64) {
        self.change(|m, _| {
            if let Some(o) = m.objects.get_mut(&id) {
                o.used_at = now_ms();
                m.unsaved.objects.insert(id);
            }
        })
    }

    pub fn is_frozen(&self, id: u64) -> bool {
        self.mem().frozen.contains_key(&id)
    }

    pub fn pin(&self, id: u64) {
        *self.mem().open.entry(id).or_insert(0) += 1;
    }

    pub fn unpin(&self, id: u64) {
        self.change(|m, unlink| {
            match m.open.get_mut(&id) {
                Some(n) if *n > 1 => *n -= 1,
                Some(_) => {
                    m.open.remove(&id);
                    m.release_object(id, unlink);
                }
                None => {}
            }
        })
    }

    /// Delete an object if nothing refers to it any more.
    pub fn release_object(&self, id: u64) {
        self.change(|m, unlink| m.release_object(id, unlink))
    }

    /// Drop least recently used clean content until the cache fits its size
    /// limit. Content with local changes, queued uploads or open files stays,
    /// and so does content used in the last 10 s (an open() may be about to
    /// pin it: it touches the object first).
    pub fn evict(&self) {
        self.write(|tx| {
            let mut mem = tx.mem.borrow_mut();
            let total: u64 = mem.objects.values().map(|o| o.size).sum();
            if total <= self.limit {
                return;
            }
            let mut excess = total - self.limit;
            let cutoff = now_ms() - 10_000;
            let mut candidates: Vec<(i64, u64, u64)> = mem
                .objects
                .iter()
                .filter(|(id, o)| o.used_at < cutoff && !mem.frozen.contains_key(id) && !mem.open.contains_key(id))
                .filter(|(id, _)| {
                    mem.by_object.get(id).is_some_and(|nids| {
                        nids.iter().any(|nid| mem.by_nid.get(nid).and_then(|p| mem.nodes.get(p)).is_some_and(|n| !n.dirty))
                    })
                })
                .map(|(id, o)| (o.used_at, *id, o.size))
                .collect();
            candidates.sort_unstable();
            let mut unlink = tx.unlink.borrow_mut();
            for (_, id, size) in candidates {
                if excess == 0 {
                    break;
                }
                let paths: Vec<Vec<u8>> = mem
                    .by_object
                    .get(&id)
                    .map(|nids| nids.iter().filter_map(|nid| mem.by_nid.get(nid).cloned()).collect())
                    .unwrap_or_default();
                for path in paths {
                    if mem.nodes.get(&path).is_some_and(|n| !n.dirty) {
                        mem.update(&path, |n| n.object = None, &mut unlink);
                    }
                }
                if !mem.objects.contains_key(&id) {
                    excess = excess.saturating_sub(size);
                }
            }
        })
    }

    // ----- the upload queue ------------------------------------------------

    pub fn push_op(&self, op: &Op, patch: Option<&Patch>) -> u64 {
        self.change(|m, _| {
            m.last_op += 1;
            m.unsaved.counters = true;
            let id = m.last_op;
            if let Some(object) = op.object() {
                *m.frozen.entry(object).or_insert(0) += 1;
            }
            m.queue.insert(id, Queued { op: op.clone(), patch: patch.cloned() });
            m.unsaved.queue.insert(id);
            id
        })
    }

    /// One queued change.
    pub fn op(&self, id: u64) -> Option<Op> {
        self.mem().queue.get(&id).map(|q| q.op.clone())
    }

    /// Replace a queued change not yet picked up (merging into it).
    pub fn replace_op(&self, id: u64, op: &Op) {
        self.change(|m, _| {
            if let Some(q) = m.queue.get_mut(&id) {
                q.op = op.clone();
                m.unsaved.queue.insert(id);
            }
        })
    }

    /// The changed parts recorded with a queued upload, if known.
    pub fn patch_of(&self, op: u64) -> Option<Patch> {
        self.mem().queue.get(&op).and_then(|q| q.patch.clone())
    }

    /// Files with local changes that no queued upload covers: written while
    /// open when an earlier mount ended abruptly. (path, nid, object)
    pub fn unsaved_changes(&self) -> Vec<(Vec<u8>, u64, u64)> {
        let mem = self.mem();
        mem.nodes
            .iter()
            .filter_map(|(p, n)| match n.object {
                Some(o) if n.dirty && !mem.frozen.contains_key(&o) => Some((p.clone(), n.nid, o)),
                _ => None,
            })
            .collect()
    }

    /// Queued changes with id > `after`, oldest first.
    pub fn ops_after(&self, after: u64, limit: usize) -> Vec<(u64, Op)> {
        self.mem().queue.range(after + 1..).take(limit).map(|(id, q)| (*id, q.op.clone())).collect()
    }

    pub fn queue_len(&self) -> u64 {
        self.mem().queue.len() as u64
    }

    /// The oldest change still queued.
    pub fn first_op_id(&self) -> Option<u64> {
        self.mem().queue.keys().next().copied()
    }

    /// The newest change still queued (0 if none).
    pub fn last_op_id(&self) -> u64 {
        self.mem().queue.keys().next_back().copied().unwrap_or(0)
    }
}

impl Drop for Cache {
    fn drop(&mut self) {
        // Save the rest, then stop the saver.
        self.shared.flush();
        self.shared.save.lock().unwrap().stop = true;
        self.shared.saved.notify_all();
        if let Some(saver) = self.saver.lock().unwrap().take() {
            let _ = saver.join();
        }
        let mut open = OPEN.lock().unwrap();
        if open.as_ref().is_some_and(|w| std::ptr::eq(w.as_ptr(), Arc::as_ptr(&self.shared))) {
            *open = None;
        }
    }
}

/// Delete objects (and object files) nothing refers to, e.g. after a crash.
fn collect_garbage(db: &Connection, objects: &Path) -> Result<()> {
    db.run(
        "DELETE FROM objects WHERE id NOT IN (SELECT object FROM nodes WHERE object IS NOT NULL)
                               AND id NOT IN (SELECT object FROM queue WHERE object IS NOT NULL)",
        [],
    )?;
    db.run("DELETE FROM partial WHERE object NOT IN (SELECT id FROM objects)", [])?;
    let known: HashSet<u64> = db
        .prepare("SELECT id FROM objects")?
        .query_map([], |r| r.get::<_, i64>(0))?
        .filter_map(|r| r.ok().map(|id| id as u64))
        .collect();
    for entry in fs::read_dir(objects)? {
        let entry = entry?;
        let id: Option<u64> = entry.file_name().to_str().and_then(|s| s.parse().ok());
        if !id.is_some_and(|id| known.contains(&id)) {
            let _ = fs::remove_file(entry.path());
        }
    }
    Ok(())
}

/// Read the whole cache into memory.
fn load(db: &Connection) -> Result<Mem> {
    let mut mem = Mem::default();
    let counter = |name: &str| -> i64 {
        db.row("SELECT value FROM counters WHERE name = ?1", [name], |r| r.get(0)).unwrap_or(0)
    };
    let sequence = |table: &str| -> i64 {
        db.row("SELECT seq FROM sqlite_sequence WHERE name = ?1", [table], |r| r.get(0)).unwrap_or(0)
    };
    {
        let mut stmt = db.prepare("SELECT path, nid, attr, version, fetched_at, listing, object, dirty FROM nodes")?;
        let rows = stmt.query_map([], node_from_row)?;
        for row in rows {
            if let Some((path, node)) = row? {
                mem.last_nid = mem.last_nid.max(node.nid);
                mem.insert(path, node);
            }
        }
    }
    {
        let mut partial: HashMap<u64, Blocks> = HashMap::new();
        let mut stmt = db.prepare("SELECT object, blocks FROM partial")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?)))? {
            let (id, raw) = row?;
            if let Some(b) = Blocks::decode(&raw) {
                partial.insert(id, b);
            }
        }
        let mut stmt = db.prepare("SELECT id, size, used_at FROM objects")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)))? {
            let (id, size, used_at) = row?;
            mem.last_object = mem.last_object.max(id);
            mem.objects.insert(id, Object { size: size as u64, used_at, blocks: partial.remove(&id) });
        }
    }
    {
        let mut patches: HashMap<u64, Patch> = HashMap::new();
        let mut stmt = db.prepare("SELECT op, patch FROM patches")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?)))? {
            let (id, raw) = row?;
            if let Ok(p) = proto::decode(&raw) {
                patches.insert(id, p);
            }
        }
        let mut stmt = db.prepare("SELECT id, op FROM queue ORDER BY id")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?)))? {
            let (id, raw) = row?;
            mem.last_op = mem.last_op.max(id);
            match proto::decode::<Op>(&raw) {
                Ok(op) => {
                    if let Some(object) = op.object() {
                        *mem.frozen.entry(object).or_insert(0) += 1;
                    }
                    mem.queue.insert(id, Queued { op, patch: patches.remove(&id) });
                }
                Err(e) => {
                    // Unreadable: drop it rather than block every later
                    // sync and unmount waiting on it forever.
                    say!("moshfs: ERROR: dropping unreadable queued change #{id}: {e}");
                    mem.unsaved.queue.insert(id);
                }
            }
        }
    }
    mem.last_nid = mem.last_nid.max(counter("nid") as u64);
    mem.last_object = mem.last_object.max(counter("object") as u64).max(sequence("objects") as u64);
    mem.last_op = mem.last_op.max(counter("op") as u64).max(sequence("queue") as u64);
    // Loading isn't a change (except dropped rows, kept above).
    mem.unsaved.nodes.clear();
    Ok(mem)
}

/// A transaction on the cache (see `Cache::write`).
pub struct Tx<'a> {
    mem: RefCell<MutexGuard<'a, Mem>>,
    /// Objects deleted; their files go once the lock is released.
    unlink: RefCell<Vec<u64>>,
}

impl Tx<'_> {
    pub fn get(&self, path: &[u8]) -> Option<Node> {
        self.mem.borrow().nodes.get(path).cloned()
    }

    /// Whether an object is open by the FUSE layer.
    pub fn is_open(&self, id: u64) -> bool {
        self.mem.borrow().open.contains_key(&id)
    }

    /// The node with this nid, and where it is now.
    pub fn get_by_nid(&self, nid: u64) -> Option<(Vec<u8>, Node)> {
        let mem = self.mem.borrow();
        let path = mem.by_nid.get(&nid)?;
        Some((path.clone(), mem.nodes.get(path)?.clone()))
    }

    /// Store a node at `path`; returns its nid (assigning one if it had none).
    pub fn put(&self, path: &[u8], node: &Node) -> u64 {
        self.mem.borrow_mut().put(path, node.clone(), &mut self.unlink.borrow_mut())
    }

    /// Read-modify-write every node of server inode `ino` (all names of a
    /// hard-linked file) except node `except`.
    pub fn update_by_ino(&self, ino: u64, except: u64, f: impl Fn(&mut Node)) {
        if ino == 0 {
            return;
        }
        let mut mem = self.mem.borrow_mut();
        let paths: Vec<Vec<u8>> = mem
            .by_ino
            .get(&ino)
            .map(|nids| nids.iter().filter(|&&n| n != except).filter_map(|n| mem.by_nid.get(n).cloned()).collect())
            .unwrap_or_default();
        let mut unlink = self.unlink.borrow_mut();
        for path in paths {
            mem.update(&path, &f, &mut unlink);
        }
    }

    /// Read-modify-write every node holding `object` (names of one file
    /// sharing its cached content), but the one with nid `except`.
    pub fn update_by_object(&self, object: u64, except: u64, f: impl Fn(&mut Node)) {
        let mut mem = self.mem.borrow_mut();
        let paths: Vec<Vec<u8>> = mem
            .by_object
            .get(&object)
            .map(|nids| nids.iter().filter(|&&n| n != except).filter_map(|n| mem.by_nid.get(n).cloned()).collect())
            .unwrap_or_default();
        let mut unlink = self.unlink.borrow_mut();
        for path in paths {
            mem.update(&path, &f, &mut unlink);
        }
    }

    /// Read-modify-write the node with this nid, wherever it is now.
    pub fn update_by_nid(&self, nid: u64, f: impl FnOnce(&mut Node)) -> bool {
        let mut mem = self.mem.borrow_mut();
        let Some(path) = mem.by_nid.get(&nid).cloned() else { return false };
        mem.update(&path, f, &mut self.unlink.borrow_mut())
    }

    /// Read-modify-write one node; returns false if it isn't cached.
    pub fn update(&self, path: &[u8], f: impl FnOnce(&mut Node)) -> bool {
        self.mem.borrow_mut().update(path, f, &mut self.unlink.borrow_mut())
    }

    /// `update` for the file at `path` under every name it has (hard links:
    /// the nodes with its identity in `attr.ino`; a directory has one name).
    pub fn update_file(&self, path: &[u8], f: impl Fn(&mut Node)) -> bool {
        let mut mem = self.mem.borrow_mut();
        let Some(node) = mem.nodes.get(path) else { return false };
        let (nid, ino, dir) = (node.nid, node.attr.ino, node.attr.kind == Kind::Dir);
        let mut unlink = self.unlink.borrow_mut();
        mem.update(path, &f, &mut unlink);
        if ino != 0 && !dir {
            let others: Vec<Vec<u8>> = mem
                .by_ino
                .get(&ino)
                .map(|nids| nids.iter().filter(|&&n| n != nid).filter_map(|n| mem.by_nid.get(n).cloned()).collect())
                .unwrap_or_default();
            for other in others {
                mem.update(&other, &f, &mut unlink);
            }
        }
        true
    }

    /// Like `update`, but also for a path not cached yet: `f` gets the node
    /// (or None) and returns what to store (or None to leave it). Returns
    /// the node as stored.
    pub fn modify(&self, path: &[u8], f: impl FnOnce(Option<Node>) -> Option<Node>) -> Option<Node> {
        let current = self.get(path);
        match f(current.clone()) {
            Some(mut node) => {
                node.nid = self.put(path, &node);
                Some(node)
            }
            None => current,
        }
    }

    /// Forget `path` and everything below it.
    pub fn remove_tree(&self, path: &[u8]) {
        let mut mem = self.mem.borrow_mut();
        let mut unlink = self.unlink.borrow_mut();
        let mut objects = Vec::new();
        for p in mem.subtree(path) {
            if let Some(object) = mem.remove(&p).and_then(|n| n.object) {
                objects.push(object);
            }
        }
        for object in objects {
            mem.release_object(object, &mut unlink);
        }
    }

    /// Move `from` and everything below it to `to`, replacing what was there.
    pub fn rename_tree(&self, from: &[u8], to: &[u8]) {
        if from == to {
            return;
        }
        self.remove_tree(to);
        let mut mem = self.mem.borrow_mut();
        for old in mem.subtree(from) {
            if let Some(node) = mem.remove(&old) {
                let mut new = to.to_vec();
                new.extend_from_slice(&old[from.len()..]);
                mem.insert(new, node);
            }
        }
    }

    /// Swap two subtrees (RENAME_EXCHANGE).
    pub fn exchange_trees(&self, a: &[u8], b: &[u8]) {
        if a == b {
            return;
        }
        let mut mem = self.mem.borrow_mut();
        let take = |mem: &mut Mem, root: &[u8]| -> Vec<(Vec<u8>, Node)> {
            mem.subtree(root)
                .into_iter()
                .filter_map(|p| mem.remove(&p).map(|n| (p[root.len()..].to_vec(), n)))
                .collect()
        };
        let (under_a, under_b) = (take(&mut mem, a), take(&mut mem, b));
        for (rest, node) in under_a {
            mem.insert([b, rest.as_slice()].concat(), node);
        }
        for (rest, node) in under_b {
            mem.insert([a, rest.as_slice()].concat(), node);
        }
    }

    /// Mark a directory's listing incomplete, so the next readdir asks the server.
    pub fn invalidate_listing(&self, path: &[u8]) {
        self.update(path, |n| {
            n.listing = false;
            n.fetched_at = 0;
        });
    }

    /// A queued change is done: drop it (and its object, unless still used).
    pub fn remove_op(&self, id: u64, op: &Op) {
        let mut mem = self.mem.borrow_mut();
        if mem.queue.remove(&id).is_some() {
            mem.unsaved.queue.insert(id);
        }
        if let Some(object) = op.object() {
            if let Some(n) = mem.frozen.get_mut(&object) {
                *n -= 1;
                if *n == 0 {
                    mem.frozen.remove(&object);
                }
            }
            mem.release_object(object, &mut self.unlink.borrow_mut());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::Kind;

    fn attr() -> Attr {
        Attr {
            ino: 1,
            size: 0,
            blocks: 0,
            atime: (0, 0),
            mtime: (0, 0),
            ctime: (0, 0),
            kind: Kind::File,
            perm: 0o644,
            nlink: 1,
            uid: 0,
            gid: 0,
            rdev: 0,
            blksize: 4096,
        }
    }

    fn node() -> Node {
        Node { nid: 0, attr: attr(), version: None, fetched_at: 0, listing: false, object: None, dirty: false }
    }

    fn temp_cache() -> (Cache, PathBuf) {
        let dir = std::env::temp_dir().join(format!("moshfs-cache-test-{}-{}", std::process::id(), rand::random::<u64>()));
        (Cache::open(&dir, 1 << 30).unwrap(), dir)
    }

    #[test]
    fn rename_moves_subtree_but_not_lookalike_siblings() {
        let (c, dir) = temp_cache();
        for p in ["a", "a/b", "a/b/c", "ab", "a0"] {
            c.put(p.as_bytes(), &node());
        }
        c.rename_tree(b"a", b"x/y");
        for p in ["x/y", "x/y/b", "x/y/b/c", "ab", "a0"] {
            assert!(c.get(p.as_bytes()).is_some(), "{p} should exist");
        }
        assert!(c.get(b"a").is_none() && c.get(b"a/b").is_none());
        let names: Vec<Vec<u8>> = c.children(b"x/y").into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, vec![b"b".to_vec()]);
        drop(c);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn queued_objects_are_frozen_and_survive_until_done() {
        let (c, dir) = temp_cache();
        let (id, _) = c.new_object().unwrap();
        let op = Op::Store { path: b"f".to_vec(), object: id, node: 0 };
        let qid = c.push_op(&op, None);
        assert!(c.is_frozen(id));
        c.release_object(id); // nothing else refers to it, but the queue does
        assert!(c.object_path(id).exists());
        assert_eq!(c.ops_after(0, 10).len(), 1);
        c.write(|tx| tx.remove_op(qid, &op));
        assert!(!c.is_frozen(id));
        assert!(!c.object_path(id).exists(), "unreferenced object should be deleted");
        drop(c);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn queue_survives_reopening() {
        let (c, dir) = temp_cache();
        let (id, _) = c.new_object().unwrap();
        c.push_op(&Op::Store { path: b"f".to_vec(), object: id, node: 0 }, None);
        drop(c);
        let c = Cache::open(&dir, 1 << 30).unwrap();
        assert_eq!(c.queue_len(), 1);
        assert!(c.is_frozen(id));
        assert!(c.object_path(id).exists(), "queued object must survive garbage collection");
        drop(c);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn nids_follow_renames_and_are_never_reused() {
        let (c, dir) = temp_cache();
        let a = c.put(b"d/a", &node());
        let b = c.put(b"d/b", &node());
        assert!(a != 0 && b != 0 && a != b);
        c.rename_tree(b"d", b"e");
        assert_eq!(c.get_by_nid(a).map(|(p, _)| p), Some(b"e/a".to_vec()));
        assert!(c.write(|tx| tx.update_by_nid(a, |n| n.dirty = true)));
        assert!(c.get(b"e/a").unwrap().dirty);
        c.remove_tree(b"e/a");
        let again = c.put(b"e/a", &node());
        assert!(again != a, "a deleted node's id must not be reused");
        drop(c);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn block_maps() {
        let mut b = Blocks::none(BLOCK * 2 + 1); // 3 pieces
        assert_eq!(b.count(), 3);
        assert!(!b.has(0) && !b.all());
        b.set(0);
        b.set(2);
        assert!(b.has(0) && !b.has(1) && b.has(2));
        assert!(b.has(3), "past the end counts as present");
        assert_eq!(Blocks::decode(&b.encode()), Some(b.clone()));
        b.set(1);
        assert!(b.all());
    }

    #[test]
    fn partial_objects_are_tracked_until_complete() {
        let (c, dir) = temp_cache();
        let (id, file) = c.new_partial_object(BLOCK * 3).unwrap();
        assert_eq!(file.metadata().unwrap().len(), BLOCK * 3);
        let mut b = c.blocks(id).unwrap();
        b.set(1);
        c.set_blocks(id, Some(&b));
        assert!(c.blocks(id).unwrap().has(1));
        let (copy, _) = c.copy_object(id).unwrap();
        assert_eq!(c.blocks(copy), c.blocks(id), "a copy is just as partial");
        b.set(0);
        b.set(2);
        c.set_blocks(id, Some(&b));
        assert!(c.blocks(id).is_none(), "complete objects aren't listed");
        assert!(c.blocks(c.new_partial_object(0).unwrap().0).is_none(), "an empty file is complete");
        drop(c);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn everything_survives_reopening() {
        let (c, dir) = temp_cache();
        let mut file = node();
        file.attr.ino = 7;
        file.dirty = true;
        let (object, _) = c.new_partial_object(BLOCK * 2).unwrap();
        let mut blocks = c.blocks(object).unwrap();
        blocks.set(1);
        c.set_blocks(object, Some(&blocks));
        file.object = Some(object);
        let nid = c.put(b"d/f", &file);
        c.put(b"d", &node());
        let patch = Patch { truncate_to: None, ranges: vec![(0, 10)], final_len: 10 };
        let qid = c.push_op(&Op::Store { path: b"d/f".to_vec(), object, node: nid }, Some(&patch));
        drop(c);

        let c = Cache::open(&dir, 1 << 30).unwrap();
        let (path, n) = c.get_by_nid(nid).expect("node by nid");
        assert_eq!(path, b"d/f".to_vec());
        assert!(n.dirty && n.object == Some(object) && n.attr.ino == 7);
        let names: Vec<Vec<u8>> = c.children(b"d").into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, vec![b"f".to_vec()]);
        assert_eq!(c.blocks(object), Some(blocks));
        assert_eq!(c.patch_of(qid), Some(patch));
        assert!(c.is_frozen(object));
        assert!(c.unsaved_changes().is_empty(), "the queued upload covers it");
        let again = c.put(b"d/g", &node());
        assert!(again > nid, "ids continue after reopening");
        drop(c);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn exchange_swaps_subtrees_and_indexes() {
        let (c, dir) = temp_cache();
        let a = c.put(b"a", &node());
        let ax = c.put(b"a/x", &node());
        let b = c.put(b"b", &node());
        c.exchange_trees(b"a", b"b");
        assert_eq!(c.get_by_nid(a).map(|(p, _)| p), Some(b"b".to_vec()));
        assert_eq!(c.get_by_nid(ax).map(|(p, _)| p), Some(b"b/x".to_vec()));
        assert_eq!(c.get_by_nid(b).map(|(p, _)| p), Some(b"a".to_vec()));
        assert!(c.children(b"a").is_empty());
        assert_eq!(c.children(b"b").len(), 1);
        drop(c);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn replaced_content_is_released() {
        let (c, dir) = temp_cache();
        let (old, _) = c.new_object().unwrap();
        let mut n = node();
        n.object = Some(old);
        c.put(b"f", &n);
        let (new, _) = c.new_object().unwrap();
        c.update(b"f", |n| n.object = Some(new));
        assert!(!c.object_path(old).exists(), "the old content is no longer used");
        assert!(c.object_path(new).exists());
        drop(c);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn subtrees_include_items_whose_parent_isnt_cached() {
        let (c, dir) = temp_cache();
        c.put(b"a/b/c", &node()); // neither "a" nor "a/b" is cached
        c.put(b"a/x", &node());
        c.put(b"ab/y", &node());
        c.rename_tree(b"a", b"z");
        assert!(c.get(b"z/b/c").is_some() && c.get(b"z/x").is_some());
        assert!(c.get(b"a/b/c").is_none() && c.get(b"ab/y").is_some());
        c.remove_tree(b"z");
        c.remove_tree(b"ab");
        assert!(c.get(b"z/b/c").is_none());
        // Nothing left behind in the index.
        assert!(c.shared.mem.lock().unwrap().children.is_empty(), "index emptied");
        drop(c);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn second_open_of_same_cache_is_refused() {
        let (c, dir) = temp_cache();
        assert!(Cache::open(&dir, 1 << 30).is_err());
        drop(c);
        let _ = fs::remove_dir_all(dir);
    }
}
