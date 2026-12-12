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

use crate::proto::{self, Attr, Patch, Request, Version};
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::cell::{Cell, RefCell};
use std::sync::{Mutex, MutexGuard};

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

pub struct Cache {
    /// Every change runs as a transaction (`write`), holding this
    /// throughout: read-modify-write sequences from different threads (FUSE,
    /// uploader) can't overwrite each other, and many changes can share one
    /// commit.
    db: Mutex<Connection>,
    objects: PathBuf,
    pub recovered: PathBuf,
    limit: u64,
    /// Objects referenced by queued uploads, with counts (in memory, for
    /// the per-write "is it frozen?" check).
    frozen: Mutex<HashMap<u64, usize>>,
    /// Objects open by the FUSE layer, with counts; never evicted.
    open: Mutex<HashMap<u64, usize>>,
    _lock: File,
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

const NODE_BY_PATH: &str =
    "SELECT path, nid, attr, version, fetched_at, listing, object, dirty FROM nodes WHERE path = ?1";
const NODE_BY_NID: &str =
    "SELECT path, nid, attr, version, fetched_at, listing, object, dirty FROM nodes WHERE nid = ?1";
const NODES_BY_PARENT: &str =
    "SELECT path, nid, attr, version, fetched_at, listing, object, dirty FROM nodes WHERE parent = ?1";

/// A row selected by NODE_BY_PATH and friends.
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

/// Delete `path` and everything below it; returns the objects they held.
fn delete_rows(db: &Connection, path: &[u8]) -> Vec<u64> {
    let (lo, hi) = below(path);
    let objects: Vec<i64> = db
        .prepare("SELECT object FROM nodes WHERE (path = ?1 OR (path >= ?2 AND path < ?3)) AND object IS NOT NULL")
        .and_then(|mut s| s.query_map(params![path, lo, hi], |r| r.get(0))?.collect())
        .unwrap_or_default();
    let _ = db.run("DELETE FROM nodes WHERE path = ?1 OR (path >= ?2 AND path < ?3)", params![path, lo, hi]);
    objects.into_iter().map(|o| o as u64).collect()
}

/// Move the rows of `from` and everything below it to `to` (which must be free).
fn move_rows(db: &Connection, from: &[u8], to: &[u8]) {
    let (lo, hi) = below(from);
    let paths: Vec<Vec<u8>> = db
        .prepare("SELECT path FROM nodes WHERE path = ?1 OR (path >= ?2 AND path < ?3)")
        .and_then(|mut s| s.query_map(params![from, lo, hi], |r| r.get(0))?.collect())
        .unwrap_or_default();
    let Ok(mut update) = db.prepare_cached("UPDATE nodes SET path = ?1, parent = ?2 WHERE path = ?3") else { return };
    for old in paths {
        let mut new = to.to_vec();
        new.extend_from_slice(&old[from.len()..]);
        let _ = update.execute(params![new, parent_of(&new), old]);
    }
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

/// The key range holding everything strictly below `path`: [path/, path0).
fn below(path: &[u8]) -> (Vec<u8>, Vec<u8>) {
    if path.is_empty() {
        return (Vec::new(), vec![0xff; 1]); // the root: everything (but "" itself sorts first)
    }
    let mut lo = path.to_vec();
    lo.push(b'/');
    let mut hi = path.to_vec();
    hi.push(b'/' + 1);
    (lo, hi)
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
        // WAL with synchronous=NORMAL: a crash of moshfs loses nothing; a
        // power cut may lose the last moments, like a local disk.
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "NORMAL")?;
        // Only this process uses the cache (the lock file sees to that), so
        // SQLite needn't coordinate with others through shared memory on
        // every transaction.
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

        let mut frozen = HashMap::new();
        {
            let mut stmt = db.prepare_cached("SELECT object FROM queue WHERE object IS NOT NULL")?;
            for object in stmt.query_map([], |row| row.get::<_, i64>(0))? {
                *frozen.entry(object? as u64).or_insert(0) += 1;
            }
        }

        let cache = Cache {
            db: Mutex::new(db),
            objects,
            recovered,
            limit,
            frozen: Mutex::new(frozen),
            open: Mutex::new(HashMap::new()),
            _lock: lock,
        };
        cache.collect_garbage()?;
        Ok(cache)
    }

    // ----- transactions ----------------------------------------------------

    /// The connection, for one statement (or a read). Not from inside a
    /// transaction on this thread: that holds the lock already.
    fn conn(&self) -> MutexGuard<'_, Connection> {
        assert!(
            !IN_TX.get(),
            "moshfs bug: the cache was called directly from inside one of its transactions (use the Tx)"
        );
        self.db.lock().unwrap()
    }

    /// Run `f` as one transaction, holding the cache's lock throughout:
    /// nothing else sees it half done, a crash undoes it, and all its
    /// changes share one commit. Object files it frees are deleted after
    /// the commit, outside the lock.
    pub fn write<T>(&self, f: impl FnOnce(&Tx<'_>) -> T) -> T {
        let db = self.conn();
        if let Err(e) = db.run("BEGIN", []) {
            say!("moshfs: cannot start a cache transaction: {e}");
        }
        let tx = Tx { db: &db, cache: self, unlink: RefCell::new(Vec::new()) };
        let result = {
            let _inside = InTx::enter();
            f(&tx)
        };
        let unlink = tx.unlink.into_inner();
        if let Err(e) = db.run("COMMIT", []) {
            say!("moshfs: cache write failed: {e}");
            let _ = db.run("ROLLBACK", []);
        }
        drop(db);
        for id in unlink {
            let _ = fs::remove_file(self.object_path(id));
        }
        result
    }

    // ----- nodes -----------------------------------------------------------

    pub fn get(&self, path: &[u8]) -> Option<Node> {
        let db = self.conn();
        read_node(&db, NODE_BY_PATH, &path).map(|(_, node)| node)
    }

    /// The node with this nid, and where it is now.
    pub fn get_by_nid(&self, nid: u64) -> Option<(Vec<u8>, Node)> {
        if nid == 0 {
            return None;
        }
        let db = self.conn();
        read_node(&db, NODE_BY_NID, &(nid as i64))
    }

    /// Store a node at `path`; returns its nid (assigning one if it had none).
    pub fn put(&self, path: &[u8], node: &Node) -> u64 {
        self.write(|tx| tx.put(path, node))
    }

    /// See `Tx::update`.
    pub fn update(&self, path: &[u8], f: impl FnOnce(&mut Node)) -> bool {
        self.write(|tx| tx.update(path, f))
    }

    /// See `Tx::modify`.
    pub fn modify(&self, path: &[u8], f: impl FnOnce(Option<Node>) -> Option<Node>) -> Option<Node> {
        self.write(|tx| tx.modify(path, f))
    }

    /// The cached children of `path`: (name, node). One query.
    pub fn children(&self, path: &[u8]) -> Vec<(Vec<u8>, Node)> {
        let db = self.conn();
        let rows: Vec<(Vec<u8>, Node)> = db
            .prepare_cached(NODES_BY_PARENT)
            .and_then(|mut s| s.query_map([path], node_from_row)?.filter_map(|r| r.transpose()).collect())
            .unwrap_or_default();
        rows.into_iter()
            .map(|(p, node)| {
                let name = match p.iter().rposition(|&b| b == b'/') {
                    Some(i) => p[i + 1..].to_vec(),
                    None => p,
                };
                (name, node)
            })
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
        let id = {
            let db = self.conn();
            db.run("INSERT INTO objects (size, used_at) VALUES (0, ?1)", [now_ms()])
                .map_err(std::io::Error::other)?;
            db.last_insert_rowid() as u64
        };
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
        let db = self.conn();
        db.row("SELECT blocks FROM partial WHERE object = ?1", [id as i64], |r| r.get::<_, Vec<u8>>(0))
            .optional()
            .ok()
            .flatten()
            .and_then(|raw| Blocks::decode(&raw))
    }

    /// Record which pieces are present (None: all of them).
    pub fn set_blocks(&self, id: u64, blocks: Option<&Blocks>) {
        let db = self.conn();
        let _ = match blocks {
            Some(b) if !b.all() => db.run(
                "INSERT OR REPLACE INTO partial (object, blocks) VALUES (?1, ?2)",
                params![id as i64, b.encode()],
            ),
            _ => db.run("DELETE FROM partial WHERE object = ?1", [id as i64]),
        };
    }

    pub fn set_object_size(&self, id: u64, size: u64) {
        let db = self.conn();
        let _ = db.run(
            "UPDATE objects SET size = ?1, used_at = ?2 WHERE id = ?3",
            params![size as i64, now_ms(), id as i64],
        );
    }

    pub fn touch_object(&self, id: u64) {
        let db = self.conn();
        let _ = db.run("UPDATE objects SET used_at = ?1 WHERE id = ?2", params![now_ms(), id as i64]);
    }

    pub fn is_frozen(&self, id: u64) -> bool {
        self.frozen.lock().unwrap().contains_key(&id)
    }

    /// Whether an object is open by the FUSE layer.
    pub fn is_open(&self, id: u64) -> bool {
        self.open.lock().unwrap().contains_key(&id)
    }

    pub fn pin(&self, id: u64) {
        *self.open.lock().unwrap().entry(id).or_insert(0) += 1;
    }

    pub fn unpin(&self, id: u64) {
        let now_unused = {
            let mut open = self.open.lock().unwrap();
            match open.get_mut(&id) {
                Some(n) if *n > 1 => {
                    *n -= 1;
                    false
                }
                Some(_) => {
                    open.remove(&id);
                    true
                }
                None => false,
            }
        };
        if now_unused {
            self.release_object(id);
        }
    }

    /// Delete an object if nothing refers to it any more.
    pub fn release_object(&self, id: u64) {
        if self.is_frozen(id) || self.is_open(id) {
            return; // the usual answer, without taking the lock
        }
        self.write(|tx| tx.release_object(id))
    }

    /// Delete objects (and object files) nothing refers to, e.g. after a crash.
    fn collect_garbage(&self) -> Result<()> {
        let db = self.conn();
        db.run(
            "DELETE FROM objects WHERE id NOT IN (SELECT object FROM nodes WHERE object IS NOT NULL)
                                   AND id NOT IN (SELECT object FROM queue WHERE object IS NOT NULL)",
            [],
        )?;
        db.run("DELETE FROM partial WHERE object NOT IN (SELECT id FROM objects)", [])?;
        let known: std::collections::HashSet<u64> = db
            .prepare("SELECT id FROM objects")?
            .query_map([], |r| r.get::<_, i64>(0))?
            .filter_map(|r| r.ok().map(|id| id as u64))
            .collect();
        drop(db);
        for entry in fs::read_dir(&self.objects)? {
            let entry = entry?;
            let id: Option<u64> = entry.file_name().to_str().and_then(|s| s.parse().ok());
            if !id.is_some_and(|id| known.contains(&id)) {
                let _ = fs::remove_file(entry.path());
            }
        }
        Ok(())
    }

    /// Drop least recently used clean content until the cache fits its size
    /// limit. Content with local changes, queued uploads or open files stays.
    pub fn evict(&self) {
        let candidates: Vec<(i64, i64)> = {
            let db = self.conn();
            let total: i64 = db.row("SELECT COALESCE(SUM(size), 0) FROM objects", [], |r| r.get(0)).unwrap_or(0);
            if total as u64 <= self.limit {
                return;
            }
            let mut excess = total - self.limit as i64;
            let rows: Vec<(i64, i64)> = db
                .prepare(
                    "SELECT o.id, o.size FROM objects o JOIN nodes n ON n.object = o.id
                     WHERE n.dirty = 0 AND o.used_at < ?1 ORDER BY o.used_at",
                )
                // Not content used in the last 10 s: an open() may be about
                // to pin it (it touches the object first).
                .and_then(|mut s| s.query_map([now_ms() - 10_000], |r| Ok((r.get(0)?, r.get(1)?)))?.collect())
                .unwrap_or_default();
            let mut chosen = Vec::new();
            for (id, size) in rows {
                if excess <= 0 {
                    break;
                }
                if self.is_frozen(id as u64) || self.open.lock().unwrap().contains_key(&(id as u64)) {
                    continue;
                }
                chosen.push((id, size));
                excess -= size;
            }
            chosen
        };
        // Check each again, in the transaction: since the candidates were
        // chosen, a file may have been opened, written or queued.
        self.write(|tx| {
            for (id, _) in candidates {
                let id = id as u64;
                if self.is_frozen(id) || self.is_open(id) {
                    continue;
                }
                let _ = tx.db.run("UPDATE nodes SET object = NULL WHERE object = ?1 AND dirty = 0", [id as i64]);
                tx.release_object(id);
            }
        });
    }

    // ----- the upload queue ------------------------------------------------

    pub fn push_op(&self, op: &Op, patch: Option<&Patch>) -> u64 {
        let object = op.object();
        if let Some(object) = object {
            *self.frozen.lock().unwrap().entry(object).or_insert(0) += 1;
        }
        let mut db = self.conn();
        let tx = db.transaction().expect("cannot write to the upload queue");
        tx.run(
            "INSERT INTO queue (op, object) VALUES (?1, ?2)",
            params![proto::encode(op), object.map(|o| o as i64)],
        )
        .expect("cannot write to the upload queue");
        let id = tx.last_insert_rowid();
        if let Some(patch) = patch {
            tx.run("INSERT INTO patches (op, patch) VALUES (?1, ?2)", params![id, proto::encode(patch)])
                .expect("cannot write to the upload queue");
        }
        tx.commit().expect("cannot write to the upload queue");
        id as u64
    }

    /// One queued change.
    pub fn op(&self, id: u64) -> Option<Op> {
        let db = self.conn();
        db.row("SELECT op FROM queue WHERE id = ?1", [id as i64], |r| r.get::<_, Vec<u8>>(0))
            .ok()
            .and_then(|raw| proto::decode(&raw).ok())
    }

    /// Replace a queued change not yet picked up (merging into it).
    pub fn replace_op(&self, id: u64, op: &Op) {
        let db = self.conn();
        let _ = db.run("UPDATE queue SET op = ?2 WHERE id = ?1", params![id as i64, proto::encode(op)]);
    }

    /// The changed parts recorded with a queued upload, if known.
    pub fn patch_of(&self, op: u64) -> Option<Patch> {
        let db = self.conn();
        db.row("SELECT patch FROM patches WHERE op = ?1", [op as i64], |r| r.get::<_, Vec<u8>>(0))
            .optional()
            .ok()
            .flatten()
            .and_then(|p| proto::decode(&p).ok())
    }

    /// Files with local changes that no queued upload covers: written while
    /// open when an earlier mount ended abruptly. (path, nid, object)
    pub fn unsaved_changes(&self) -> Vec<(Vec<u8>, u64, u64)> {
        let db = self.conn();
        db.prepare_cached(
            "SELECT path, nid, object FROM nodes WHERE dirty = 1 AND object IS NOT NULL
             AND object NOT IN (SELECT object FROM queue WHERE object IS NOT NULL)",
        )
        .and_then(|mut s| {
            s.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64)))?
                .collect()
        })
        .unwrap_or_default()
    }

    /// Queued changes with id > `after`, oldest first.
    pub fn ops_after(&self, after: u64, limit: usize) -> Vec<(u64, Op)> {
        let db = self.conn();
        let rows: Vec<(i64, Vec<u8>)> = db
            .prepare_cached("SELECT id, op FROM queue WHERE id > ?1 ORDER BY id LIMIT ?2")
            .and_then(|mut s| {
                s.query_map(params![after as i64, limit as i64], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap_or_default();
        rows.into_iter()
            .filter_map(|(id, raw)| match proto::decode(&raw) {
                Ok(op) => Some((id as u64, op)),
                Err(e) => {
                    // Unreadable: drop it rather than block every later
                    // sync and unmount waiting on it forever.
                    say!("moshfs: ERROR: dropping unreadable queued change #{id}: {e}");
                    let _ = db.run("DELETE FROM queue WHERE id = ?1", [id]);
                    let _ = db.run("DELETE FROM patches WHERE op = ?1", [id]);
                    None
                }
            })
            .collect()
    }

    pub fn queue_len(&self) -> u64 {
        let db = self.conn();
        db.row("SELECT COUNT(*) FROM queue", [], |r| r.get::<_, i64>(0)).unwrap_or(0) as u64
    }

    /// The oldest change still queued.
    pub fn first_op_id(&self) -> Option<u64> {
        first_op_id(&self.conn())
    }

    pub fn last_op_id(&self) -> u64 {
        let db = self.conn();
        db.row("SELECT COALESCE(MAX(id), 0) FROM queue", [], |r| r.get::<_, i64>(0)).unwrap_or(0) as u64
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

fn read_node(db: &Connection, sql: &str, key: &dyn rusqlite::ToSql) -> Option<(Vec<u8>, Node)> {
    db.row(sql, [key], node_from_row).optional().ok().flatten().flatten()
}

fn first_op_id(db: &Connection) -> Option<u64> {
    db.row("SELECT MIN(id) FROM queue", [], |r| r.get::<_, Option<i64>>(0)).ok().flatten().map(|v| v as u64)
}

/// A transaction on the cache (see `Cache::write`).
pub struct Tx<'a> {
    db: &'a Connection,
    cache: &'a Cache,
    /// Objects deleted; their files go once the transaction is committed.
    unlink: RefCell<Vec<u64>>,
}

impl Tx<'_> {
    pub fn get(&self, path: &[u8]) -> Option<Node> {
        read_node(self.db, NODE_BY_PATH, &path).map(|(_, node)| node)
    }

    /// The node with this nid, and where it is now.
    pub fn get_by_nid(&self, nid: u64) -> Option<(Vec<u8>, Node)> {
        if nid == 0 {
            return None;
        }
        read_node(self.db, NODE_BY_NID, &(nid as i64))
    }

    /// Store a node at `path`; returns its nid (assigning one if it had none).
    pub fn put(&self, path: &[u8], node: &Node) -> u64 {
        let old: Option<(u64, Option<u64>)> = self
            .db
            .row("SELECT nid, object FROM nodes WHERE path = ?1", [path], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Option<i64>>(1)?.map(|o| o as u64)))
            })
            .optional()
            .ok()
            .flatten();
        self.store(path, node, old)
    }

    /// `put`, given what is at `path` now (its nid and object), as read
    /// earlier in this transaction.
    fn store(&self, path: &[u8], node: &Node, old: Option<(u64, Option<u64>)>) -> u64 {
        let db = self.db;
        let nid = if node.nid != 0 {
            node.nid
        } else {
            // Never reused: a queued change may still name a deleted node.
            let next: i64 = db
                .row(
                    "INSERT INTO counters (name, value) VALUES ('nid', 1)
                     ON CONFLICT(name) DO UPDATE SET value = value + 1 RETURNING value",
                    [],
                    |r| r.get(0),
                )
                .expect("cannot allocate a node id");
            next as u64
        };
        let old_object = old.and_then(|(_, o)| o);
        let attr = proto::encode(&node.attr);
        let version = node.version.map(|v| proto::encode(&v));
        let result = if old.is_some_and(|(old_nid, _)| old_nid == nid) {
            // The usual case: the same node, updated where it is.
            db.run(
                "UPDATE nodes SET ino = ?2, attr = ?3, version = ?4, fetched_at = ?5, listing = ?6,
                                  object = ?7, dirty = ?8 WHERE path = ?1",
                params![
                    path,
                    node.attr.ino as i64,
                    attr,
                    version,
                    node.fetched_at,
                    node.listing,
                    node.object.map(|o| o as i64),
                    node.dirty,
                ],
            )
        } else {
            // New here: a node moving to a path held by another replaces it.
            let _ = db.run("DELETE FROM nodes WHERE nid = ?1 AND path != ?2", params![nid as i64, path]);
            db.run(
                "INSERT OR REPLACE INTO nodes (path, parent, nid, ino, attr, version, fetched_at, listing, object, dirty)
                 VALUES (?1, ?2, ?3, ?10, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    path,
                    parent_of(path),
                    nid as i64,
                    attr,
                    version,
                    node.fetched_at,
                    node.listing,
                    node.object.map(|o| o as i64),
                    node.dirty,
                    node.attr.ino as i64,
                ],
            )
        };
        if let Err(e) = result {
            say!("moshfs: cache write failed: {e}");
        }
        if let Some(old) = old_object {
            if Some(old) != node.object {
                self.release_object(old);
            }
        }
        nid
    }

    /// Read-modify-write every node of server inode `ino` (all names of a
    /// hard-linked file) except node `except`.
    pub fn update_by_ino(&self, ino: u64, except: u64, f: impl Fn(&mut Node)) {
        if ino == 0 {
            return;
        }
        let paths: Vec<Vec<u8>> = self
            .db
            .prepare_cached("SELECT path FROM nodes WHERE ino = ?1 AND nid != ?2")
            .and_then(|mut s| s.query_map(params![ino as i64, except as i64], |r| r.get(0))?.collect())
            .unwrap_or_default();
        for path in paths {
            if let Some(mut node) = self.get(&path) {
                let old = Some((node.nid, node.object));
                f(&mut node);
                self.store(&path, &node, old);
            }
        }
    }

    /// Read-modify-write the node with this nid, wherever it is now.
    pub fn update_by_nid(&self, nid: u64, f: impl FnOnce(&mut Node)) -> bool {
        match self.get_by_nid(nid) {
            Some((path, mut node)) => {
                let old = Some((node.nid, node.object));
                f(&mut node);
                self.store(&path, &node, old);
                true
            }
            None => false,
        }
    }

    /// Read-modify-write one node; returns false if it isn't cached.
    pub fn update(&self, path: &[u8], f: impl FnOnce(&mut Node)) -> bool {
        match self.get(path) {
            Some(mut node) => {
                let old = Some((node.nid, node.object));
                f(&mut node);
                self.store(path, &node, old);
                true
            }
            None => false,
        }
    }

    /// Like `update`, but also for a path not cached yet: `f` gets the node
    /// (or None) and returns what to store (or None to leave it). Returns
    /// the node as stored.
    pub fn modify(&self, path: &[u8], f: impl FnOnce(Option<Node>) -> Option<Node>) -> Option<Node> {
        let current = self.get(path);
        let old = current.as_ref().map(|n| (n.nid, n.object));
        match f(current.clone()) {
            Some(mut node) => {
                node.nid = self.store(path, &node, old);
                Some(node)
            }
            None => current,
        }
    }

    /// Forget `path` and everything below it.
    pub fn remove_tree(&self, path: &[u8]) {
        for object in delete_rows(self.db, path) {
            self.release_object(object);
        }
    }

    /// Move `from` and everything below it to `to`, replacing what was there.
    pub fn rename_tree(&self, from: &[u8], to: &[u8]) {
        let replaced = delete_rows(self.db, to);
        move_rows(self.db, from, to);
        for object in replaced {
            self.release_object(object);
        }
    }

    /// Swap two subtrees (RENAME_EXCHANGE).
    pub fn exchange_trees(&self, a: &[u8], b: &[u8]) {
        // Paths never contain NUL, so this can't collide with a real one.
        let parking = b"\0moshfs-exchange".to_vec();
        move_rows(self.db, a, &parking);
        move_rows(self.db, b, a);
        move_rows(self.db, &parking, b);
    }

    /// Mark a directory's listing incomplete, so the next readdir asks the server.
    pub fn invalidate_listing(&self, path: &[u8]) {
        let _ = self.db.run("UPDATE nodes SET listing = 0, fetched_at = 0 WHERE path = ?1", [path]);
    }

    /// Delete an object if nothing refers to it any more (its file goes
    /// after the commit).
    pub fn release_object(&self, id: u64) {
        if self.cache.is_frozen(id) || self.cache.is_open(id) {
            return;
        }
        let used: bool = self
            .db
            .row("SELECT EXISTS(SELECT 1 FROM nodes WHERE object = ?1)", [id as i64], |r| r.get(0))
            .unwrap_or(true);
        if !used {
            let _ = self.db.run("DELETE FROM objects WHERE id = ?1", [id as i64]);
            let _ = self.db.run("DELETE FROM partial WHERE object = ?1", [id as i64]);
            self.unlink.borrow_mut().push(id);
        }
    }

    /// A queued change is done: drop it (and its object, unless still used).
    pub fn remove_op(&self, id: u64, op: &Op) {
        let _ = self.db.run("DELETE FROM queue WHERE id = ?1", [id as i64]);
        let _ = self.db.run("DELETE FROM patches WHERE op = ?1", [id as i64]);
        if let Some(object) = op.object() {
            {
                let mut frozen = self.cache.frozen.lock().unwrap();
                if let Some(n) = frozen.get_mut(&object) {
                    *n -= 1;
                    if *n == 0 {
                        frozen.remove(&object);
                    }
                }
            }
            self.release_object(object);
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
    fn second_open_of_same_cache_is_refused() {
        let (c, dir) = temp_cache();
        assert!(Cache::open(&dir, 1 << 30).is_err());
        drop(c);
        let _ = fs::remove_dir_all(dir);
    }
}
