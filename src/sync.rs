//! The uploader: applies the queue of local changes to the server.
//!
//! Every change carries an `order` and the server runs them in that order.
//! Up to `window` (--max-inflight) are in flight at once. A change waits
//! only for earlier changes to a related path (the same path, or one inside
//! the other); unrelated changes may overtake it, since they commute.
//!
//! Changes were made locally, maybe offline, against the cache's view of
//! the server. They say what they expect to find (the version an upload or
//! delete started from, whether a rename's destination was free), so that
//! anything changed or created on the server meanwhile is never clobbered:
//!
//! * an upload over a changed file follows --on-conflict;
//! * a delete of a file changed on the server is skipped (the file stays);
//! * a create, or a rename, onto a name that was taken meanwhile puts the
//!   client's item under a conflict name instead, and later queued changes
//!   to it are redirected there;
//! * a directory created on both sides is merged.
//!
//! After a conflict, the affected directories are re-read from the server
//! once the queue is empty.

use crate::cache::{now_ms, Cache, Node, Op, Tx, LOCAL_INO};
use crate::client::{Rpc, Seen};
use crate::proto::{self, ConflictPolicy, Guard, Kind, Patch, Request, Response, Version};
use futures_util::stream::{self, FuturesUnordered, StreamExt};
use futures_util::FutureExt;
use foldhash::{HashMap, HashMapExt, HashSet, HashSetExt};
use std::collections::VecDeque;
use std::fs::File;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{oneshot, watch, Notify};

pub type OpResult = Result<Response, i32>;

/// Uploads up to this size go in one request.
const INLINE_MAX: u64 = 4 << 20;
/// Larger uploads are staged on the server in pieces of this size,
/// this many at a time.
const CHUNK: u64 = 4 << 20;
const STAGE_PARALLEL: usize = 4;
/// How many queued changes to consider at once when looking for ones that
/// can go ahead of a change that has to wait.
const LOOKAHEAD: usize = 1024;
/// Finished changes recorded in the cache together, in one transaction (as
/// many as have completed, up to this many). Larger batches commit less
/// often but hold the cache's lock longer, delaying file operations.
const FINISH_BATCH: usize = 32;
/// Queued changes handed to the dispatcher in memory at most; beyond this
/// it reads them from the cache (bounding memory for a huge backlog).
const UNLOADED_MAX: usize = 100_000;

/// How a change ended, beyond the server's answer.
struct Done {
    result: OpResult,
    /// The client's item was placed here instead (its name was taken).
    moved_to: Option<Vec<u8>>,
    /// A directory created here was merged with one created on the server.
    merged: bool,
    /// How the server answered (see `Seen`), when it did directly.
    seen: Option<Seen>,
}

impl From<OpResult> for Done {
    fn from(result: OpResult) -> Self {
        Done { result, moved_to: None, merged: false, seen: None }
    }
}

/// Called when one of our changes is done on the server, with its reply.
pub type OnDone = Box<dyn Fn(&Op, &Response, Seen) + Send + Sync>;

pub struct Uploader {
    on_done: std::sync::OnceLock<OnDone>,
    cache: Arc<Cache>,
    rpc: Arc<Rpc>,
    policy: ConflictPolicy,
    wake: Notify,
    waiters: Mutex<HashMap<u64, oneshot::Sender<OpResult>>>,
    /// Paths of unfinished queued changes (with counts). The cache is ahead
    /// of the server for these.
    pending: Mutex<HashMap<Vec<u8>, usize>>,
    /// The subset that change names (create, delete, rename...): the server
    /// may not have anything below these yet, or has it elsewhere. (A queued
    /// chmod of a directory says nothing about its entries.)
    pending_names: Mutex<HashMap<Vec<u8>, usize>>,
    /// Unfinished queued changes per item (nid), with counts. A change that
    /// finishes while newer ones to its item are still queued must not put
    /// the server's (older) attributes over the newer local ones.
    pending_nodes: Mutex<HashMap<u64, usize>>,
    /// The same per file (identity: server inode number, or a stand-in),
    /// for hard links: a change through one name is newer than an answer
    /// about another. Recorded when queued (an unlink's name is gone from
    /// the cache by the time it finishes).
    pending_files: Mutex<PendingFiles>,
    /// Every change with an id up to this one is finished.
    finished: watch::Sender<u64>,
    last_enqueued: AtomicU64,
    /// Changes with an id up to this one were queued by an earlier mount.
    replay_upto: u64,
    window: usize,
    /// Changes queued but not yet loaded by the dispatcher. Changes after
    /// still be merged (attribute changes) without anyone noticing.
    unloaded: Mutex<Unloaded>,
    /// The next place in the server's order. Taken when a change is ready
    /// to be applied (an upload: once its data is staged), so a big upload
    /// doesn't hold up unrelated changes behind it. Related changes are
    /// never in flight together, so they still get increasing numbers.
    next_order: AtomicU64,
    /// The latest server version seen for each node, including nodes since
    /// deleted locally, whose queued delete still needs it.
    versions: Mutex<HashMap<u64, Version>>,
    /// The newest server version seen of each server inode, through any of
    /// its names (see `version_of`).
    file_versions: Mutex<HashMap<u64, Version>>,
    /// Local path prefix -> where that item really is on the server, after
    /// it had to go under a conflict name. Applied to later changes.
    redirects: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
    /// Paths to re-read from the server once the queue is empty.
    resync: Mutex<HashSet<Vec<u8>>>,
    /// When each path last had a queued change applied on the server. A
    /// server answer to a request sent before then may predate that change,
    /// and must not overwrite what the cache learned from it.
    applied_at: Mutex<HashMap<Vec<u8>, std::time::Instant>>,
    /// The same for changes to names, which also affect everything below.
    names_applied_at: Mutex<HashMap<Vec<u8>, std::time::Instant>>,
    /// The same per file (identity, as in `pending_files`): a change made
    /// through one of its names makes answers about the others out of date.
    files_applied_at: Mutex<HashMap<u64, std::time::Instant>>,
}

#[derive(Default)]
struct PendingFiles {
    counts: HashMap<u64, usize>,
    /// Queued change -> the files it concerns.
    by_op: HashMap<u64, Vec<u64>>,
    /// Stand-in identity -> the server inode number it turned out to be.
    aliases: HashMap<u64, u64>,
    /// The same, not yet taken by `take_adopted`.
    adopted: Vec<(u64, u64)>,
}

impl PendingFiles {
    fn resolve(&self, mut file: u64) -> u64 {
        while let Some(&real) = self.aliases.get(&file) {
            file = real;
        }
        file
    }
}

/// The queue between `push` and the dispatcher. New changes are handed over
/// here in memory, so the dispatcher doesn't read back from the cache what
/// was just written to it; the cache's copy is for surviving a restart.
struct Unloaded {
    /// The last change the dispatcher has taken. Changes after it may still
    /// be merged (attribute changes) without anyone noticing.
    loaded: u64,
    /// Every queued change after `loaded`, in order, if `complete`.
    ops: VecDeque<(u64, Op)>,
    /// Whether `ops` is the whole rest of the queue. If not (too many piled
    /// up), the dispatcher reads them from the cache until it catches up.
    complete: bool,
}

impl Uploader {
    /// `window`: changes in flight at once (QUIC allows 100 concurrent
    /// streams per connection, some needed for other requests).
    pub fn start(cache: Arc<Cache>, rpc: Arc<Rpc>, policy: ConflictPolicy, window: usize) -> Arc<Self> {
        let queued = cache.ops_after(0, usize::MAX);
        let mut pending = HashMap::new();
        let mut pending_names = HashMap::new();
        let mut pending_nodes: HashMap<u64, usize> = HashMap::new();
        for (_, op) in &queued {
            for n in op_nodes(op) {
                *pending_nodes.entry(n).or_insert(0) += 1;
            }
            for p in op.path_slices() {
                count_in(&mut pending, p);
            }
            for p in names_changed(op) {
                count_in(&mut pending_names, p);
            }
        }
        let last = cache.last_op_id();
        let finished_upto = queued.first().map_or(last, |(id, _)| id - 1);
        if !queued.is_empty() {
            say!("moshfs: resuming {} queued change(s) from the last mount", queued.len());
        }
        let uploader = Arc::new(Uploader {
            on_done: std::sync::OnceLock::new(),
            cache,
            rpc,
            policy,
            wake: Notify::new(),
            waiters: Mutex::new(HashMap::new()),
            pending: Mutex::new(pending),
            pending_names: Mutex::new(pending_names),
            pending_nodes: Mutex::new(pending_nodes),
            pending_files: Mutex::new(PendingFiles::default()),
            finished: watch::channel(finished_upto).0,
            last_enqueued: AtomicU64::new(last),
            replay_upto: last,
            window: window.clamp(1, 192),
            next_order: AtomicU64::new(1),
            unloaded: Mutex::new(Unloaded {
                loaded: finished_upto,
                complete: queued.len() <= UNLOADED_MAX,
                ops: if queued.len() <= UNLOADED_MAX { queued.into_iter().collect() } else { VecDeque::new() },
            }),
            versions: Mutex::new(HashMap::new()),
            file_versions: Mutex::new(HashMap::new()),
            redirects: Mutex::new(Vec::new()),
            resync: Mutex::new(HashSet::new()),
            applied_at: Mutex::new(HashMap::new()),
            names_applied_at: Mutex::new(HashMap::new()),
            files_applied_at: Mutex::new(HashMap::new()),
        });
        tokio::spawn(uploader.clone().run(finished_upto));
        uploader
    }

    /// Have `f` called as each change is done (see `OnDone`).
    pub fn on_done(&self, f: OnDone) {
        let _ = self.on_done.set(f);
    }

    /// Queue a change; returns its id.
    pub fn enqueue(&self, op: Op) -> u64 {
        self.enqueue_upload(op, None)
    }

    /// Queue an attribute change. If the last queued change is an attribute
    /// change to the same item that the dispatcher hasn't picked up yet, fold
    /// this one into it: `cp -a` makes three or four per file (chown, chmod,
    /// times), and each would cost a round trip of its own.
    pub fn enqueue_setattr(&self, op: Op) -> u64 {
        let Op::Request { request: Request::SetAttr { path, mode, uid, gid, size, atime, mtime, .. }, node, .. } = &op
        else {
            return self.enqueue(op);
        };
        {
            // Holding `pending` keeps any other change from being queued
            // meanwhile (as `push` does), and holding `unloaded` keeps the
            // dispatcher from taking the last one.
            let _pending = self.pending.lock().unwrap();
            let mut unloaded = self.unloaded.lock().unwrap();
            let last = if unloaded.complete {
                unloaded.ops.back().map(|(id, op)| (*id, op.clone()))
            } else {
                let last = self.cache.last_op_id();
                (last > unloaded.loaded).then(|| self.cache.op(last).map(|op| (last, op))).flatten()
            };
            if let Some((
                last,
                Op::Request { request: Request::SetAttr { path: p, fh, mode: m, uid: u, gid: g, size: s, atime: a, mtime: t }, node: n, other },
            )) = last
            {
                if p == *path && n == *node {
                    let merged = Op::Request {
                        request: Request::SetAttr {
                            path: p,
                            fh,
                            mode: mode.or(m),
                            uid: uid.or(u),
                            gid: gid.or(g),
                            size: size.or(s),
                            atime: atime.or(a),
                            mtime: mtime.or(t),
                        },
                        node: n,
                        other,
                    };
                    self.cache.replace_op(last, &merged);
                    if let Some(back) = unloaded.ops.back_mut().filter(|(id, _)| *id == last) {
                        back.1 = merged;
                    }
                    return last;
                }
            }
        }
        self.enqueue(op)
    }

    /// Queue an upload, with the parts of the file that changed if known.
    pub fn enqueue_upload(&self, op: Op, patch: Option<Patch>) -> u64 {
        let id = self.push(op, patch.as_ref());
        self.wake.notify_one();
        id
    }

    /// Queue a change and wait for the server's answer.
    pub async fn enqueue_and_wait(&self, op: Op) -> OpResult {
        let (tx, rx) = oneshot::channel();
        {
            // Hold the waiter lock across queueing so the result can't
            // arrive before the waiter is registered.
            let mut waiters = self.waiters.lock().unwrap();
            let id = self.push(op, None);
            waiters.insert(id, tx);
        }
        self.wake.notify_one();
        rx.await.unwrap_or(Err(libc::EIO))
    }

    fn push(&self, op: Op, patch: Option<&Patch>) -> u64 {
        // Hold the pending lock across queueing: the uploader may pick the
        // change up as soon as its row exists, and its `finish` (which takes
        // this lock first) must see the counts and last id already updated.
        let mut pending = self.pending.lock().unwrap();
        let id = self.cache.push_op(&op, patch);
        self.last_enqueued.fetch_max(id, Ordering::SeqCst);
        for p in op.path_slices() {
            count_in(&mut pending, p);
        }
        let mut names = self.pending_names.lock().unwrap();
        for p in names_changed(&op) {
            count_in(&mut names, p);
        }
        drop(names);
        {
            let mut nodes = self.pending_nodes.lock().unwrap();
            for n in op_nodes(&op) {
                *nodes.entry(n).or_insert(0) += 1;
            }
        }
        let mut files: Vec<u64> = op_nodes(&op)
            .into_iter()
            .filter_map(|n| self.cache.get_by_nid(n))
            .filter(|(_, n)| n.attr.kind != Kind::Dir && n.attr.ino != 0)
            .map(|(_, n)| n.attr.ino)
            .collect();
        files.dedup();
        if !files.is_empty() {
            let mut pf = self.pending_files.lock().unwrap();
            let files: Vec<u64> = files.into_iter().map(|f| pf.resolve(f)).collect();
            for &f in &files {
                *pf.counts.entry(f).or_insert(0) += 1;
            }
            pf.by_op.insert(id, files);
        }
        // Still holding `pending`, so changes arrive here in queue order.
        let mut unloaded = self.unloaded.lock().unwrap();
        // (The dispatcher may have read it from the cache already.)
        if unloaded.complete && id > unloaded.loaded {
            if unloaded.ops.len() < UNLOADED_MAX {
                unloaded.ops.push_back((id, op));
            } else {
                // Too many waiting: leave them to be read from the cache.
                unloaded.ops.clear();
                unloaded.complete = false;
            }
        }
        id
    }

    /// The last server version known for a node that is about to leave the
    /// cache (deleted, or replaced by a rename) while changes to it are
    /// still queued: an upload queued before the delete still needs it.
    pub fn remember_version(&self, nid: u64, version: Option<Version>) {
        if let Some(v) = version {
            self.note_version(nid, v);
        }
    }

    /// Whether one of our changes to the file with identity `file` (through
    /// any of its names) is queued, or was applied on the server after
    /// `since`: then a server answer about it sent at `since` may be out of
    /// date (its link count, say).
    pub fn file_changed_since(&self, file: u64, since: std::time::Instant) -> bool {
        if file == 0 {
            return false;
        }
        let file = {
            let pf = self.pending_files.lock().unwrap();
            let file = pf.resolve(file);
            if pf.counts.contains_key(&file) {
                return true;
            }
            file
        };
        self.files_applied_at.lock().unwrap().get(&file).is_some_and(|&t| t > since)
    }

    /// Whether one of our changes to `path` (or a directory above it) was
    /// applied on the server after `since`: then a server answer to a
    /// request sent at `since` may be out of date about it.
    pub fn changed_since(&self, path: &[u8], since: std::time::Instant) -> bool {
        // Any change to the path itself; for directories above it, only
        // changes to names (a chmod of the directory doesn't touch entries).
        if self.applied_at.lock().unwrap().get(path).is_some_and(|&t| t > since) {
            return true;
        }
        let names = self.names_applied_at.lock().unwrap();
        if names.is_empty() {
            return false;
        }
        let mut p = path;
        loop {
            if names.get(p).is_some_and(|&t| t > since) {
                return true;
            }
            match p.iter().rposition(|&b| b == b'/') {
                Some(i) => p = &p[..i],
                None if !p.is_empty() => p = b"",
                None => return false,
            }
        }
    }

    /// Whether a queued change concerns `path` or a directory above it (in
    /// which case the server may not even have `path` yet).
    /// Whether a queued change to names concerns `path` or a directory
    /// above it: then the server may not have `path` yet (or has it under
    /// another name), so there's no point asking it.
    pub fn is_name_pending(&self, path: &[u8]) -> bool {
        let names = self.pending_names.lock().unwrap();
        if names.is_empty() {
            return false;
        }
        let mut p = path;
        loop {
            if names.contains_key(p) {
                return true;
            }
            match p.iter().rposition(|&b| b == b'/') {
                Some(i) => p = &p[..i],
                None if !p.is_empty() => p = b"",
                None => return false,
            }
        }
    }

    /// Whether any queued change concerns `path` (so the cache is ahead of
    /// the server for it), or a change to names concerns a directory above.
    /// Stand-in identities that turned out to be server inode numbers
    /// since the last call: (stand-in, server inode number).
    pub fn take_adopted(&self) -> Vec<(u64, u64)> {
        std::mem::take(&mut self.pending_files.lock().unwrap().adopted)
    }

    pub fn is_pending(&self, path: &[u8]) -> bool {
        if self.pending.lock().unwrap().contains_key(path) {
            return true;
        }
        let names = self.pending_names.lock().unwrap();
        if names.is_empty() {
            return false;
        }
        let mut p = path;
        loop {
            match p.iter().rposition(|&b| b == b'/') {
                Some(i) => p = &p[..i],
                None if !p.is_empty() => p = b"",
                None => return false,
            }
            if names.contains_key(p) {
                return true;
            }
        }
    }

    pub fn queued(&self) -> u64 {
        self.cache.queue_len()
    }

    /// Wait until change `id` and everything before it is finished.
    pub async fn wait_finished(&self, id: u64) {
        let mut rx = self.finished.subscribe();
        let _ = rx.wait_for(|&done| done >= id).await;
    }

    /// Wait until no queued change touches `path` or a directory above it.
    pub async fn wait_path_idle(&self, path: &[u8]) {
        let mut rx = self.finished.subscribe();
        while self.is_pending(path) {
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    /// Wait until the whole queue is uploaded.
    pub async fn drain(&self) {
        self.wait_finished(self.last_enqueued.load(Ordering::SeqCst)).await;
    }

    async fn run(self: Arc<Self>, _start: u64) {
        let mut inflight = FuturesUnordered::new();
        let mut inflight_paths: HashMap<u64, Vec<Vec<u8>>> = HashMap::new();
        let mut in_flight = Blocked::default();
        let mut held: Vec<(u64, Op, Vec<Vec<u8>>)> = Vec::new();
        loop {
            // Only look at the queue if something was added since.
            {
                let mut unloaded = self.unloaded.lock().unwrap();
                let mut taken = Vec::new();
                if unloaded.complete {
                    while held.len() + taken.len() < LOOKAHEAD {
                        let Some((id, op)) = unloaded.ops.pop_front() else { break };
                        unloaded.loaded = id;
                        taken.push((id, op));
                    }
                } else if held.len() < LOOKAHEAD && self.last_enqueued.load(Ordering::SeqCst) > unloaded.loaded {
                    taken = self.cache.ops_after(unloaded.loaded, LOOKAHEAD - held.len());
                    if let Some((id, _)) = taken.last() {
                        unloaded.loaded = *id;
                    }
                    // Caught up: from now on `push` hands changes over again.
                    // (One queued meanwhile and not read has a higher id
                    // than `loaded`, so `push` will still add it.)
                    if self.last_enqueued.load(Ordering::SeqCst) <= unloaded.loaded {
                        unloaded.complete = true;
                    }
                }
                drop(unloaded);
                for (id, op) in taken {
                    let keys = self.relation_keys(&op);
                    held.push((id, op, keys));
                }
            }
            // Dispatch in queue order, skipping changes related to one in
            // flight or to an earlier skipped one (which keeps related
            // changes in order).
            // (`in_flight` is kept up to date as changes start and finish;
            // only the skipped ones are gathered anew in each pass.)
            let mut skipped = Blocked::default();
            let mut i = 0;
            while i < held.len() && inflight.len() < self.window {
                if held[i].2.iter().any(|p| in_flight.relates(p) || skipped.relates(p)) {
                    for p in &held[i].2 {
                        skipped.add(p);
                    }
                    i += 1;
                    continue;
                }
                let (id, op, paths) = held.remove(i);
                // Later changes in this same pass must wait for this one too.
                for p in &paths {
                    in_flight.add(p);
                }
                inflight_paths.insert(id, paths);
                let prepared = self.prepare(&op);
                let this = self.clone();
                inflight.push(async move {
                    let done = this.execute(id, &prepared).await;
                    (id, op, prepared, done)
                });
            }
            tokio::select! {
                Some(first) = inflight.next(), if !inflight.is_empty() => {
                    // Finish whatever else has completed too, in one go: the
                    // cache records them all in one transaction.
                    let mut batch = vec![first];
                    while batch.len() < FINISH_BATCH {
                        match inflight.next().now_or_never() {
                            Some(Some(next)) => batch.push(next),
                            _ => break,
                        }
                    }
                    for (id, ..) in &batch {
                        for p in inflight_paths.remove(id).into_iter().flatten() {
                            in_flight.remove(&p);
                        }
                    }
                    self.finish_batch(batch);
                }
                _ = self.wake.notified() => {}
            }
        }
    }

    /// What a change must be ordered against: its paths, plus the server
    /// inodes of the items it concerns, so changes made through two names of
    /// one hard-linked file (whose versions are shared) don't overtake each
    /// other either. Inodes are written as pseudo-paths no real path can be.
    fn relation_keys(&self, op: &Op) -> Vec<Vec<u8>> {
        let mut keys = op.paths();
        let nids = match op {
            Op::Store { node, .. } => [*node, 0],
            Op::Request { node, other, .. } => [*node, *other],
        };
        for nid in nids {
            if let Some(v) = self.version_of(nid).filter(|v| v.ino != 0) {
                keys.push(format!("\0ino/{}", v.ino).into_bytes());
            }
            // Also the file's identity in the cache, which every name of it
            // shares even before the server has it (a stand-in then): a
            // change through one name must not overtake one through another
            // (an unlink would expect the version before an upload).
            if let Some(ino) = self.cache.get_by_nid(nid).map(|(_, n)| n.attr.ino).filter(|&i| i != 0) {
                let key = format!("\0ino/{ino}").into_bytes();
                if !keys.contains(&key) {
                    keys.push(key);
                }
            }
        }
        keys
    }

    /// The latest server version known for a node.
    fn version_of(&self, nid: u64) -> Option<Version> {
        if nid == 0 {
            return None;
        }
        let known = self
            .cache
            .get_by_nid(nid)
            .and_then(|(_, n)| n.version)
            .or_else(|| self.versions.lock().unwrap().get(&nid).copied())?;
        // Our own changes through another name of the same file (a hard
        // link: one server inode) may have moved it on since: the newest
        // version of the file seen is the one to expect. (ctime moves on
        // with every change.)
        let file = self.file_versions.lock().unwrap().get(&known.ino).copied();
        Some(match file {
            Some(f) if f.ctime > known.ctime => f,
            _ => known,
        })
    }

    /// Where a local path is on the server, after any redirects.
    fn rewrite(&self, path: &[u8]) -> Vec<u8> {
        for (from, to) in self.redirects.lock().unwrap().iter().rev() {
            if path == from.as_slice() {
                return to.clone();
            }
            if path.len() > from.len() && path.starts_with(from) && path[from.len()] == b'/' {
                let mut p = to.clone();
                p.extend_from_slice(&path[from.len()..]);
                return p;
            }
        }
        path.to_vec()
    }

    /// The change as it should go to the server now: paths redirected, and
    /// expectations that weren't known when it was queued filled in.
    fn prepare(&self, op: &Op) -> Op {
        let rw = |p: &Vec<u8>| self.rewrite(p);
        match op {
            Op::Store { path, object, node } => Op::Store { path: rw(path), object: *object, node: *node },
            Op::Request { request, node, other } => {
                let mut r = request.clone();
                match &mut r {
                    // Expect the latest version known now, not when the change
                    // was queued: earlier queued changes (an upload, a hard
                    // link) may have changed it since, and that's not a conflict.
                    Request::Unlink { path, expect } => {
                        *path = rw(path);
                        *expect = self.version_of(*node).or(*expect);
                    }
                    Request::Rename { from, to, to_guard, .. } => {
                        *from = rw(from);
                        *to = rw(to);
                        // (Only a version check is brought up to date: no
                        // check, for a directory, stays none.)
                        if matches!(to_guard, Guard::Version(_)) {
                            if let Some(v) = self.version_of(*other) {
                                *to_guard = Guard::Version(v);
                            }
                        }
                    }
                    Request::Link { from, to } => {
                        *from = rw(from);
                        *to = rw(to);
                    }
                    Request::SetAttr { path, .. }
                    | Request::Mkdir { path, .. }
                    | Request::Mknod { path, .. }
                    | Request::Rmdir { path }
                    | Request::Symlink { path, .. }
                    | Request::CreateFile { path, .. } => *path = rw(path),
                    _ => {}
                }
                Op::Request { request: r, node: *node, other: *other }
            }
        }
    }

    fn take_order(&self) -> u64 {
        self.next_order.fetch_add(1, Ordering::SeqCst)
    }

    async fn execute(&self, id: u64, op: &Op) -> Done {
        let request = match op {
            Op::Store { path, object, node } => {
                let mut seen = None;
                let result = self.store(id, path, *object, *node, &mut seen).await;
                return Done { seen, ..result.into() };
            }
            Op::Request { request, .. } => request,
        };
        let (mut result, seen) = match self.rpc.call_ordered_seen(request.clone(), Some(self.take_order())).await {
            Ok((response, seen)) => (Ok(response), Some(seen)),
            Err(e) => (Err(e), None),
        };
        if id <= self.replay_upto {
            result = self.forgive_replay(request, result).await;
        }
        match (request, result) {
            // A directory made on both sides: merge them.
            (Request::Mkdir { path, .. }, Err(libc::EEXIST)) => {
                match self.rpc.call(Request::Stat { path: path.clone() }).await {
                    Ok(Response::Attr(a)) if a.kind == Kind::Dir => {
                        Done { result: Ok(Response::Attr(a)), moved_to: None, merged: true, seen: None }
                    }
                    _ => self.place_elsewhere(request, path).await,
                }
            }
            // Someone else took the name meanwhile.
            (
                Request::CreateFile { path, .. }
                | Request::Symlink { path, .. }
                | Request::Mknod { path, .. }
                | Request::Link { to: path, .. },
                Err(libc::EEXIST),
            ) => self.place_elsewhere(request, path).await,
            (Request::Rename { to, to_guard, .. }, Err(libc::EEXIST | libc::ESTALE)) if *to_guard != Guard::Any => {
                self.place_elsewhere(request, to).await
            }
            (_, result) => Done { seen, ..result.into() },
        }
    }

    /// Redo a creating change (or a rename) under a free conflict name next
    /// to `taken`.
    async fn place_elsewhere(&self, request: &Request, taken: &[u8]) -> Done {
        let (dir, name) = match taken.iter().rposition(|&b| b == b'/') {
            Some(i) => (&taken[..=i], &taken[i + 1..]),
            None => (&b""[..], taken),
        };
        let client = crate::client::host_name();
        for n in 1..100 {
            let mut alt = dir.to_vec();
            alt.extend_from_slice(&proto::conflict_name(name, &client, n));
            let mut r = request.clone();
            match &mut r {
                Request::CreateFile { path, .. }
                | Request::Symlink { path, .. }
                | Request::Mknod { path, .. }
                | Request::Mkdir { path, .. }
                | Request::Link { to: path, .. } => *path = alt.clone(),
                Request::Rename { to, to_guard, .. } => {
                    *to = alt.clone();
                    *to_guard = Guard::Absent;
                }
                _ => return Err(libc::EEXIST).into(),
            }
            // Not ordered: everything that depends on this waits for it anyway.
            match self.rpc.call(r).await {
                Err(libc::EEXIST) => continue,
                Ok(response) => return Done { result: Ok(response), moved_to: Some(alt), merged: false, seen: None },
                // It didn't land anywhere: no redirect to a name that doesn't exist.
                Err(e) => return Err(e).into(),
            }
        }
        Err(libc::EEXIST).into()
    }

    async fn store(&self, id: u64, path: &[u8], object: u64, node: u64, seen: &mut Option<Seen>) -> OpResult {
        let cached = if node != 0 { self.cache.get_by_nid(node).map(|(_, n)| n) } else { self.cache.get(path) };
        let base = if node != 0 { self.version_of(node) } else { cached.as_ref().and_then(|n| n.version) };
        let mode = cached.as_ref().map_or(0o644, |n| u32::from(n.attr.perm));

        let prepared = (|| -> std::io::Result<_> {
            let file = File::open(self.cache.object_path(object))?;
            let meta = file.metadata()?;
            Ok((file, meta.len(), (meta.mtime(), meta.mtime_nsec() as u32)))
        })();
        let (file, len, mtime) = match prepared {
            Ok(p) => p,
            Err(e) => {
                say!("moshfs: cached content for {} is missing: {e}", String::from_utf8_lossy(path));
                return Err(libc::EIO);
            }
        };
        let commit = |id: Option<u64>, inline: Option<Vec<u8>>, len: u64, patch: Option<Patch>| Request::Commit {
            path: path.to_vec(),
            id,
            inline,
            len,
            patch,
            base,
            mode,
            mtime,
            policy: self.policy,
        };

        // Send only what changed, when that's known and saves at least half.
        // It applies only on top of exactly `base`; if the server's file is
        // anything else (ESTALE), fall back to the whole content, which the
        // conflict policy needs anyway.
        let patch = self
            .cache
            .patch_of(id)
            .filter(|p| base.is_some() && p.final_len == len && p.data_len().saturating_mul(2) <= len);
        let mut ordered = true;
        if let Some(patch) = patch {
            let data_len = patch.data_len();
            let (inline, staged) = self.stage(id, &file, &patch.ranges, data_len).await?;
            let request = commit(staged, inline, data_len, Some(patch));
            match self.rpc.call_ordered_seen(request, Some(self.take_order())).await {
                // Its place in the order is used; everything that depends
                // on this upload still waits for it.
                Err(libc::ESTALE) => ordered = false,
                Ok((response, s)) => {
                    *seen = Some(s);
                    return Ok(response);
                }
                Err(e) => return Err(e),
            }
        }

        // The whole content (a fallback gets a staging id of its own).
        let staging_id = if ordered { id } else { id | 1 << 62 };
        let (inline, staged) = self.stage(staging_id, &file, &[(0, len)], len).await?;
        let order = ordered.then(|| self.take_order());
        let (response, s) = self.rpc.call_ordered_seen(commit(staged, inline, len, None), order).await?;
        *seen = Some(s);
        Ok(response)
    }

    /// Get the bytes of `ranges` of `file` (`total` in all) to the server:
    /// returned inline if small, otherwise staged there under `id`, a few
    /// pieces at a time.
    async fn stage(&self, id: u64, file: &File, ranges: &[(u64, u64)], total: u64) -> Result<(Option<Vec<u8>>, Option<u64>), i32> {
        if total <= INLINE_MAX {
            let mut data = Vec::with_capacity(total as usize);
            for &(offset, len) in ranges {
                data.extend(read_at(file, offset, len as usize));
            }
            return Ok((Some(data), None));
        }
        // Cut the ranges into CHUNK-sized pieces of the staged stream.
        let mut chunks: Vec<(u64, Vec<(u64, u64)>)> = Vec::new();
        let (mut current, mut filled, mut start) = (Vec::new(), 0u64, 0u64);
        for &(offset, len) in ranges {
            let mut done = 0;
            while done < len {
                let n = (len - done).min(CHUNK - filled);
                current.push((offset + done, n));
                filled += n;
                done += n;
                if filled == CHUNK {
                    chunks.push((start, std::mem::take(&mut current)));
                    start += CHUNK;
                    filled = 0;
                }
            }
        }
        if filled > 0 {
            chunks.push((start, current));
        }
        let mut uploads = stream::iter(chunks)
            .map(|(offset, parts)| async move {
                let mut data = Vec::with_capacity(CHUNK as usize);
                for (o, n) in parts {
                    data.extend(read_at(file, o, n as usize));
                }
                self.rpc.call(Request::Upload { id, offset, data }).await
            })
            .buffer_unordered(STAGE_PARALLEL);
        while let Some(result) = uploads.next().await {
            result?;
        }
        Ok((None, Some(id)))
    }

    /// A change queued by an earlier mount may already have been applied
    /// (the earlier mount ended before hearing back; the new server session
    /// doesn't remember). Recognise that, but only where what's there is
    /// clearly ours, so something someone else made is still a conflict.
    async fn forgive_replay(&self, request: &Request, result: OpResult) -> OpResult {
        let stat = |path: Vec<u8>| async move {
            match self.rpc.call(Request::Stat { path }).await {
                Ok(Response::Attr(a)) => Some(a),
                _ => None,
            }
        };
        let ours = |found: Option<proto::Attr>, mine: bool| match found {
            Some(a) if mine => Ok(Response::Attr(a)),
            _ => Err(libc::EEXIST),
        };
        match (request, result) {
            (Request::Unlink { .. } | Request::Rmdir { .. }, Err(libc::ENOENT)) => Ok(Response::Ok),
            // Our create makes an empty file; its content comes in a later upload.
            (Request::CreateFile { path, .. }, Err(libc::EEXIST)) => {
                let a = stat(path.clone()).await;
                let mine = a.as_ref().is_some_and(|a| a.kind == Kind::File && a.size == 0);
                ours(a, mine)
            }
            (Request::Symlink { path, target }, Err(libc::EEXIST)) => {
                let same = matches!(self.rpc.call(Request::ReadLink { path: path.clone() }).await,
                    Ok(Response::Link(t)) if t == *target);
                ours(stat(path.clone()).await, same)
            }
            (Request::Mknod { path, mode, .. }, Err(libc::EEXIST)) => {
                let a = stat(path.clone()).await;
                let kind = match mode & libc::S_IFMT {
                    libc::S_IFIFO => Kind::NamedPipe,
                    libc::S_IFCHR => Kind::CharDevice,
                    libc::S_IFBLK => Kind::BlockDevice,
                    libc::S_IFSOCK => Kind::Socket,
                    _ => Kind::File,
                };
                let mine = a.as_ref().is_some_and(|a| a.kind == kind);
                ours(a, mine)
            }
            (Request::Link { from, to }, Err(libc::EEXIST)) => {
                let (source, target) = (stat(from.clone()).await, stat(to.clone()).await);
                let mine = matches!((&source, &target), (Some(s), Some(t)) if s.ino == t.ino);
                ours(target, mine)
            }
            // Already renamed: the source is gone and the destination exists.
            (Request::Rename { from, to, .. }, Err(e @ (libc::ENOENT | libc::EEXIST | libc::ESTALE))) => {
                if stat(from.clone()).await.is_none() {
                    if let Some(a) = stat(to.clone()).await {
                        return Ok(Response::Attr(a));
                    }
                }
                Err(e)
            }
            (_, result) => result,
        }
    }

    /// Record a finished change in the cache, then tell whoever waits on it.
    /// Record finished changes: in the cache, all in one transaction, then
    /// in memory, then wake whoever waits for them.
    fn finish_batch(&self, batch: Vec<(u64, Op, Op, Done)>) {
        // Taken before the transaction: `enqueue_and_wait` holds this lock
        // while queueing, which takes the cache's lock.
        let waiters: Vec<Option<oneshot::Sender<OpResult>>> = {
            let mut waiters = self.waiters.lock().unwrap();
            batch.iter().map(|(id, ..)| waiters.remove(id)).collect()
        };
        // Whether newer changes to each item are still queued (read before
        // the transaction: `push` holds this lock's neighbours while taking
        // the cache's).
        let newer: Vec<bool> = {
            let nodes = self.pending_nodes.lock().unwrap();
            let pf = self.pending_files.lock().unwrap();
            batch
                .iter()
                .map(|(id, op, ..)| {
                    op_nodes(op).iter().any(|n| nodes.get(n).is_some_and(|&c| c > 1))
                        || pf.by_op.get(id).is_some_and(|files| {
                            files.iter().any(|&f| pf.counts.get(&pf.resolve(f)).is_some_and(|&c| c > 1))
                        })
                })
                .collect()
        };
        self.cache.write(|tx| {
            for (((id, op, prepared, done), waiter), newer) in batch.iter().zip(&waiters).zip(&newer) {
                self.finish_in_cache(tx, *id, op, prepared, done, waiter.is_some(), *newer);
            }
        });
        {
            let mut nodes = self.pending_nodes.lock().unwrap();
            for (_, op, ..) in &batch {
                for node in op_nodes(op) {
                    if let Some(n) = nodes.get_mut(&node) {
                        *n -= 1;
                        if *n == 0 {
                            nodes.remove(&node);
                        }
                    }
                }
            }
            let mut pf = self.pending_files.lock().unwrap();
            for (id, ..) in &batch {
                for f in pf.by_op.remove(id).unwrap_or_default() {
                    let f = pf.resolve(f);
                    if let Some(n) = pf.counts.get_mut(&f) {
                        *n -= 1;
                        if *n == 0 {
                            pf.counts.remove(&f);
                        }
                    }
                }
            }
        }
        // After the commit, and outside the transaction: `push` holds the
        // pending lock while queueing, which takes the cache's lock.
        for (_, op, ..) in &batch {
        {
                let mut pending = self.pending.lock().unwrap();
                for p in op.path_slices() {
                    count_out(&mut pending, p);
                }
                let mut names = self.pending_names.lock().unwrap();
                for p in names_changed(op) {
                    count_out(&mut names, p);
                }
            }
    
        }
        if let Some(f) = self.on_done.get() {
            for (_, op, prepared, done) in &batch {
                // Only as made: not under another name, nor merged.
                let as_made = done.moved_to.is_none() && !done.merged && op.paths() == prepared.paths();
                if let (Ok(response), Some(seen), true) = (&done.result, done.seen, as_made) {
                    f(op, response, seen);
                }
            }
        }
        // Read the last id before looking at the queue: a change queued in
        // between then has a higher id and must not count as finished.
        let last = self.last_enqueued.load(Ordering::SeqCst);
        let first = self.cache.first_op_id();
        if first.is_none() {
            self.queue_emptied();
        }
        let upto = first.map_or(last, |f| f - 1);
        self.finished.send_replace(upto);
        for ((.., done), waiter) in batch.into_iter().zip(waiters) {
            if let Some(waiter) = waiter {
                let _ = waiter.send(done.result);
            }
        }
    }

    /// The cache's side of finishing one change. Inside the batch's
    /// transaction: every cache access goes through `tx`, and only locks
    /// never held while taking the cache's lock may be taken here.
    /// `newer`: newer changes to the item are still queued, so its local
    /// attributes are ahead of the server's.
    #[allow(clippy::too_many_arguments)]
    fn finish_in_cache(&self, tx: &Tx<'_>, id: u64, op: &Op, prepared: &Op, done: &Done, has_waiter: bool, newer: bool) {
        let show = |p: &[u8]| String::from_utf8_lossy(p).into_owned();

        match (op, prepared, &done.result) {
            (
                Op::Store { path, object, node },
                Op::Store { path: server_path, .. },
                Ok(Response::Committed { attr, conflict, .. }),
            ) => match conflict {
                None => {
                    self.note_version(*node, attr.version());
                    self.adopt_server_ino(tx, *node, path, attr.ino);
                    self.update_other_links(tx, *node, path, attr, Some(*object), newer);
                    self.update_node(tx, *node, path, |n| {
                        n.version = Some(attr.version());
                        n.fetched_at = now_ms();
                        if n.object == Some(*object) {
                            // No newer local content: the server is now in sync
                            // (and its attributes too, unless newer changes to
                            // them are queued).
                            n.dirty = false;
                            n.attr = merge_attrs(&n.attr, attr, false, newer);
                        }
                    });
                }
                Some(copy) => {
                    say!(
                        "moshfs: CONFLICT: {} was changed on the server since your edit; \
                         your version was saved next to it as {}",
                        show(server_path),
                        show(copy)
                    );
                    // Show the server's version from now on.
                    self.update_node(tx, *node, path, |n| {
                        if n.object == Some(*object) {
                            n.object = None;
                            n.dirty = false;
                        }
                        n.fetched_at = 0;
                    });
                    self.resync_later(path);
                }
            },
            (Op::Store { path, object, node }, Op::Store { path: server_path, .. }, Err(errno)) => {
                let saved = self.recover(server_path, *object);
                say!(
                    "moshfs: ERROR: could not upload {}: {}; your version is saved as {}",
                    show(server_path),
                    std::io::Error::from_raw_os_error(*errno),
                    saved
                );
                self.update_node(tx, *node, path, |n| {
                    if n.object == Some(*object) {
                        n.object = None;
                        n.dirty = false;
                    }
                    n.fetched_at = 0;
                });
                self.resync_later(path);
            }
            (Op::Request { .. }, _, Ok(response)) => {
                self.apply(tx, op, response, done, newer);
                if let (
                    Op::Request { request: Request::Rename { from, to, .. }, .. },
                    Op::Request { request: Request::Rename { from: sfrom, to: sto, .. }, .. },
                ) = (op, prepared)
                {
                    // An item placed under a conflict name moves with its
                    // directory: keep redirecting later changes to it.
                    for (local, alt) in self.redirects.lock().unwrap().iter_mut() {
                        if let Some(moved) = move_prefix(local, from, to) {
                            *local = moved;
                        }
                        if let Some(moved) = move_prefix(alt, sfrom, sto) {
                            *alt = moved;
                        }
                    }
                }
            }
            (Op::Request { request, .. }, Op::Request { request: sent, .. }, Err(errno)) => {
                self.report_failure(request, sent, *errno, has_waiter)
            }
            _ => {}
        }

        if let Some(alt) = &done.moved_to {
            if let Some(local) = op.paths().last() {
                let what = match op {
                    Op::Request { request: Request::Rename { .. }, .. } => "renamed",
                    _ => "created",
                };
                say!(
                    "moshfs: CONFLICT: {} was taken on the server meanwhile; your item was {what} as {} instead",
                    show(local),
                    show(alt)
                );
                self.redirects.lock().unwrap().push((local.clone(), alt.clone()));
                self.resync_later(local);
                self.resync_later(alt);
            }
        }

        tx.remove_op(id, op);
        {
            let now = std::time::Instant::now();
            let recent = |t: &std::time::Instant| now.duration_since(*t) < std::time::Duration::from_secs(600);
            let mut applied = self.applied_at.lock().unwrap();
            if applied.len() > 100_000 {
                // Requests are never outstanding that long.
                applied.retain(|_, t| recent(t));
            }
            for p in op.path_slices() {
                stamp(&mut applied, p, now);
            }
            let mut names = self.names_applied_at.lock().unwrap();
            if names.len() > 100_000 {
                names.retain(|_, t| recent(t));
            }
            for p in names_changed(op) {
                stamp(&mut names, p, now);
            }
            drop(names);
            let files: Vec<u64> = {
                let pf = self.pending_files.lock().unwrap();
                pf.by_op.get(&id).map(|fs| fs.iter().map(|&f| pf.resolve(f)).collect()).unwrap_or_default()
            };
            if !files.is_empty() {
                let mut by_file = self.files_applied_at.lock().unwrap();
                if by_file.len() > 100_000 {
                    by_file.retain(|_, t| recent(t));
                }
                for f in files {
                    by_file.insert(f, now);
                }
            }
        }
    }

    /// Update a node by nid (wherever it is now), or by path for changes
    /// that weren't made against a cached node.
    fn update_node(&self, tx: &Tx<'_>, nid: u64, path: &[u8], f: impl FnOnce(&mut Node)) {
        if nid != 0 {
            tx.update_by_nid(nid, f);
        } else {
            tx.update(path, f);
        }
    }

    /// Other names of the same file (hard links) changed too: their link
    /// count, times, and maybe content.
    /// A file linked before it reached the server has a stand-in identity
    /// (cache::LOCAL_INO) under all its names; once the server tells its
    /// inode number, they all take it, so they stay one file.
    fn adopt_server_ino(&self, tx: &Tx<'_>, nid: u64, path: &[u8], server_ino: u64) {
        let known = if nid != 0 { tx.get_by_nid(nid).map(|(_, n)| n) } else { tx.get(path) };
        if let Some(stand_in) = known.map(|n| n.attr.ino).filter(|&i| i & LOCAL_INO != 0 && i != server_ino) {
            if server_ino != 0 {
                tx.update_by_ino(stand_in, 0, |n| n.attr.ino = server_ino);
                // (A leaf lock: never held while taking another.)
                let mut pf = self.pending_files.lock().unwrap();
                pf.aliases.insert(stand_in, server_ino);
                pf.adopted.push((stand_in, server_ino));
                if let Some(n) = pf.counts.remove(&stand_in) {
                    *pf.counts.entry(server_ino).or_insert(0) += n;
                }
            }
        }
    }

    /// Other names of the same file (hard links) changed too: their link
    /// count, times, and maybe content. `uploaded`: the content just
    /// uploaded, which names sharing it now have on the server too.
    fn update_other_links(&self, tx: &Tx<'_>, nid: u64, path: &[u8], attr: &proto::Attr, uploaded: Option<u64>, newer: bool) {
        let this = if nid != 0 { nid } else { tx.get(path).map_or(0, |n| n.nid) };
        // Every name holding exactly the content just uploaded is in step
        // with the server now, whatever it knows of it yet (a name linked
        // while the upload was on its way has a stand-in inode number, and
        // the server may not have the link yet).
        // Its content attributes are the server's now: until marked clean,
        // its size came from the content file; after, from the node, which
        // still has the size from before the write.
        if let Some(object) = uploaded {
            tx.update_by_object(object, this, |n| {
                n.dirty = false;
                n.version = Some(attr.version());
                n.attr.size = attr.size;
                n.attr.blocks = attr.blocks;
                n.attr.mtime = attr.mtime;
            });
        }
        // (Anything but a directory can have several names: symlinks,
        // devices and FIFOs too.)
        if attr.kind == Kind::Dir || attr.nlink < 2 {
            return;
        }
        // The cached content this name has, which names sharing it have too
        // (so any change made to it here is theirs already).
        let shared = tx.get_by_nid(this).and_then(|(_, n)| n.object);
        tx.update_by_ino(attr.ino, this, |n| {
            if uploaded.is_some() && n.object == uploaded {
                n.dirty = false; // the same content, now on the server
            } else if n.dirty {
                n.version = Some(attr.version());
                return;
            } else if !(n.object.is_some() && n.object == shared)
                && !n.version.is_some_and(|v| v.same_content(&attr.version()))
            {
                // The server's content may not be the one this name has
                // cached, separately: refetch. (Names sharing the changed
                // copy keep it, whatever changed: a new mtime from `touch`
                // isn't new content, and dropping it would leave the file
                // uncached, unreadable offline.)
                n.object = None;
            }
            n.version = Some(attr.version());
            n.attr = merge_attrs(&n.attr, attr, false, newer);
        });
    }

    fn note_version(&self, nid: u64, version: Version) {
        if nid != 0 {
            self.versions.lock().unwrap().insert(nid, version);
        }
        if version.ino != 0 {
            let mut files = self.file_versions.lock().unwrap();
            let newer = files.get(&version.ino).is_none_or(|v| version.ctime >= v.ctime);
            if newer {
                files.insert(version.ino, version);
            }
        }
    }

    /// Re-read `path`'s directory from the server once the queue is empty.
    fn resync_later(&self, path: &[u8]) {
        let mut resync = self.resync.lock().unwrap();
        resync.insert(path.to_vec());
        if let Some(parent) = parent_of(path) {
            resync.insert(parent);
        }
    }

    /// Nothing is queued: the server has everything, so redirects are no
    /// longer needed, and the cache can be brought back in line with the
    /// server wherever a conflict made them differ.
    fn queue_emptied(&self) {
        self.redirects.lock().unwrap().clear();
        self.versions.lock().unwrap().clear();
        self.file_versions.lock().unwrap().clear();
        self.pending_files.lock().unwrap().aliases.clear();
        // Taken out first: the resync lock is taken inside transactions, so
        // it must not be held while starting one.
        let resync: Vec<Vec<u8>> = self.resync.lock().unwrap().drain().collect();
        if !resync.is_empty() {
            self.cache.write(|tx| {
                for path in &resync {
                    tx.invalidate_listing(path);
                    tx.update(path, |n| n.fetched_at = 0);
                }
            });
        }
    }

    /// Bring the cache in line with a change the server has applied. Items
    /// are found by nid, since local changes may have moved them since.
    fn apply(&self, tx: &Tx<'_>, op: &Op, response: &Response, done: &Done, newer: bool) {
        let Op::Request { request, node, other } = op else { return };
        let (node, other) = (*node, *other);
        let now = now_ms();
        let attr = match response {
            Response::Attr(a) => Some(a),
            _ => None,
        };
        if let Some(a) = attr {
            self.note_version(node, a.version());
            let path = op.paths().last().cloned().unwrap_or_default();
            self.adopt_server_ino(tx, node, &path, a.ino);
            if !matches!(request, Request::Rename { .. }) {
                self.update_other_links(tx, node, &path, a, None, newer);
            }
        }
        // Server attributes for a node, keeping what's newer locally.
        let take = |a: &proto::Attr, merged: bool| {
            let a = a.clone();
            move |n: &mut Node| {
                n.version = Some(a.version());
                n.fetched_at = now;
                n.attr = merge_attrs(&n.attr, &a, n.dirty, newer);
                if merged {
                    n.listing = false;
                }
            }
        };

        if node == 0 {
            // Made while the cache couldn't decide locally (offline, no
            // listing): the cache learns of it only now.
            let fresh = |a: &proto::Attr, listing: bool| Node {
                nid: 0,
                attr: a.clone(),
                version: Some(a.version()),
                fetched_at: now,
                listing,
                object: None,
                dirty: false,
            };
            match (request, attr) {
                (Request::Mkdir { path, .. }, Some(a)) => {
                    tx.put(path, &fresh(a, true));
                }
                (
                    Request::CreateFile { path, .. }
                    | Request::Mknod { path, .. }
                    | Request::Symlink { path, .. }
                    | Request::Link { to: path, .. },
                    Some(a),
                ) => {
                    tx.put(path, &fresh(a, false));
                }
                (Request::Unlink { path, .. } | Request::Rmdir { path }, _) => tx.remove_tree(path),
                (Request::Rename { from, to, flags, .. }, Some(a)) => {
                    if flags & libc::RENAME_EXCHANGE != 0 {
                        tx.exchange_trees(from, to);
                    } else {
                        tx.rename_tree(from, to);
                    }
                    tx.update(to, take(a, false));
                }
                (Request::SetAttr { path, .. }, Some(a)) => {
                    tx.update(path, take(a, false));
                }
                _ => {}
            }
            return;
        }

        match (request, attr) {
            (Request::Link { .. }, Some(a)) => {
                tx.update_by_nid(node, take(a, false));
                // The source is the same inode: its link count and ctime changed.
                self.note_version(other, a.version());
                tx.update_by_nid(other, |n| {
                    n.version = Some(a.version());
                    if !newer {
                        n.attr.nlink = a.nlink; // (else ours is newer: see merge_attrs)
                    }
                });
            }
            (Request::Rename { flags, .. }, Some(a)) => {
                // A rename changes the moved item's ctime, hence its version.
                tx.update_by_nid(node, take(a, false));
                if flags & libc::RENAME_EXCHANGE != 0 {
                    tx.update_by_nid(other, |n| n.fetched_at = 0);
                }
            }
            (_, Some(a)) => {
                tx.update_by_nid(node, take(a, done.merged));
            }
            // Unlink, Rmdir: already gone from the cache.
            _ => {}
        }
    }

    fn report_failure(&self, request: &Request, sent: &Request, errno: i32, has_waiter: bool) {
        let show = |p: &[u8]| String::from_utf8_lossy(p).into_owned();
        match (sent, errno) {
            (Request::Unlink { path, .. }, libc::ESTALE) => say!(
                "moshfs: CONFLICT: {} was changed on the server after you deleted it; it was kept there",
                show(path)
            ),
            (Request::Rmdir { path }, libc::ENOTEMPTY) => say!(
                "moshfs: CONFLICT: {} has new files on the server, so it was not removed there",
                show(path)
            ),
            // The waiting caller reports the error itself.
            _ if has_waiter => {}
            _ => say!(
                "moshfs: ERROR: {} failed: {}",
                Op::Request { request: sent.clone(), node: 0, other: 0 }.describe(),
                std::io::Error::from_raw_os_error(errno)
            ),
        }
        // The cache assumed it would work; check with the server again.
        for p in (Op::Request { request: request.clone(), node: 0, other: 0 }).paths() {
            self.resync_later(&p);
        }
    }

    /// Save an object that could not be uploaded; returns where it went.
    fn recover(&self, path: &[u8], object: u64) -> String {
        let name: String = String::from_utf8_lossy(path).replace('/', "%");
        let dest = self.cache.recovered.join(format!("{}-{}", now_ms(), name));
        match std::fs::copy(self.cache.object_path(object), &dest) {
            Ok(_) => dest.display().to_string(),
            Err(e) => format!("(nowhere: {e})"),
        }
    }
}

/// The paths whose existence a change alters (creates, deletes, renames).
fn names_changed(op: &Op) -> Vec<&[u8]> {
    match op {
        Op::Request { request, .. } => match request {
            Request::Rename { from, to, .. } => vec![from, to],
            Request::Link { to, .. } => vec![to],
            Request::Mkdir { path, .. }
            | Request::Mknod { path, .. }
            | Request::Unlink { path, .. }
            | Request::Rmdir { path }
            | Request::Symlink { path, .. }
            | Request::CreateFile { path, .. } => vec![path],
            _ => vec![],
        },
        Op::Store { .. } => vec![],
    }
}

/// The items a queued change concerns: its own, and for a link or a
/// rename the other one (the link's source, the file a rename replaces),
/// whose link count it changes. (0s left out.)
fn op_nodes(op: &Op) -> Vec<u64> {
    let (node, other) = match op {
        Op::Store { node, .. } => (*node, 0),
        Op::Request { node, other, .. } => (*node, *other),
    };
    [node, other].into_iter().filter(|&n| n != 0).collect()
}

/// The server's attributes for an item after one of our changes, keeping
/// what is newer locally: size and mtime of content not uploaded yet
/// (`dirty`), and, while newer changes to the item are queued (`newer`),
/// what attribute changes set (mode, owner, times) — else a chmod queued
/// behind a mkdir would be undone, for a while, by the mkdir's result, and
/// the kernel would check permissions against the old mode. (Not the size:
/// a node's size isn't kept up to date while its content is written; the
/// content file has it, and the server's is right once it's uploaded.)
fn merge_attrs(local: &proto::Attr, server: &proto::Attr, dirty: bool, newer: bool) -> proto::Attr {
    let mut a = server.clone();
    if dirty {
        a.size = local.size;
        a.mtime = local.mtime;
    }
    if newer {
        a.nlink = local.nlink; // links made or removed here, not there yet
        a.perm = local.perm;
        a.uid = local.uid;
        a.gid = local.gid;
        a.atime = local.atime;
        a.mtime = local.mtime;
        a.ctime = local.ctime;
    }
    a
}

/// Count `path` once more (copying it only if it's new).
fn count_in(counts: &mut HashMap<Vec<u8>, usize>, path: &[u8]) {
    match counts.get_mut(path) {
        Some(n) => *n += 1,
        None => {
            counts.insert(path.to_vec(), 1);
        }
    }
}

/// Count `path` once less, forgetting it at zero.
fn count_out(counts: &mut HashMap<Vec<u8>, usize>, path: &[u8]) {
    if let Some(n) = counts.get_mut(path) {
        *n -= 1;
        if *n == 0 {
            counts.remove(path);
        }
    }
}

fn stamp(times: &mut HashMap<Vec<u8>, std::time::Instant>, path: &[u8], now: std::time::Instant) {
    match times.get_mut(path) {
        Some(t) => *t = now,
        None => {
            times.insert(path.to_vec(), now);
        }
    }
}

/// `path` with prefix `from` replaced by `to`, if it is `from` or below it.
fn move_prefix(path: &[u8], from: &[u8], to: &[u8]) -> Option<Vec<u8>> {
    if path == from {
        return Some(to.to_vec());
    }
    if path.len() > from.len() && path.starts_with(from) && path[from.len()] == b'/' {
        let mut moved = to.to_vec();
        moved.extend_from_slice(&path[from.len()..]);
        return Some(moved);
    }
    None
}

/// Paths of changes in flight or held back, for "is this related?" checks
/// in time proportional to a path's depth rather than to their number.
/// Paths can be added more than once, and removed as often.
#[derive(Default)]
struct Blocked {
    /// The paths themselves, with how often each was added.
    exact: HashMap<Vec<u8>, usize>,
    /// Every directory above them, with how many distinct paths are below.
    above: HashMap<Vec<u8>, usize>,
}

impl Blocked {
    fn add(&mut self, path: &[u8]) {
        if let Some(n) = self.exact.get_mut(path) {
            *n += 1;
            return;
        }
        self.exact.insert(path.to_vec(), 1);
        let mut p = path;
        while let Some(parent) = parent_slice(p) {
            match self.above.get_mut(parent) {
                Some(n) => *n += 1,
                None => {
                    self.above.insert(parent.to_vec(), 1);
                }
            }
            p = parent;
        }
    }

    /// Undo one `add` of `path`.
    fn remove(&mut self, path: &[u8]) {
        match self.exact.get_mut(path) {
            Some(n) if *n > 1 => {
                *n -= 1;
                return;
            }
            Some(_) => {
                self.exact.remove(path);
            }
            None => return,
        }
        let mut p = path;
        while let Some(parent) = parent_slice(p) {
            if let Some(n) = self.above.get_mut(parent) {
                *n -= 1;
                if *n == 0 {
                    self.above.remove(parent);
                }
            }
            p = parent;
        }
    }

    /// Whether `path` is one of them, inside one, or contains one.
    fn relates(&self, path: &[u8]) -> bool {
        if self.exact.contains_key(path) || self.above.contains_key(path) {
            return true;
        }
        let mut p = path;
        while let Some(parent) = parent_slice(p) {
            if self.exact.contains_key(parent) {
                return true;
            }
            p = parent;
        }
        false
    }
}

/// "a/b" -> "a", "a" -> "" (the root), "" -> None.
fn parent_slice(path: &[u8]) -> Option<&[u8]> {
    if path.is_empty() {
        return None;
    }
    Some(path.iter().rposition(|&b| b == b'/').map_or(&b""[..], |i| &path[..i]))
}

/// Whether two paths are the same or one is inside the other (what
/// `Blocked` answers for many paths at once; kept as the reference).
#[cfg(test)]
fn related(a: &[u8], b: &[u8]) -> bool {
    let inside = |inner: &[u8], outer: &[u8]| {
        outer.is_empty() || (inner.len() > outer.len() && inner.starts_with(outer) && inner[outer.len()] == b'/')
    };
    a == b || inside(a, b) || inside(b, a)
}

fn parent_of(path: &[u8]) -> Option<Vec<u8>> {
    if path.is_empty() {
        return None;
    }
    Some(path.iter().rposition(|&b| b == b'/').map_or_else(Vec::new, |i| path[..i].to_vec()))
}

fn read_at(file: &File, offset: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    let mut filled = 0;
    while filled < len {
        match file.read_at(&mut buf[filled..], offset + filled as u64) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    buf.truncate(filled);
    buf
}

#[cfg(test)]
mod tests {
    use super::related;

    #[test]
    fn moving_prefixes() {
        use super::move_prefix;
        assert_eq!(move_prefix(b"d/f", b"d", b"e"), Some(b"e/f".to_vec()));
        assert_eq!(move_prefix(b"d", b"d", b"e"), Some(b"e".to_vec()));
        assert_eq!(move_prefix(b"dx/f", b"d", b"e"), None);
    }

    #[test]
    fn blocked_set_counts_additions() {
        use super::{related, Blocked};
        let paths: [&[u8]; 6] = [b"", b"a", b"a/b", b"a/b/c", b"ab", b"x/y"];
        let mut set = Blocked::default();
        set.add(b"a/b");
        set.add(b"a/b");
        set.add(b"a/c");
        set.remove(b"a/b");
        assert!(set.relates(b"a/b/c"), "still added once");
        set.remove(b"a/b");
        for p in paths {
            assert_eq!(set.relates(p), related(p, b"a/c"), "{:?}", p);
        }
        set.remove(b"a/c");
        assert!(paths.iter().all(|p| !set.relates(p)), "empty again");
        assert!(set.exact.is_empty() && set.above.is_empty());
    }

    #[test]
    fn blocked_set_agrees_with_related() {
        use super::{related, Blocked};
        let paths: [&[u8]; 9] = [b"", b"a", b"a/b", b"a/b/c", b"ab", b"x", b"x/y", b"\0ino/5", b"\0ino/50"];
        for blocked in paths {
            let mut set = Blocked::default();
            set.add(blocked);
            for p in paths {
                assert_eq!(set.relates(p), related(p, blocked), "{:?} vs {:?}", p, blocked);
            }
        }
    }

    #[test]
    fn related_paths() {
        assert!(related(b"a", b"a"));
        assert!(related(b"a/b", b"a"));
        assert!(related(b"a", b"a/b/c"));
        assert!(related(b"", b"x")); // the root contains everything
        assert!(!related(b"a", b"ab"));
        assert!(!related(b"a/b", b"a/c"));
    }
}
