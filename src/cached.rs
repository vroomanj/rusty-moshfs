//! File operations in cache mode (the default).
//!
//! Attributes, directory listings and file contents are answered from the
//! cache while fresh: within `attr_ttl` of asking the server, or for as long
//! as the server's change notices say they are current (see `trust`), or
//! whenever the server can't be reached;
//! otherwise the server is asked, and if it doesn't answer within
//! REVALIDATE_TIMEOUT the cached answer is used after all. Things that are
//! not cached at all wait for the server (or fail after --timeout).
//!
//! File contents are fetched in BLOCK-sized pieces as they are read (plus
//! some readahead); the pieces are kept and verified to come from one
//! version of the file. Before the first write, the rest of the file is
//! fetched: a conflict may need the whole of the client's version, and by
//! then the server's original may be gone. Writes go to the cached copy and return at once;
//! on close (or fsync, or every FLUSH_AFTER while open) the new content is
//! queued for upload. Files over `max_cached_file` bypass the cache.
//!
//! Creating, renaming and deleting also happen locally first and are
//! queued, whenever the cache knows the directory's entries well enough to
//! decide the outcome (a listing that's fresh, or any listing while
//! offline). Otherwise they wait for the server, as without the cache.

use crate::cache::{now_ms, Blocks, Cache, Node, Op, BLOCK};
use crate::client::{NoticeEvent, Rpc, Seen};
use crate::proto::{Attr, Guard, Kind, Patch, Request, Response, SetTime, Version};
use crate::sync::Uploader;
use crate::trust::Trust;
use futures_util::stream::{self, StreamExt};
use foldhash::{HashMap, HashMapExt};
use std::fs::File;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long to wait for the server before falling back to a cached answer.
const REVALIDATE_TIMEOUT: Duration = Duration::from_millis(1500);
/// After a check times out, use cached answers straight away for this long
/// (QUIC only notices a silently dead link after its 20 s idle timeout).
const UNRESPONSIVE_FOR: Duration = Duration::from_secs(5);
/// Fetch this many pieces at a time.
const FETCH_PARALLEL: usize = 16;
/// Pieces fetched ahead of a read: this many at first, doubling while
/// reads continue where the last one ended, up to the maximum.
const READAHEAD_MIN: u64 = 8;
const READAHEAD_MAX: u64 = 64;
/// A read starting this close to where the last one ended is sequential.
const SEQUENTIAL_WITHIN: u64 = 4 * BLOCK;
/// Looking up a name we've never seen in a directory without a cached
/// listing fetches the listing, if the directory's size (in bytes, as the
/// server reports it) is below this; above, the name is looked up alone.
const LIST_ON_MISS_MAX: u64 = 1 << 20;
/// Prefetching a directory's small files: after this many cache misses in
/// it, each within PREFETCH_WITHIN of the last; at most once per
/// PREFETCH_EVERY; up to PREFETCH_BYTES, PREFETCH_PARALLEL at a time.
const PREFETCH_AFTER_MISSES: u32 = 3;
const PREFETCH_WITHIN: Duration = Duration::from_secs(2);
const PREFETCH_EVERY: Duration = Duration::from_secs(30);
const PREFETCH_BYTES: u64 = 8 << 20;
const PREFETCH_PARALLEL: usize = 32;
/// A file kept open and written to is uploaded at least this often.
pub const FLUSH_AFTER: Duration = Duration::from_secs(30);

/// The cached content of one open file, shared by all its open handles.
pub struct Obj {
    state: Mutex<ObjState>,
    /// Woken whenever fetched pieces arrive (or a fetch gives up).
    arrived: tokio::sync::Notify,
}

struct ObjState {
    id: u64,
    file: File,
    /// Written since the last upload was queued.
    dirty_since: Option<Instant>,
    /// What changed since then, so the upload can send only that.
    changes: Changes,
    /// Which pieces are present, if not all of them (only ever for content
    /// without local changes).
    blocks: Option<Blocks>,
    /// The server version the pieces come from.
    base: Option<Version>,
    /// Pieces being fetched right now (by a reader or by readahead), so no
    /// piece is fetched twice at once.
    inflight: std::collections::HashSet<u64>,
    /// Where the last read ended, and the current readahead (in pieces).
    read_end: u64,
    ahead: u64,
    /// A descriptor was closed since the last write was uploaded: what was
    /// written must be uploaded before any later change to names (git
    /// closes a temp file, then links it into place).
    closed: bool,
    /// Written (or truncated) through this open copy.
    written: bool,
    /// Open handles.
    handles: usize,
    /// Also open under another inode number (see `open_obj`).
    aliased: bool,
}

/// The parts of a file changed since a known content: byte ranges written
/// (sorted, merged), and the smallest size it was truncated to.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Changes {
    truncate_to: Option<u64>,
    /// (start, end) byte ranges, sorted and not touching.
    ranges: Vec<(u64, u64)>,
    /// Too scattered to be worth tracking: send the whole file.
    whole: bool,
}

impl Changes {
    /// Above this many separate ranges, give up and send the whole file.
    const MAX_RANGES: usize = 4096;

    pub fn write(&mut self, offset: u64, len: u64) {
        if self.whole || len == 0 {
            return;
        }
        let (mut start, mut end) = (offset, offset + len);
        // Ranges that overlap or touch [start, end) are merged into it.
        let first = self.ranges.partition_point(|&(_, e)| e < start);
        let mut last = first;
        while last < self.ranges.len() && self.ranges[last].0 <= end {
            start = start.min(self.ranges[last].0);
            end = end.max(self.ranges[last].1);
            last += 1;
        }
        self.ranges.splice(first..last, [(start, end)]);
        if self.ranges.len() > Self::MAX_RANGES {
            self.whole = true;
            self.ranges.clear();
        }
    }

    /// The file is truncated (or extended) from `current` to `size` bytes.
    pub fn truncate(&mut self, size: u64, current: u64) {
        if size < current {
            self.truncate_to = Some(self.truncate_to.map_or(size, |t| t.min(size)));
        }
        // Bytes cut off no longer need sending.
        self.ranges.retain_mut(|r| {
            r.1 = r.1.min(size);
            r.0 < r.1
        });
    }

    /// As a patch producing a file of `final_len` bytes (None: send it whole).
    pub fn patch(&self, final_len: u64) -> Option<Patch> {
        if self.whole {
            return None;
        }
        Some(Patch {
            truncate_to: self.truncate_to,
            ranges: self
                .ranges
                .iter()
                .filter(|r| r.0 < final_len)
                .map(|&(s, e)| (s, e.min(final_len) - s))
                .collect(),
            final_len,
        })
    }
}

pub struct Cached {
    /// Ourselves, for work that continues in the background (readahead).
    me: std::sync::Weak<Cached>,
    pub cache: Arc<Cache>,
    pub up: Arc<Uploader>,
    pub rpc: Arc<Rpc>,
    pub attr_ttl: Duration,
    pub max_cached_file: u64,
    /// Open content, by inode.
    objs: Mutex<HashMap<u64, Arc<Obj>>>,
    /// One fetch of a given path at a time.
    fetching: Mutex<HashMap<Vec<u8>, Arc<tokio::sync::Mutex<()>>>>,
    last_statfs: Mutex<Option<Response>>,
    /// Recent cache misses per directory, and when it was last prefetched.
    misses: Mutex<HashMap<Vec<u8>, (u32, Instant, Option<Instant>)>>,
    /// Directories whose listing may be out of date (the directory changed
    /// on the server, perhaps not only by our own changes): read again
    /// before trusting it, but still used while the server can't be
    /// reached. (In memory only: after a remount the listing's age has the
    /// same effect.)
    stale_listings: Mutex<foldhash::HashSet<Vec<u8>>>,
    /// Until when the server counts as not answering.
    unresponsive_until: Mutex<Option<Instant>>,
    /// What the server's change notices vouch for.
    trust: Trust,
    /// Told what the kernel must forget (see `on_kernel_changes`).
    kernel: std::sync::OnceLock<KernelHook>,
}

/// What changed on the server, for the kernel's caches: names (paths) whose
/// directory entry must go, paths whose inode's attributes and pages must
/// go, or everything.
#[derive(Debug, Default)]
pub struct KernelChanges {
    pub names: Vec<Vec<u8>>,
    pub inodes: Vec<Vec<u8>>,
    /// Paths whose attributes (only) changed.
    pub attrs: Vec<Vec<u8>>,
    pub all: bool,
    /// Files linked before they reached the server: (stand-in identity,
    /// the server inode number it turned out to be).
    pub adopted: Vec<(u64, u64)>,
}

pub type KernelHook = Box<dyn Fn(KernelChanges) + Send + Sync>;

/// How long the kernel may keep what notices vouch for: it's told to forget
/// it when it changes (`on_kernel_changes`), so this only bounds how often
/// it asks.
const KERNEL_TRUSTED: Duration = Duration::from_secs(60);

/// A fetch time long past, for an entry to check with the server again.
/// (0 means something else: the last upload failed.)
const STALE: i64 = 1;

/// How `open` was satisfied.
pub enum Opened {
    Cached(Arc<Obj>),
    /// Too big to cache: a server file handle.
    Direct(u64),
}

/// The server didn't answer in time and there's a cached answer to use.
const TIMED_OUT: i32 = -1;
/// A read found part of its range not fetched (any more).
pub const NOT_HERE: i32 = -2;
/// The file changed on the server while fetching: start over.
const RESTART: i32 = -3;

impl Cached {
    pub fn new(cache: Arc<Cache>, up: Arc<Uploader>, rpc: Arc<Rpc>, attr_ttl: Duration, max_cached_file: u64) -> Arc<Self> {
        Arc::new_cyclic(|me| Cached {
            me: me.clone(),
            cache,
            up,
            rpc,
            attr_ttl,
            max_cached_file,
            objs: Mutex::new(HashMap::new()),
            fetching: Mutex::new(HashMap::new()),
            last_statfs: Mutex::new(None),
            misses: Mutex::new(HashMap::new()),
            stale_listings: Mutex::new(foldhash::HashSet::default()),
            unresponsive_until: Mutex::new(None),
            trust: Trust::default(),
            kernel: std::sync::OnceLock::new(),
        })
        .with_notices()
    }

    fn with_notices(self: Arc<Self>) -> Arc<Self> {
        let me = Arc::downgrade(&self);
        self.rpc.on_notices(Arc::new(move |event| {
            if let Some(me) = me.upgrade() {
                me.notice(event);
            }
        }));
        let me = Arc::downgrade(&self);
        self.up.on_done(Box::new(move |op, response, seen| {
            if let Some(me) = me.upgrade() {
                me.own_change_done(op, response, seen);
                let adopted = me.up.take_adopted();
                me.tell_kernel(KernelChanges { adopted, ..KernelChanges::default() });
            }
        }));
        self
    }

    /// One of our changes is done: what it made is as the server says,
    /// and stays so until a notice says otherwise (it isn't told back to us).
    fn own_change_done(&self, op: &Op, response: &Response, seen: Seen) {
        match (op, response) {
            (Op::Store { path, .. }, Response::Committed { conflict: None, .. }) => self.trust.stated(path, seen, false),
            (Op::Request { request, .. }, Response::Attr(attr)) => {
                let path = match request {
                    Request::SetAttr { path, .. }
                    | Request::Mkdir { path, .. }
                    | Request::Mknod { path, .. }
                    | Request::Symlink { path, .. }
                    | Request::CreateFile { path, .. } => path,
                    Request::Link { to, .. } | Request::Rename { to, .. } => to,
                    _ => return,
                };
                if matches!(request, Request::Mkdir { .. }) && seen.watched {
                    // New, and empty but for what we put in it since.
                    self.trust.listed(path, seen, true, true, &[]);
                } else {
                    self.trust.stated(path, seen, attr.kind == Kind::Dir);
                }
            }
            _ => {}
        }
    }

    fn tell_kernel(&self, changes: KernelChanges) {
        if changes.all || !changes.names.is_empty() || !changes.inodes.is_empty() || !changes.attrs.is_empty() || !changes.adopted.is_empty() {
            if let Some(f) = self.kernel.get() {
                f(changes);
            }
        }
    }

    /// Have `f` told what the kernel must forget as notices arrive.
    pub fn on_kernel_changes(&self, f: KernelHook) {
        let _ = self.kernel.set(f);
    }

    /// How long the kernel may keep `path`'s entry and attributes: long if
    /// notices vouch for them (and no change of ours is on its way, which
    /// may change them, its inode number say), else `attr_ttl`.
    pub fn kernel_ttl(&self, path: &[u8], node: &Node) -> Duration {
        if !node.dirty && node.fetched_at > STALE && self.trust.attrs_current(path) && !self.up.is_pending(path) {
            KERNEL_TRUSTED
        } else {
            self.attr_ttl
        }
    }

    /// For a directory whose listing notices vouch for, a fingerprint of
    /// its entries (see `names_hash`); None if it isn't vouched for.
    pub fn trusted_listing_hash(&self, path: &[u8]) -> Option<u64> {
        let dir = self.cache.get(path)?;
        if !dir.listing || self.listing_stale(path) || !self.trust.listing_current(path) {
            return None;
        }
        let children = self.cache.children(path);
        Some(names_hash(children.iter().map(|(name, node)| (name.as_slice(), node.attr.kind))))
    }

    /// Something changed on the server: check it again before using it.
    fn notice(&self, event: NoticeEvent) {
        let kernel = match &event {
            NoticeEvent::Batch { notices, .. } => {
                // (Before names change: a name that comes back is then
                // known for the file it is.)
                let mut k = KernelChanges { adopted: self.up.take_adopted(), ..KernelChanges::default() };
                for change in &notices.changes {
                    match change {
                        crate::proto::Change::Gone(p) => {
                            k.names.push(p.clone());
                            k.inodes.push(p.clone());
                        }
                        crate::proto::Change::Attr(p) | crate::proto::Change::Entries(p) => {
                            k.inodes.push(p.clone());
                            k.inodes.extend(self.cache.other_names(p).into_iter().map(|(o, _)| o));
                        }
                        // Ours: the kernel saw the change being made. (To
                        // a directory, or to a file through another of its
                        // names, which may be another inode to the kernel:
                        // its attributes are fetched again.)
                        crate::proto::Change::Attrs(p, a) => {
                            if a.kind != Kind::Dir {
                                k.attrs.push(p.clone());
                            }
                        }
                        crate::proto::Change::All => k.all = true,
                    }
                }
                k
            }
            // Whatever it was told to keep for long may be out of date.
            NoticeEvent::Lost { .. } => KernelChanges { all: true, ..KernelChanges::default() },
            NoticeEvent::Started { .. } => KernelChanges::default(),
        };
        if crate::tracing() {
            if let NoticeEvent::Batch { notices, .. } = &event {
                let show = |p: &[u8]| String::from_utf8_lossy(p).into_owned();
                let changes: Vec<String> = notices
                    .changes
                    .iter()
                    .map(|c| match c {
                        crate::proto::Change::Entries(p) => format!("entries:{}", show(p)),
                        crate::proto::Change::Attr(p) => format!("attr:{}", show(p)),
                        crate::proto::Change::Attrs(p, _) => format!("ours:{}", show(p)),
                        crate::proto::Change::Gone(p) => format!("gone:{}", show(p)),
                        crate::proto::Change::All => "all".into(),
                    })
                    .collect();
                say!("moshfs: [trace] {:.3} notices #{} {}", now_ms() as f64 / 1000.0, notices.seq, changes.join(" "));
            }
        }
        let invalid = self.trust.notice(event);
        // A directory changed only by us: its listing stays as it is.
        for (path, attr) in invalid.attrs {
            if self.up.is_pending(&path) {
                continue;
            }
            self.cache.update(&path, |n| {
                if !n.dirty {
                    n.version = Some(attr.version());
                    n.attr = attr;
                    n.fetched_at = now_ms();
                }
            });
        }
        // A hard-linked file changed through one name: the kernel tells only
        // that name's directory, so its other names are checked again too.
        let others: Vec<Vec<u8>> =
            invalid.nodes.iter().flat_map(|p| self.cache.other_names(p)).map(|(p, _)| p).collect();
        self.trust.distrust(&others);
        for path in invalid.nodes.iter().chain(&others) {
            self.cache.update(path, |n| n.fetched_at = n.fetched_at.min(STALE));
        }
        // (The cache first: `refresh` takes this lock inside the cache's.)
        let listed: Vec<Vec<u8>> =
            invalid.listings.into_iter().filter(|dir| self.cache.get(dir).is_some_and(|n| n.listing)).collect();
        if !listed.is_empty() {
            self.stale_listings.lock().unwrap().extend(listed);
        }
        if let Some(f) = self.kernel.get() {
            if kernel.all || !kernel.names.is_empty() || !kernel.inodes.is_empty() {
                f(kernel);
            }
        }
    }

    /// Whether to skip asking the server when a cached answer exists.
    fn offline(&self) -> bool {
        !self.rpc.connected() || self.unresponsive_until.lock().unwrap().is_some_and(|t| Instant::now() < t)
    }

    /// Ask the server; with a cached fallback, give up after a short wait
    /// (returning TIMED_OUT) rather than hang on a dead link.
    async fn ask(&self, request: Request, have_fallback: bool) -> Result<(Response, Seen), i32> {
        if !have_fallback {
            return self.rpc.call_seen(request).await;
        }
        if self.offline() {
            return Err(TIMED_OUT);
        }
        match tokio::time::timeout(REVALIDATE_TIMEOUT, self.rpc.call_seen(request)).await {
            Ok(result) => {
                *self.unresponsive_until.lock().unwrap() = None;
                result
            }
            Err(_) => {
                if crate::tracing() {
                    say!("moshfs: [trace] {:.3} no answer within {REVALIDATE_TIMEOUT:?}: using the cache for {UNRESPONSIVE_FOR:?}", now_ms() as f64 / 1000.0);
                }
                *self.unresponsive_until.lock().unwrap() = Some(Instant::now() + UNRESPONSIVE_FOR);
                Err(TIMED_OUT)
            }
        }
    }

    /// Whether `dir`'s cached listing must be read again before it's trusted.
    fn listing_stale(&self, dir: &[u8]) -> bool {
        let stale = self.stale_listings.lock().unwrap();
        !stale.is_empty() && stale.contains(dir)
    }

    /// Whether a cached node can be used without asking the server.
    pub fn usable(&self, path: &[u8], node: &Node) -> bool {
        node.dirty
            || self.up.is_pending(path)
            || now_ms() - node.fetched_at < self.attr_ttl.as_millis() as i64
            // (Unless marked to be checked again: by a notice, or by the
            // client itself after a conflict or a failed upload.)
            || (node.fetched_at > STALE && self.trust.attrs_current(path))
            || self.offline()
    }

    /// Record attributes fresh from the server, unless local changes to this
    /// path are still on their way there. Drops cached content that no
    /// longer matches the server's version. Returns None if the path was
    /// deleted (or moved away) locally and the server doesn't know yet.
    /// `sent`: when the request that brought `attr` was sent.
    fn refresh(&self, path: &[u8], attr: Attr, sent: Instant) -> Option<Node> {
        let now = now_ms();
        // Our own change landed after the request was sent: the answer may
        // predate it, and the cache already knows better.
        let pending = self.up.is_pending(path) || self.up.changed_since(path, sent);
        if pending && self.cache.get(path).is_none() {
            return None;
        }
        // The same file changed through another of its names (hard links).
        let server_ino = attr.ino;
        let file_changed = |node: &Node| {
            node.attr.kind != Kind::Dir
                && (self.up.file_changed_since(server_ino, sent)
                    || (node.attr.ino != server_ino && self.up.file_changed_since(node.attr.ino, sent)))
        };
        let is_file = attr.kind != Kind::Dir;
        let version = attr.version();
        let stored = self.cache.write(|tx| {
            tx.modify(path, |current| match current {
                // Keep the local state: changes on their way to the server,
                // or content open right now. An open file's cached content
                // and the version it came from must stay together (until the
                // last local close), or its next upload would claim to be
                // based on a version it never saw, and be merged into it
                // instead of being caught as a conflict.
                Some(node) if node.dirty || pending || file_changed(&node) || node.object.is_some_and(|o| tx.is_open(o)) => None,
                Some(mut node) => {
                    if !node.version.is_some_and(|v| v.same_content(&attr.version())) {
                        node.object = None; // the content changed: refetch on open
                        // A directory changed: read its entries again before
                        // trusting them. Even if we just made changes in it
                        // ourselves, someone else may have too, and there's
                        // no telling which. (Kept meanwhile, for when the
                        // server can't be reached.)
                        if node.listing {
                            self.stale_listings.lock().unwrap().insert(path.to_vec());
                        }
                    }
                    node.version = Some(attr.version());
                    node.attr = attr;
                    node.fetched_at = now;
                    Some(node)
                }
                None => Some(Node {
                    nid: 0,
                    version: Some(attr.version()),
                    attr,
                    fetched_at: now,
                    listing: false,
                    object: None,
                    dirty: false,
                }),
            })
        });
        // Other names of the same file still showing an older version (it was
        // linked or changed through this name by someone else): check them
        // again rather than trust them.
        if is_file && stored.is_some() {
            let stale: Vec<Vec<u8>> = self
                .cache
                .other_names(path)
                .into_iter()
                .filter(|(p, n)| !n.dirty && n.version != Some(version) && !self.up.is_pending(p))
                .map(|(p, _)| p)
                .collect();
            if !stale.is_empty() {
                self.trust.distrust(&stale);
                for p in &stale {
                    self.cache.update(p, |n| n.fetched_at = n.fetched_at.min(STALE));
                }
                // The kernel may be keeping the file's old attributes too.
                if let Some(f) = self.kernel.get() {
                    f(KernelChanges { inodes: stale, ..KernelChanges::default() });
                }
            }
        }
        stored
    }

    /// Attributes as programs should see them: for content changed locally,
    /// size and mtime come from the cached copy.
    pub fn effective(&self, ino: u64, node: &Node) -> Attr {
        let mut attr = node.attr.clone();
        let meta = match self.objs.lock().unwrap().get(&ino) {
            Some(obj) => obj.state.lock().unwrap().file.metadata().ok(),
            None if node.dirty => node.object.and_then(|id| std::fs::metadata(self.cache.object_path(id)).ok()),
            None => None,
        };
        if let Some(m) = meta {
            attr.size = m.len();
            attr.blocks = m.blocks();
            // The cached copy's mtime is when we fetched it, unless the
            // content was changed here: then it's when we changed it.
            if node.dirty {
                attr.mtime = (m.mtime(), m.mtime_nsec() as u32);
            }
        }
        attr
    }

    /// Whether this open file's content was changed here (so its own mtime
    /// is the file's mtime).
    pub fn obj_written(&self, obj: &Obj) -> bool {
        obj.state.lock().unwrap().written
    }

    /// The node at `path`, from the cache or the server.
    pub async fn stat(&self, path: &[u8]) -> Result<Node, i32> {
        let mut cached = self.cache.get(path);
        if let Some(node) = &cached {
            if self.usable(path, node) {
                return Ok(node.clone());
            }
        }
        // Refresh the whole parent directory in one round trip (a listing
        // carries every entry's attributes) rather than asking about entries
        // one at a time: if its listing is cached, or, for a name we've never
        // seen, if the directory isn't huge.
        if let Some(parent) = parent_of(path) {
            let worth_listing = self
                .cache
                .get(&parent)
                .is_some_and(|d| d.listing || (cached.is_none() && d.attr.size < LIST_ON_MISS_MAX));
            // A cached but stale entry: re-read the listing even if the
            // directory looks fresh. An unknown name: a fresh listing settles it.
            let stale_child = cached.is_some().then_some(path);
            if worth_listing && self.list_for(&parent, stale_child).await.is_ok() {
                cached = self.cache.get(path);
                if let Some(node) = &cached {
                    if self.usable(path, node) {
                        return Ok(node.clone());
                    }
                }
            }
        }
        // Under a local change the server hasn't seen, there's nothing to
        // ask it: the cache is the truth.
        if cached.is_none() && self.up.is_name_pending(path) {
            return Err(libc::ENOENT);
        }
        // A complete, usable listing of the parent settles "doesn't exist".
        let parent_says_absent = cached.is_none()
            && parent_of(path)
                .and_then(|p| self.cache.get(&p).map(|n| (p, n)))
                .is_some_and(|(p, n)| n.listing && self.usable(&p, &n) && !self.listing_stale(&p));
        if parent_says_absent {
            return Err(libc::ENOENT);
        }
        let have_fallback = cached.is_some()
            || parent_of(path).and_then(|p| self.cache.get(&p)).is_some_and(|n| n.listing);
        let sent = Instant::now();
        match self.ask(Request::Stat { path: path.to_vec() }, have_fallback).await {
            Ok((Response::Attr(a), seen)) => {
                let (is_dir, version) = (a.kind == Kind::Dir, a.version());
                let node = self.refresh(path, a, sent).ok_or(libc::ENOENT)?;
                if node.version == Some(version) {
                    self.trust.stated(path, seen, is_dir);
                }
                Ok(node)
            }
            Ok(_) => Err(libc::EIO),
            Err(libc::ENOENT) => {
                if cached.as_ref().is_some_and(|n| !n.dirty)
                    && !self.up.is_pending(path)
                    && !self.up.changed_since(path, sent)
                {
                    self.cache.remove_tree(path);
                    self.tell_kernel(KernelChanges { names: vec![path.to_vec()], ..KernelChanges::default() });
                }
                Err(libc::ENOENT)
            }
            Err(TIMED_OUT) => cached.ok_or(libc::ENOENT),
            Err(e) => Err(e),
        }
    }

    /// A directory's entries: (name, node).
    pub async fn list(&self, path: &[u8]) -> Result<Vec<(Vec<u8>, Node)>, i32> {
        self.list_for(path, None).await?;
        Ok(self.cache.children(path))
    }

    /// List a directory. With `stale_child`, re-read it from the server
    /// unless that child became fresh meanwhile: the directory's own entry
    /// can be fresh (the kernel asks for its attributes often) while its
    /// entries are not, and one listing refreshes all of them at once.
    async fn list_for(&self, path: &[u8], stale_child: Option<&[u8]>) -> Result<(), i32> {
        let up_to_date = |d: &Node| match stale_child {
            None => d.listing && !self.listing_stale(path) && (self.trust.listing_current(path) || self.usable(path, d)),
            Some(child) => self.cache.get(child).is_some_and(|c| self.usable(child, &c)),
        };
        let dir = self.cache.get(path);
        if dir.as_ref().is_some_and(up_to_date) {
            return Ok(());
        }
        // One listing request per directory at a time; others wait for it.
        let lock = self.fetching.lock().unwrap().entry(path.to_vec()).or_default().clone();
        let _guard = lock.lock().await;
        if self.cache.get(path).as_ref().is_some_and(up_to_date) {
            return Ok(()); // refreshed while we waited
        }
        if self.up.is_name_pending(path) {
            // The server's version of this directory is behind ours (or it
            // doesn't have it yet): show what we have.
            return Ok(());
        }
        let have_fallback = dir.as_ref().is_some_and(|d| d.listing);
        let sent = Instant::now();
        match self.ask(Request::ReadDir { path: path.to_vec(), watch: true }, have_fallback).await {
            Ok((Response::Entries { entries, watched, dir: dir_attr }, seen)) => {
                let child = |name: &[u8]| join(path, name);
                let mut present = std::collections::HashSet::new();
                let mut vouched = Vec::with_capacity(entries.len());
                for e in &entries {
                    present.insert(e.name.clone());
                    if let Some(a) = &e.attr {
                        let p = child(&e.name);
                        // Vouched for only if the server's attributes were
                        // taken (not if local changes were kept instead).
                        if self.refresh(&p, a.clone(), sent).is_some_and(|n| n.version == Some(a.version())) {
                            vouched.push((p, a.kind == Kind::Dir));
                        }
                    }
                }
                let mut known: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
                let mut kernel = KernelChanges::default();
                for (name, node) in self.cache.children(path) {
                    let p = child(&name);
                    known.insert(name.clone());
                    if !present.contains(&name)
                        && !node.dirty
                        && !self.up.is_pending(&p)
                        && !self.up.changed_since(&p, sent)
                    {
                        self.cache.remove_tree(&p);
                        kernel.names.push(p);
                    }
                }
                // Names gone or new on the server that no notice told of
                // (the directory wasn't watched): the kernel may be keeping
                // an entry for them, or the record that there's none.
                // (New names only where there was a listing before: a first
                // listing would name everything.)
                if have_fallback {
                    kernel.names.extend(entries.iter().filter(|e| !known.contains(&e.name)).map(|e| child(&e.name)));
                }
                self.tell_kernel(kernel);
                self.cache.update(path, |d| {
                    d.listing = true;
                    d.fetched_at = now_ms();
                });
                // Its own attributes too (before the listing counts as
                // fresh: a changed version marks it stale).
                let own = dir_attr.is_some_and(|a| {
                    let version = a.version();
                    self.refresh(path, a, sent).is_some_and(|n| n.version == Some(version))
                });
                self.stale_listings.lock().unwrap().remove(path);
                self.trust.listed(path, seen, watched, own, &vouched);
                Ok(())
            }
            Ok(_) => Err(libc::EIO),
            Err(TIMED_OUT) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub async fn open(&self, ino: u64, path: &[u8], flags: i32) -> Result<Opened, i32> {
        let writing = flags & libc::O_ACCMODE != libc::O_RDONLY;
        let truncating = writing && flags & libc::O_TRUNC != 0;
        // Count the handle under the lock that found the copy, so a release
        // in between can't drop it from under us.
        let shared = self.objs.lock().unwrap().get(&ino).map(|obj| {
            obj.state.lock().unwrap().handles += 1;
            obj.clone()
        });
        if let Some(obj) = shared {
            if truncating {
                self.truncate_obj(&obj, Some(path), 0)?;
            }
            return Ok(Opened::Cached(obj));
        }

        // Checks the server's version unless the cached attributes are
        // fresh (within attr_ttl) or the server can't be reached.
        let mut node = self.stat(path).await?;
        if node.attr.kind != Kind::File {
            return self.open_direct(path, flags).await;
        }
        // One fetch of a file at a time; the first one's result serves all.
        let lock = self.fetching.lock().unwrap().entry(path.to_vec()).or_default().clone();
        let _guard = lock.lock().await;
        if let Some(n) = self.cache.get(path) {
            if n.object.is_some() {
                node = n;
            }
        }
        if node.object.is_none() && self.up.is_name_pending(path) {
            // Not cached, and the server doesn't have it at this path yet
            // (e.g. renamed while offline): wait until it does.
            self.up.wait_path_idle(path).await;
            node = self.stat(path).await?;
        }
        if node.object.is_none() {
            if node.attr.size > self.max_cached_file {
                return self.open_direct(path, flags).await;
            }
            // Nothing is fetched yet: pieces come as they are read. (With
            // O_TRUNC, none ever need to.)
            let id = if truncating {
                self.cache.new_object().map_err(io_errno)?.0
            } else {
                self.note_miss(path);
                self.cache.new_partial_object(node.attr.size).map_err(io_errno)?.0
            };
            node.object = Some(id);
            self.cache.put(path, &node);
        }
        let id = node.object.expect("set above");
        self.cache.touch_object(id);
        let obj = self.open_obj(ino, id, node.version)?;
        if truncating {
            self.truncate_obj(&obj, Some(path), 0)?;
        }
        Ok(Opened::Cached(obj))
    }

    /// A file had to be fetched. A few such misses in one directory in quick
    /// succession (`cat *`, `grep -r`, a build) start a background fetch of
    /// its other small files, many at a time, instead of one round trip
    /// per file as each is opened.
    fn note_miss(&self, path: &[u8]) {
        let Some(dir) = parent_of(path) else { return };
        let now = Instant::now();
        let start = {
            let mut misses = self.misses.lock().unwrap();
            if misses.len() > 10_000 {
                misses.retain(|_, (_, at, _)| now.duration_since(*at) < Duration::from_secs(60));
            }
            let entry = misses.entry(dir.clone()).or_insert((0, now, None));
            if now.duration_since(entry.1) > PREFETCH_WITHIN {
                entry.0 = 0;
            }
            entry.0 += 1;
            entry.1 = now;
            let due = entry.0 >= PREFETCH_AFTER_MISSES
                && entry.2.is_none_or(|last| now.duration_since(last) > PREFETCH_EVERY);
            if due {
                entry.2 = Some(now);
            }
            due
        };
        if let (true, Some(me)) = (start, self.me.upgrade()) {
            tokio::spawn(async move { me.prefetch_dir(&dir).await });
        }
    }

    /// Fetch the small, uncached, unchanged files of a directory.
    async fn prefetch_dir(&self, dir: &[u8]) {
        let mut budget = PREFETCH_BYTES;
        let wanted: Vec<(Vec<u8>, Node)> = self
            .cache
            .children(dir)
            .into_iter()
            .filter(|(_, n)| n.attr.kind == Kind::File && n.object.is_none() && !n.dirty && n.version.is_some())
            .filter(|(_, n)| n.attr.size <= BLOCK)
            .take_while(|(_, n)| {
                let fits = n.attr.size <= budget;
                budget = budget.saturating_sub(n.attr.size);
                fits
            })
            .map(|(name, n)| (join(dir, &name), n))
            .filter(|(p, _)| !self.up.is_pending(p))
            .collect();
        stream::iter(wanted)
            .for_each_concurrent(PREFETCH_PARALLEL, |(path, node)| async move {
                let request = Request::ReadPath { path: path.clone(), offset: 0, size: BLOCK as u32 };
                let Ok(Response::DataAt { data, version }) = self.rpc.call(request).await else { return };
                // Only what we expected: the version the listing showed.
                if !node.version.is_some_and(|v| v == version) || data.len() as u64 != version.size {
                    return;
                }
                let Ok((id, file)) = self.cache.new_object() else { return };
                if file.write_all_at(&data, 0).is_err() {
                    self.cache.release_object(id);
                    return;
                }
                self.cache.set_object_size(id, data.len() as u64);
                // Attach it unless the file changed (or got cached) meanwhile.
                let attached = self.cache.update(&path, |n| {
                    if n.object.is_none() && !n.dirty && n.version == Some(version) {
                        n.object = Some(id);
                    }
                });
                if !attached || self.cache.get(&path).is_none_or(|n| n.object != Some(id)) {
                    self.cache.release_object(id);
                }
            })
            .await;
    }

    async fn open_direct(&self, path: &[u8], flags: i32) -> Result<Opened, i32> {
        // Earlier queued changes to this file must land first.
        self.up.wait_path_idle(path).await;
        match self.rpc.call(Request::Open { path: path.to_vec(), flags }).await? {
            Response::Opened { fh } => Ok(Opened::Direct(fh)),
            _ => Err(libc::EIO),
        }
    }

    fn open_obj(&self, ino: u64, id: u64, base: Option<Version>) -> Result<Arc<Obj>, i32> {
        let mut objs = self.objs.lock().unwrap();
        if let Some(obj) = objs.get(&ino) {
            obj.state.lock().unwrap().handles += 1;
            return Ok(obj.clone());
        }
        // The same content open under another inode: the kernel can hold
        // two for one file for a while (a hard link's name that moved to an
        // inode of its own, then back). One open copy for both, so a write
        // through either shows through the other at once, as on a disk.
        if let Some(obj) = objs.values().find(|o| o.state.lock().unwrap().id == id).cloned() {
            let mut st = obj.state.lock().unwrap();
            st.handles += 1;
            st.aliased = true;
            drop(st);
            objs.insert(ino, obj.clone());
            return Ok(obj);
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.cache.object_path(id))
            .map_err(io_errno)?;
        self.cache.pin(id);
        let state = ObjState {
            id,
            file,
            dirty_since: None,
            changes: Changes::default(),
            blocks: self.cache.blocks(id),
            base,
            inflight: std::collections::HashSet::new(),
            read_end: 0,
            ahead: 0,
            closed: false,
            written: false,
            handles: 1,
            aliased: false,
        };
        let obj = Arc::new(Obj { state: Mutex::new(state), arrived: tokio::sync::Notify::new() });
        objs.insert(ino, obj.clone());
        Ok(obj)
    }

    /// Whether bytes [offset, offset+len) of an open file are present.
    pub fn has(&self, obj: &Obj, offset: u64, len: u64) -> bool {
        let st = obj.state.lock().unwrap();
        match &st.blocks {
            None => true,
            Some(b) => (offset / BLOCK..(offset + len.max(1)).div_ceil(BLOCK)).all(|i| b.has(i)),
        }
    }

    /// Whether writing needs a copy first (an upload of this content is queued).
    pub fn needs_copy(&self, obj: &Obj) -> bool {
        self.cache.is_frozen(obj.state.lock().unwrap().id)
    }

    /// Identifies the content of an open file: changes when it's replaced
    /// (copy-on-write) or refetched from a new server version.
    pub fn content_key(&self, obj: &Obj) -> (u64, Option<Version>) {
        let st = obj.state.lock().unwrap();
        (st.id, st.base)
    }

    pub fn is_complete(&self, obj: &Obj) -> bool {
        obj.state.lock().unwrap().blocks.is_none()
    }

    /// Make sure the pieces of [offset, offset+len) are present, fetching
    /// the missing ones; and start fetching `ahead` more pieces after them
    /// in the background. Returns as soon as the requested pieces are here:
    /// each piece is written as it arrives, never collected in memory.
    /// All pieces must come from the version the cached ones came from; if
    /// the server's file changed, the cached pieces are dropped and fetching
    /// starts over from the new version.
    pub async fn ensure(&self, obj: &Arc<Obj>, path: Option<&[u8]>, offset: u64, len: u64, ahead: u64) -> Result<(), i32> {
        for _round in 0..100 {
            // Register for wake-ups before looking, so none is missed.
            let arrived = obj.arrived.notified();
            tokio::pin!(arrived);
            arrived.as_mut().enable();

            let (mine, background, waiting) = {
                let mut st = obj.state.lock().unwrap();
                let Some(blocks) = st.blocks.clone() else { return Ok(()) };
                let first = offset / BLOCK;
                let last = (offset + len.max(1)).div_ceil(BLOCK).min(blocks.count());
                let (mut mine, mut background, mut waiting) = (Vec::new(), Vec::new(), false);
                for i in first..last {
                    if blocks.has(i) {
                        continue;
                    }
                    if st.inflight.insert(i) {
                        mine.push(i);
                    } else {
                        waiting = true; // someone else is fetching it
                    }
                }
                background.extend(Self::claim_ahead(&mut st, last, ahead));
                (mine, background, waiting)
            };
            if mine.is_empty() && background.is_empty() && !waiting {
                return Ok(());
            }
            // Deleted while open, and this part never fetched: it's gone.
            let Some(path) = path else {
                self.give_up(obj, mine.iter().chain(&background));
                return Err(libc::EIO);
            };
            self.fetch_in_background(obj, path, background);
            if !mine.is_empty() {
                match self.fetch_pieces(obj, path, mine).await {
                    Ok(()) | Err(RESTART) => continue,
                    Err(e) => return Err(e),
                }
            }
            if waiting {
                arrived.await;
            }
        }
        Err(libc::EAGAIN)
    }

    /// Mark the missing pieces among the `ahead` from `first` in flight, and
    /// return them.
    fn claim_ahead(st: &mut ObjState, first: u64, ahead: u64) -> Vec<u64> {
        let Some(blocks) = &st.blocks else { return Vec::new() };
        let wanted: Vec<u64> = (first..first.saturating_add(ahead).min(blocks.count())).filter(|&i| !blocks.has(i)).collect();
        wanted.into_iter().filter(|&i| st.inflight.insert(i)).collect()
    }

    fn fetch_in_background(&self, obj: &Arc<Obj>, path: &[u8], pieces: Vec<u64>) {
        if pieces.is_empty() {
            return;
        }
        match self.me.upgrade() {
            Some(me) => {
                let (obj, path) = (obj.clone(), path.to_vec());
                tokio::spawn(async move {
                    let _ = me.fetch_pieces(&obj, &path, pieces).await;
                });
            }
            None => self.give_up(obj, &pieces),
        }
    }

    /// Note a read of [offset, offset+size) and return the readahead it
    /// earns, in pieces. Reading on from where the last read ended (give or
    /// take: the kernel sends sequential reads in parallel, so they arrive
    /// a little out of order) earns one that doubles with each new piece; a
    /// jump elsewhere gets none, as it would only compete with the next
    /// jump for the link.
    fn note_read(st: &mut ObjState, offset: u64, size: u32) -> u64 {
        let end = offset + u64::from(size);
        if offset.abs_diff(st.read_end) <= SEQUENTIAL_WITHIN {
            if st.ahead == 0 || offset / BLOCK != st.read_end.saturating_sub(1) / BLOCK {
                st.ahead = (st.ahead * 2).clamp(READAHEAD_MIN, READAHEAD_MAX);
            }
            st.read_end = st.read_end.max(end);
        } else {
            st.ahead = 0;
            st.read_end = end;
        }
        st.ahead
    }

    /// A read was answered from pieces already here: keep the readahead
    /// window ahead of it filled, so a sequential reader doesn't stall a
    /// round trip each time it reaches the end of what was fetched.
    pub fn read_ahead(&self, obj: &Arc<Obj>, path: Option<&[u8]>, offset: u64, size: u32) {
        let pieces = {
            let mut st = obj.state.lock().unwrap();
            if st.blocks.is_none() {
                return;
            }
            let ahead = Self::note_read(&mut st, offset, size);
            if path.is_none() {
                return;
            }
            Self::claim_ahead(&mut st, (offset + u64::from(size)).div_ceil(BLOCK), ahead)
        };
        if let Some(path) = path {
            self.fetch_in_background(obj, path, pieces);
        }
    }

    /// Whether the object is still being fetched (reads may want readahead).
    pub fn is_partial(&self, obj: &Obj) -> bool {
        obj.state.lock().unwrap().blocks.is_some()
    }

    /// Fetch pieces (already marked in flight), writing each as it arrives.
    /// RESTART if the file turned out to have changed on the server.
    async fn fetch_pieces(&self, obj: &Arc<Obj>, path: &[u8], pieces: Vec<u64>) -> Result<(), i32> {
        // The server may not have it at this path yet (renamed while offline).
        self.up.wait_path_idle(path).await;
        let base = obj.state.lock().unwrap().base;
        let total = pieces.len();
        let mut stream = stream::iter(pieces.clone())
            .map(|i| async move {
                let request = Request::ReadPath { path: path.to_vec(), offset: i * BLOCK, size: BLOCK as u32 };
                (i, self.rpc.call(request).await)
            })
            .buffer_unordered(FETCH_PARALLEL);
        let mut done = 0usize;
        let mut outcome = Ok(());
        while let Some((i, result)) = stream.next().await {
            let (data, version) = match result {
                Ok(Response::DataAt { data, version }) => (data, version),
                Ok(_) => {
                    outcome = Err(libc::EIO);
                    break;
                }
                Err(e) => {
                    outcome = Err(e);
                    break;
                }
            };
            let mut st = obj.state.lock().unwrap();
            if st.base != base || st.blocks.is_none() {
                outcome = Err(RESTART); // reset (or completed) meanwhile
                break;
            }
            if !base.is_some_and(|b| b.same_content(&version)) {
                self.reset_to(&mut st, path, version);
                outcome = Err(RESTART);
                break;
            }
            if let Err(e) = st.file.write_all_at(&data, i * BLOCK) {
                outcome = Err(io_errno(e));
                break;
            }
            if let Some(b) = st.blocks.as_mut() {
                b.set(i);
            }
            st.inflight.remove(&i);
            done += 1;
            if done % 16 == 0 || done == total {
                self.save_blocks(&mut st);
            }
            drop(st);
            obj.arrived.notify_waiters();
        }
        drop(stream);
        // Whatever wasn't fetched is no longer in flight.
        {
            let mut st = obj.state.lock().unwrap();
            for i in &pieces {
                st.inflight.remove(i);
            }
            self.save_blocks(&mut st);
        }
        obj.arrived.notify_waiters();
        outcome
    }

    /// Record which pieces are present (and that the object is complete).
    fn save_blocks(&self, st: &mut ObjState) {
        if st.blocks.as_ref().is_some_and(Blocks::all) {
            st.blocks = None;
        }
        self.cache.set_blocks(st.id, st.blocks.as_ref());
        let present = st.blocks.as_ref().map_or_else(|| st.file.metadata().map_or(0, |m| m.len()), |b| b.present() * BLOCK);
        self.cache.set_object_size(st.id, present);
    }

    /// The file changed on the server: what we have is from the old
    /// version. Start over from the new one.
    fn reset_to(&self, st: &mut ObjState, path: &[u8], v: Version) {
        let _ = st.file.set_len(0);
        let _ = st.file.set_len(v.size);
        st.blocks = (v.size > 0).then(|| Blocks::none(v.size));
        st.base = Some(v);
        st.inflight.clear();
        let id = st.id;
        self.cache.set_blocks(id, st.blocks.as_ref());
        self.cache.update(path, |n| {
            if n.object == Some(id) {
                n.version = Some(v);
                n.attr.size = v.size;
                n.attr.mtime = v.mtime;
                n.attr.ctime = v.ctime;
                n.fetched_at = 0;
            }
        });
    }

    fn give_up<'a>(&self, obj: &Obj, pieces: impl IntoIterator<Item = &'a u64>) {
        let mut st = obj.state.lock().unwrap();
        for i in pieces {
            st.inflight.remove(i);
        }
        drop(st);
        obj.arrived.notify_waiters();
    }

    /// Read, fetching what's missing first (with readahead).
    pub async fn read_fetching(&self, obj: &Arc<Obj>, path: Option<&[u8]>, offset: u64, size: u32) -> Result<Vec<u8>, i32> {
        let ahead = Self::note_read(&mut obj.state.lock().unwrap(), offset, size);
        for _ in 0..3 {
            self.ensure(obj, path, offset, u64::from(size), ahead).await?;
            match self.read(obj, offset, size) {
                Err(NOT_HERE) => continue, // reset meanwhile: fetch again
                result => return result,
            }
        }
        Err(libc::EAGAIN)
    }

    /// Write, after fetching the rest of the file if it isn't all here.
    pub async fn write_fetching(&self, obj: &Arc<Obj>, path: Option<&[u8]>, offset: u64, data: &[u8], append: bool) -> Result<u32, i32> {
        self.ensure(obj, path, 0, u64::MAX / 2, 0).await?;
        self.write(obj, path, offset, data, append)
    }

    /// If an upload of the object's current content is queued, move to a
    /// copy before changing it.
    fn unfreeze(&self, obj: &Obj, path: Option<&[u8]>) -> Result<(), i32> {
        let mut st = obj.state.lock().unwrap();
        if self.cache.is_frozen(st.id) {
            let (new, file) = self.cache.copy_object(st.id).map_err(io_errno)?;
            self.cache.pin(new);
            let old = std::mem::replace(&mut st.id, new);
            st.file = file;
            drop(st);
            if let Some(path) = path {
                // Under every name of the file (hard links share it).
                self.cache.update_file(path, |n| n.object = Some(new));
            }
            self.cache.unpin(old);
        }
        Ok(())
    }

    fn mark_dirty(&self, obj: &Obj, path: Option<&[u8]>) {
        let mut st = obj.state.lock().unwrap();
        if st.dirty_since.is_none() {
            st.dirty_since = Some(Instant::now());
            let id = st.id;
            drop(st);
            let Some(path) = path else { return }; // deleted while open
            self.cache.update_file(path, |n| {
                n.dirty = true;
                n.object = Some(id);
            });
        }
    }

    pub fn obj_meta(&self, obj: &Obj) -> Option<std::fs::Metadata> {
        obj.state.lock().unwrap().file.metadata().ok()
    }

    /// A symlink's target, cached as the content of an object.
    pub async fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
        let node = self.stat(path).await?;
        if let Some(id) = node.object {
            if let Ok(target) = std::fs::read(self.cache.object_path(id)) {
                return Ok(target);
            }
        }
        match self.rpc.call(Request::ReadLink { path: path.to_vec() }).await? {
            Response::Link(target) => {
                if let Ok((id, file)) = self.cache.new_object() {
                    if file.write_all_at(&target, 0).is_ok() {
                        self.cache.set_object_size(id, target.len() as u64);
                        self.cache.update(path, |n| n.object = Some(id));
                    }
                }
                Ok(target)
            }
            _ => Err(libc::EIO),
        }
    }

    /// Read from the cached copy; NOT_HERE if part of the range isn't
    /// fetched (checked under the same lock as the read, so a concurrent
    /// version reset can't make it return zeros).
    pub fn read(&self, obj: &Obj, offset: u64, size: u32) -> Result<Vec<u8>, i32> {
        let st = obj.state.lock().unwrap();
        if let Some(b) = &st.blocks {
            if !(offset / BLOCK..(offset + u64::from(size).max(1)).div_ceil(BLOCK)).all(|i| b.has(i)) {
                return Err(NOT_HERE);
            }
        }
        let mut buf = vec![0u8; size as usize];
        let mut filled = 0;
        while filled < buf.len() {
            match st.file.read_at(&mut buf[filled..], offset + filled as u64) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io_errno(e)),
            }
        }
        buf.truncate(filled);
        Ok(buf)
    }

    /// Needs the whole file present (see `write_fetching`).
    pub fn write(&self, obj: &Obj, path: Option<&[u8]>, offset: u64, data: &[u8], append: bool) -> Result<u32, i32> {
        if !self.is_complete(obj) {
            return Err(libc::EIO);
        }
        self.unfreeze(obj, path)?;
        {
            let mut st = obj.state.lock().unwrap();
            let offset = if append { st.file.metadata().map_err(io_errno)?.len() } else { offset };
            st.file.write_all_at(data, offset).map_err(io_errno)?;
            st.changes.write(offset, data.len() as u64);
            st.written = true;
        }
        self.mark_dirty(obj, path);
        Ok(data.len() as u32)
    }

    pub fn truncate_obj(&self, obj: &Obj, path: Option<&[u8]>, size: u64) -> Result<(), i32> {
        self.unfreeze(obj, path)?;
        {
            let mut st = obj.state.lock().unwrap();
            if size == 0 {
                st.blocks = None; // nothing left to fetch
                self.cache.set_blocks(st.id, None);
            } else if st.blocks.is_some() {
                return Err(libc::EIO); // the caller must fetch the rest first
            }
            let current = st.file.metadata().map_err(io_errno)?.len();
            st.file.set_len(size).map_err(io_errno)?;
            st.changes.truncate(size, current);
            st.written = true;
        }
        self.mark_dirty(obj, path);
        Ok(())
    }

    /// A descriptor of this file was closed (FUSE FLUSH). Uploading right
    /// away would upload intermediate states (bash's `echo x > f` closes a
    /// dup of the fd before writing), so just note it; see `upload_closed`.
    pub fn note_closed(&self, obj: &Obj) {
        let mut st = obj.state.lock().unwrap();
        if st.dirty_since.is_some() {
            st.closed = true;
        }
    }

    /// Upload every file written and then closed (by some descriptor) that
    /// isn't uploaded yet. Called before any change to names, attributes,
    /// fsync or sync, so those reach the server after the content.
    pub fn upload_closed(&self, path_of: impl Fn(u64) -> Option<Vec<u8>>) {
        let due: Vec<(u64, Arc<Obj>)> = self
            .objs
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, o)| o.state.lock().unwrap().closed)
            .map(|(ino, o)| (*ino, o.clone()))
            .collect();
        for (ino, obj) in due {
            self.snapshot(&obj, path_of(ino).as_deref());
        }
    }

    /// Queue an upload of the object's current content, if it changed.
    /// Returns the queue id, if one was queued.
    pub fn snapshot(&self, obj: &Obj, path: Option<&[u8]>) -> Option<u64> {
        let mut st = obj.state.lock().unwrap();
        st.closed = false;
        st.dirty_since?;
        st.dirty_since = None;
        let id = st.id;
        let len = st.file.metadata().map(|m| m.len()).unwrap_or(0);
        // The next upload's changes count from this content.
        let patch = std::mem::take(&mut st.changes).patch(len);
        drop(st);
        self.cache.set_object_size(id, len);
        // A file deleted while open is not uploaded. (Unless it still has
        // another name the kernel's inode lost track of: a hard link.)
        let path = match path {
            Some(p) => p.to_vec(),
            None => self.cache.name_of_object(id)?,
        };
        let node = self.cache.get(&path).map_or(0, |n| n.nid);
        Some(self.up.enqueue_upload(Op::Store { path, object: id, node }, patch))
    }

    pub fn release(&self, ino: u64, obj: &Arc<Obj>, path: Option<&[u8]>) {
        self.drop_handle(ino, obj, path, true);
    }

    /// Give back a handle, uploading changes first if `upload`.
    fn drop_handle(&self, ino: u64, obj: &Arc<Obj>, path: Option<&[u8]>, upload: bool) {
        if upload {
            self.snapshot(obj, path);
        }
        let mut objs = self.objs.lock().unwrap();
        let mut st = obj.state.lock().unwrap();
        st.handles -= 1;
        if st.handles == 0 {
            let id = st.id;
            let aliased = st.aliased;
            drop(st);
            if objs.get(&ino).is_some_and(|o| Arc::ptr_eq(o, obj)) {
                objs.remove(&ino);
            }
            if aliased {
                // (Under every inode it was open as.)
                objs.retain(|_, o| !Arc::ptr_eq(o, obj));
            }
            drop(objs);
            self.cache.unpin(id);
        }
    }

    /// Upload now and wait until the server has it (and everything queued
    /// before it).
    pub async fn fsync(&self, obj: Option<&Obj>, path: Option<&[u8]>) -> Result<(), i32> {
        let id = obj.and_then(|o| self.snapshot(o, path));
        // First on this disk, like a local file system: the cache saves its
        // changes a few milliseconds late, so a crash of moshfs could lose
        // the last of them; after fsync it can't.
        let cache = self.cache.clone();
        if !tokio::task::spawn_blocking(move || cache.flush()).await.unwrap_or(false) {
            return Err(libc::EIO);
        }
        let trace = crate::tracing();
        if trace {
            say!("moshfs: [trace] {:.3} fsync waits for {id:?}", now_ms() as f64 / 1000.0);
        }
        match (id, obj, path) {
            (Some(id), _, _) => self.up.wait_finished(id).await,
            // A file with nothing new to upload: only its own queued changes
            // matter (not, say, a big unrelated upload, or anything at all
            // while offline). If there are none, nothing of ours needs to be
            // made durable either.
            (None, Some(_), Some(path)) => {
                if !self.up.is_pending(path) {
                    return Ok(());
                }
                self.up.wait_path_idle(path).await
            }
            _ => self.up.wait_finished(self.cache.last_op_id()).await,
        }
        // Uploaded; now make sure it's on the server's disk, not just in its
        // memory (one file, or with no file, everything).
        let durable = match (obj, path) {
            (Some(_), Some(path)) if !self.up.is_pending(path) => Request::SyncPath { path: Some(path.to_vec()) },
            (Some(_), _) => Request::SyncPath { path: None },
            (None, _) => Request::SyncPath { path: None },
        };
        self.rpc.call(durable).await?;
        // And record on this disk that those changes are done, so a crash
        // now doesn't make the next mount send them again.
        let cache = self.cache.clone();
        let _ = tokio::task::spawn_blocking(move || cache.flush()).await;
        if trace {
            say!("moshfs: [trace] {:.3} fsync done", now_ms() as f64 / 1000.0);
        }
        // A failed upload was reported in the log and its content saved;
        // tell the program too.
        if let (Some(path), Some(_)) = (path, id) {
            if self.cache.get(path).is_some_and(|n| n.fetched_at == 0 && n.object.is_none()) {
                return Err(libc::EIO);
            }
        }
        Ok(())
    }

    /// Queue uploads for open files changed at least `age` ago (files kept
    /// open don't wait for close forever). `path_of` maps an inode to its
    /// current path.
    pub fn flush_open(&self, age: Duration, path_of: impl Fn(u64) -> Option<Vec<u8>>) {
        let due: Vec<(u64, Arc<Obj>)> = self
            .objs
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, o)| o.state.lock().unwrap().dirty_since.is_some_and(|t| t.elapsed() >= age))
            .map(|(ino, o)| (*ino, o.clone()))
            .collect();
        for (ino, obj) in due {
            self.snapshot(&obj, path_of(ino).as_deref());
        }
    }

    /// Change attributes. Size changes to cached content happen locally;
    /// everything else is queued for the server and reflected in the cache.
    #[allow(clippy::too_many_arguments)]
    pub async fn setattr(
        &self,
        ino: u64,
        path: &[u8],
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<SetTime>,
        mtime: Option<SetTime>,
    ) -> Result<Attr, i32> {
        let node = self.stat(path).await?;
        let open = self.objs.lock().unwrap().get(&ino).cloned();

        if let Some(size) = size {
            // A handle of our own for the duration (open_obj shares an open
            // copy), so the file can't be released from under the truncation.
            let was_open = open.is_some();
            let obj = match node.object {
                Some(id) if node.attr.kind == Kind::File => Some(self.open_obj(ino, id, node.version)?),
                _ => None,
            };
            match obj {
                Some(obj) => {
                    let result = async {
                        if size > 0 {
                            self.ensure(&obj, Some(path), 0, u64::MAX / 2, 0).await?;
                        }
                        self.truncate_obj(&obj, Some(path), size)
                    }
                    .await;
                    // truncate(1) on a closed file: no close will follow, so
                    // upload now. Open elsewhere: that close will.
                    self.drop_handle(ino, &obj, Some(path), !was_open);
                    result?;
                }
                None => {
                    let request = Request::SetAttr {
                        path: path.to_vec(),
                        fh: None,
                        mode: None,
                        uid: None,
                        gid: None,
                        size: Some(size),
                        atime: None,
                        mtime: None,
                    };
                    self.up.enqueue_setattr(Op::Request { request, node: node.nid, other: 0 });
                    self.cache.update_file(path, |n| n.attr.size = size);
                }
            }
        }

        // "Now" is our clock's now, sent as such: the server's own clock
        // would differ, and our copy must match the server's file exactly
        // (an upload's mtime comes from our clock too).
        let now = now_secs();
        let at_now = |t: SetTime| match t {
            SetTime::Now => SetTime::At(now.0, now.1),
            t => t,
        };
        let (atime, mtime) = (atime.map(at_now), mtime.map(at_now));
        if mode.is_some() || uid.is_some() || gid.is_some() || atime.is_some() || mtime.is_some() {
            // Keep the cached copy's mtime in step, since an upload sets the
            // server's mtime from it.
            if let (Some(t), Some(obj)) = (mtime, open.as_ref()) {
                let st = obj.state.lock().unwrap();
                let _ = set_file_mtime(&st.file, t);
            } else if let (Some(t), Some(id), true) = (mtime, node.object, node.dirty) {
                if let Ok(f) = File::options().write(true).open(self.cache.object_path(id)) {
                    let _ = set_file_mtime(&f, t);
                }
            }
            let request = Request::SetAttr { path: path.to_vec(), fh: None, mode, uid, gid, size: None, atime, mtime };
            self.up.enqueue_setattr(Op::Request { request, node: node.nid, other: 0 });
            // One file under every name: hard links share their attributes.
            self.cache.update_file(path, |n| {
                if let Some(m) = mode {
                    n.attr.perm = (m & 0o7777) as u16;
                }
                if let Some(u) = uid {
                    n.attr.uid = u;
                }
                if let Some(g) = gid {
                    n.attr.gid = g;
                }
                match mtime {
                    Some(SetTime::At(s, ns)) => n.attr.mtime = (s, ns),
                    Some(SetTime::Now) => n.attr.mtime = now,
                    None => {}
                }
                match atime {
                    Some(SetTime::At(s, ns)) => n.attr.atime = (s, ns),
                    Some(SetTime::Now) => n.attr.atime = now,
                    None => {}
                }
                n.attr.ctime = now;
            });
        }
        let node = self.cache.get(path).ok_or(libc::ENOENT)?;
        Ok(self.effective(ino, &node))
    }

    // ----- creating, deleting, renaming -----------------------------------

    /// Whether the cache knows the parent directory's entries well enough to
    /// decide locally whether `path` exists (fetching the listing first if
    /// it's stale and the server is reachable).
    async fn can_decide(&self, path: &[u8]) -> bool {
        let Some(parent) = parent_of(path) else { return false };
        let Some(dir) = self.cache.get(&parent) else { return false };
        if dir.attr.kind != Kind::Dir {
            return false;
        }
        if dir.listing && self.usable(&parent, &dir) {
            return true;
        }
        if self.offline() && !dir.listing {
            return false; // never listed, and no way to list it now
        }
        self.list(&parent).await.is_ok() && self.cache.get(&parent).is_some_and(|d| d.listing)
    }

    /// Fallback when the cache can't decide: queue the change and wait for
    /// the server's answer (the cache learns the result from the uploader).
    async fn wait_for_server(&self, request: Request) -> Result<Response, i32> {
        self.up.enqueue_and_wait(Op::Request { request, node: 0, other: 0 }).await
    }

    fn new_attr(&self, kind: Kind, mode: u32, size: u64, rdev: u32) -> Attr {
        let now = now_secs();
        Attr {
            ino: 0,
            size,
            blocks: 0,
            atime: now,
            mtime: now,
            ctime: now,
            kind,
            perm: (mode & 0o7777) as u16,
            nlink: if kind == Kind::Dir { 2 } else { 1 },
            uid: self.rpc.remote_ids.uid,
            gid: self.rpc.remote_ids.gid,
            rdev,
            blksize: 4096,
        }
    }

    /// Record a new item in the cache and queue its creation on the server.
    fn create_locally(&self, path: &[u8], attr: &Attr, object: Option<u64>, request: Request) -> u64 {
        let node = Node {
            nid: 0,
            attr: attr.clone(),
            version: None,
            fetched_at: now_ms(),
            listing: attr.kind == Kind::Dir, // a new directory is empty
            object,
            dirty: false,
        };
        let nid = self.cache.put(path, &node);
        self.up.enqueue(Op::Request { request, node: nid, other: 0 });
        nid
    }

    /// Create an empty file and open it.
    pub async fn create(&self, ino_for: impl FnOnce() -> u64, path: &[u8], mode: u32) -> Result<(u64, Arc<Obj>, Attr), i32> {
        let request = Request::CreateFile { path: path.to_vec(), mode };
        let (id, attr) = if self.can_decide(path).await {
            if self.cache.get(path).is_some() {
                return Err(libc::EEXIST);
            }
            let (id, _) = self.cache.new_object().map_err(io_errno)?;
            let attr = self.new_attr(Kind::File, mode, 0, 0);
            self.create_locally(path, &attr, Some(id), request);
            (id, attr)
        } else {
            match self.wait_for_server(request).await? {
                Response::Attr(attr) => {
                    let (id, _) = self.cache.new_object().map_err(io_errno)?;
                    self.cache.update(path, |n| n.object = Some(id));
                    (id, attr)
                }
                _ => return Err(libc::EIO),
            }
        };
        let ino = ino_for();
        let obj = self.open_obj(ino, id, None)?;
        Ok((ino, obj, attr))
    }

    pub async fn mkdir(&self, path: &[u8], mode: u32) -> Result<Attr, i32> {
        let request = Request::Mkdir { path: path.to_vec(), mode };
        if !self.can_decide(path).await {
            return attr_of(self.wait_for_server(request).await?);
        }
        if self.cache.get(path).is_some() {
            return Err(libc::EEXIST);
        }
        let attr = self.new_attr(Kind::Dir, mode, 0, 0);
        self.create_locally(path, &attr, None, request);
        Ok(attr)
    }

    pub async fn mknod(&self, path: &[u8], mode: u32, rdev: u32) -> Result<Attr, i32> {
        let request = Request::Mknod { path: path.to_vec(), mode, rdev };
        if !self.can_decide(path).await {
            return attr_of(self.wait_for_server(request).await?);
        }
        if self.cache.get(path).is_some() {
            return Err(libc::EEXIST);
        }
        let kind = match mode & libc::S_IFMT {
            libc::S_IFIFO => Kind::NamedPipe,
            libc::S_IFCHR => Kind::CharDevice,
            libc::S_IFBLK => Kind::BlockDevice,
            libc::S_IFSOCK => Kind::Socket,
            _ => Kind::File,
        };
        let attr = self.new_attr(kind, mode, 0, rdev);
        let object = if kind == Kind::File { Some(self.cache.new_object().map_err(io_errno)?.0) } else { None };
        self.create_locally(path, &attr, object, request);
        Ok(attr)
    }

    pub async fn symlink(&self, path: &[u8], target: &[u8]) -> Result<Attr, i32> {
        let request = Request::Symlink { target: target.to_vec(), path: path.to_vec() };
        if !self.can_decide(path).await {
            return attr_of(self.wait_for_server(request).await?);
        }
        if self.cache.get(path).is_some() {
            return Err(libc::EEXIST);
        }
        // The target is kept as the object's content, for readlink offline.
        let (id, file) = self.cache.new_object().map_err(io_errno)?;
        file.write_all_at(target, 0).map_err(io_errno)?;
        self.cache.set_object_size(id, target.len() as u64);
        let attr = self.new_attr(Kind::Symlink, 0o777, target.len() as u64, 0);
        self.create_locally(path, &attr, Some(id), request);
        Ok(attr)
    }

    pub async fn link(&self, from: &[u8], to: &[u8]) -> Result<Attr, i32> {
        let request = Request::Link { from: from.to_vec(), to: to.to_vec() };
        let source = self.stat(from).await?;
        if source.attr.kind == Kind::Dir {
            return Err(libc::EPERM);
        }
        if !self.can_decide(to).await {
            return attr_of(self.wait_for_server(request).await?);
        }
        if self.cache.get(to).is_some() {
            return Err(libc::EEXIST);
        }
        // The new name is the same file as the source: one content (writes
        // through either name show under both at once, and offline) and
        // one set of attributes. A file not on the server yet has no
        // server inode number to identify it by: its names share a
        // stand-in until the server's answer replaces it.
        if source.attr.ino == 0 {
            let stand_in = crate::cache::LOCAL_INO | source.nid;
            self.cache.update(from, |n| n.attr.ino = stand_in);
        }
        self.cache.update_file(from, |n| n.attr.nlink += 1);
        let source = self.cache.get(from).ok_or(libc::ENOENT)?;
        let mut attr = source.attr.clone();
        if let Some(id) = source.object.filter(|_| source.dirty) {
            // Written, not uploaded yet: the content file has the size.
            if let Ok(m) = std::fs::metadata(self.cache.object_path(id)) {
                attr.size = m.len();
                attr.blocks = m.blocks();
                attr.mtime = (m.mtime(), m.mtime_nsec() as u32);
            }
        }
        let node = Node {
            nid: 0,
            attr: source.attr.clone(),
            version: source.version,
            fetched_at: now_ms(),
            listing: false,
            object: source.object,
            dirty: source.dirty,
        };
        let nid = self.cache.put(to, &node);
        self.up.enqueue(Op::Request { request, node: nid, other: source.nid });
        Ok(attr)
    }

    pub async fn unlink(&self, path: &[u8]) -> Result<(), i32> {
        let node = self.stat(path).await?;
        if node.attr.kind == Kind::Dir {
            return Err(libc::EISDIR);
        }
        // Only delete the server's file if it's still the version we know
        // (or our own changes since; the server tells those apart). For one
        // not on the server yet, the uploader fills that in once it is.
        let request = Request::Unlink { path: path.to_vec(), expect: node.version };
        // An upload of this file may still be queued; it needs the version.
        self.up.remember_version(node.nid, node.version);
        // Queued while the name is still in the cache: the uploader notes
        // which file it concerns (see Uploader::pending_files).
        self.up.enqueue(Op::Request { request, node: node.nid, other: 0 });
        // Its other names (hard links) have one link less.
        self.cache.update_file(path, |n| n.attr.nlink = n.attr.nlink.saturating_sub(1));
        self.cache.remove_tree(path);
        Ok(())
    }

    pub async fn rmdir(&self, path: &[u8]) -> Result<(), i32> {
        let node = self.stat(path).await?;
        if node.attr.kind != Kind::Dir {
            return Err(libc::ENOTDIR);
        }
        let request = Request::Rmdir { path: path.to_vec() };
        if !self.knows_children(path, &node).await {
            return self.wait_for_server(request).await.map(|_| ());
        }
        if !self.cache.children(path).is_empty() {
            return Err(libc::ENOTEMPTY);
        }
        self.cache.remove_tree(path);
        self.up.enqueue(Op::Request { request, node: node.nid, other: 0 });
        Ok(())
    }

    /// Whether the cache knows all of a directory's entries (listing it
    /// first if needed and possible).
    async fn knows_children(&self, path: &[u8], node: &Node) -> bool {
        if node.listing && self.usable(path, node) {
            return true;
        }
        if self.offline() && !node.listing {
            return false;
        }
        self.list(path).await.is_ok() && self.cache.get(path).is_some_and(|d| d.listing)
    }

    /// Returns whether anything moved (POSIX: renaming one name of a file
    /// onto another name of the same file does nothing).
    pub async fn rename(&self, from: &[u8], to: &[u8], flags: u32) -> Result<bool, i32> {
        let exchange = flags & libc::RENAME_EXCHANGE != 0;
        let source = self.stat(from).await?;
        let fallback = Request::Rename { from: from.to_vec(), to: to.to_vec(), flags, to_guard: Guard::Any };
        if !self.can_decide(to).await {
            return self.wait_for_server(fallback).await.map(|_| true);
        }
        if from == to {
            return Ok(false);
        }
        if let Some(t) = self.cache.get(to) {
            let same_file = !exchange && t.attr.kind != Kind::Dir && t.attr.ino != 0 && t.attr.ino == source.attr.ino;
            if same_file {
                return Ok(false);
            }
        }
        if to.len() > from.len() && to.starts_with(from) && to[from.len()] == b'/' {
            return Err(libc::EINVAL); // into itself
        }
        let target = self.cache.get(to);
        match &target {
            Some(_) if flags & libc::RENAME_NOREPLACE != 0 => return Err(libc::EEXIST),
            None if exchange => return Err(libc::ENOENT),
            Some(t) if !exchange => {
                match (source.attr.kind == Kind::Dir, t.attr.kind == Kind::Dir) {
                    (true, false) => return Err(libc::ENOTDIR),
                    (false, true) => return Err(libc::EISDIR),
                    (true, true) => {
                        if !self.knows_children(to, t).await {
                            return self.wait_for_server(fallback).await.map(|_| true);
                        }
                        if !self.cache.children(to).is_empty() {
                            return Err(libc::ENOTEMPTY);
                        }
                    }
                    (false, false) => {}
                }
            }
            _ => {}
        }
        // Expect the destination as we know it: free, or a known version.
        // Not for a directory: its version changes with every entry added
        // or removed (our own changes too), and the rename can't destroy
        // anything anyway: it fails if the directory isn't empty.
        let to_guard = match (&target, exchange) {
            (_, true) => Guard::Any,
            (None, false) => Guard::Absent,
            (Some(t), false) if t.attr.kind == Kind::Dir => Guard::Any,
            (Some(t), false) => t.version.map_or(Guard::Any, Guard::Version),
        };
        if let Some(t) = target.as_ref().filter(|_| !exchange) {
            // The replaced file leaves the cache; queued uploads of it don't.
            self.up.remember_version(t.nid, t.version);
            // Its other names (hard links) have one link less.
            if t.attr.kind != Kind::Dir {
                self.cache.update_file(to, |n| n.attr.nlink = n.attr.nlink.saturating_sub(1));
            }
        }
        // Queued before the replaced item leaves the cache (see unlink).
        let request = Request::Rename { from: from.to_vec(), to: to.to_vec(), flags, to_guard };
        self.up.enqueue(Op::Request { request, node: source.nid, other: target.map_or(0, |t| t.nid) });
        if exchange {
            self.cache.exchange_trees(from, to);
        } else {
            self.cache.rename_tree(from, to);
        }
        Ok(true)
    }

    pub async fn statfs(&self) -> Result<Response, i32> {
        let have = self.last_statfs.lock().unwrap().is_some();
        match self.ask(Request::StatFs, have).await {
            Ok((r @ Response::StatFs(_), _)) => {
                *self.last_statfs.lock().unwrap() = Some(r.clone());
                Ok(r)
            }
            Err(TIMED_OUT) => self.last_statfs.lock().unwrap().clone().ok_or(libc::EIO),
            Ok(_) => Err(libc::EIO),
            Err(e) => Err(e),
        }
    }
}

/// A fingerprint of a directory's entries (names and kinds, in any order),
/// to tell whether a listing the kernel kept is still the same.
pub fn names_hash<'a>(entries: impl Iterator<Item = (&'a [u8], Kind)>) -> u64 {
    use std::hash::{BuildHasher, Hash, Hasher};
    static STATE: std::sync::OnceLock<foldhash::fast::RandomState> = std::sync::OnceLock::new();
    let state = STATE.get_or_init(Default::default);
    entries.fold(0u64, |acc, (name, kind)| {
        let mut h = state.build_hasher();
        name.hash(&mut h);
        kind.hash(&mut h);
        acc.wrapping_add(h.finish())
    })
}

pub fn join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    if dir.is_empty() {
        return name.to_vec();
    }
    let mut p = dir.to_vec();
    p.push(b'/');
    p.extend_from_slice(name);
    p
}

fn parent_of(path: &[u8]) -> Option<Vec<u8>> {
    if path.is_empty() {
        return None;
    }
    Some(path.iter().rposition(|&b| b == b'/').map_or_else(Vec::new, |i| path[..i].to_vec()))
}

fn attr_of(response: Response) -> Result<Attr, i32> {
    match response {
        Response::Attr(a) => Ok(a),
        _ => Err(libc::EIO),
    }
}

fn io_errno(e: std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(libc::EIO)
}

fn now_secs() -> (i64, u32) {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    (d.as_secs() as i64, d.subsec_nanos())
}

fn set_file_mtime(file: &File, t: SetTime) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: timespec is plain data.
    let mut times: [libc::timespec; 2] = unsafe { std::mem::zeroed() };
    times[0].tv_nsec = libc::UTIME_OMIT;
    match t {
        SetTime::Now => times[1].tv_nsec = libc::UTIME_NOW,
        SetTime::At(s, ns) => {
            times[1].tv_sec = s as libc::time_t;
            times[1].tv_nsec = ns as _;
        }
    }
    // SAFETY: valid descriptor and a 2-element array.
    if unsafe { libc::futimens(file.as_raw_fd(), times.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Changes;

    fn ranges(c: &Changes) -> Vec<(u64, u64)> {
        c.ranges.clone()
    }

    #[test]
    fn writes_merge_when_they_overlap_or_touch() {
        let mut c = Changes::default();
        c.write(10, 5); // 10..15
        c.write(30, 5); // 30..35
        assert_eq!(ranges(&c), vec![(10, 15), (30, 35)]);
        c.write(15, 3); // touches the first
        assert_eq!(ranges(&c), vec![(10, 18), (30, 35)]);
        c.write(12, 20); // 12..32 spans both
        assert_eq!(ranges(&c), vec![(10, 35)]);
        c.write(0, 1);
        assert_eq!(ranges(&c), vec![(0, 1), (10, 35)]);
    }

    #[test]
    fn truncation_clips_ranges_and_remembers_the_smallest_size() {
        let mut c = Changes::default();
        c.write(0, 100);
        c.truncate(50, 100);
        c.truncate(80, 50); // extending isn't a truncation
        c.write(60, 10);
        let p = c.patch(80).unwrap();
        assert_eq!(p.truncate_to, Some(50));
        assert_eq!(p.ranges, vec![(0, 50), (60, 10)]);
        assert_eq!(p.final_len, 80);
        assert_eq!(p.data_len(), 60);
    }

    #[test]
    fn too_many_ranges_means_whole_file() {
        let mut c = Changes::default();
        for i in 0..=Changes::MAX_RANGES as u64 {
            c.write(i * 10, 1);
        }
        assert!(c.patch(100_000).is_none());
    }
}
