//! Server side of change notices (see `proto`): watches the directories
//! the client lists with inotify, and sends what changed in them to every
//! connected client, in numbered batches.
//!
//! Changes made by the client's own requests aren't sent back to it: it
//! knows them already (see `Own`).
//!
//! inotify sees changes made through this machine's kernel to the watched
//! directories' entries. It can't see changes made on another machine to a
//! network filesystem, so directories on those aren't watched (the client
//! then checks with the server as before). It also misses writes through
//! shared memory maps, and changes made through another name of a hard
//! link; the client re-checks what it trusts every so often for those.

use crate::proto::{self, Attr, Change, Notices, Version};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

/// After the first event, wait this long for more, so a burst of changes
/// (a build, an unpacked archive) goes out as one batch.
const GATHER: Duration = Duration::from_millis(5);
/// How long a removal of ours counts as the reason a path is gone. The
/// watcher sees it within milliseconds if its directory is watched; if not,
/// the record must not stay to excuse someone else's removal later.
const REMOVED_FOR: Duration = Duration::from_secs(1);
/// Batches waiting to be sent on one connection; beyond that, the client is
/// told to trust nothing it learned before (`Change::All`).
const BACKLOG: usize = 1024;

const MASK: u32 = libc::IN_ATTRIB
    | libc::IN_MODIFY
    | libc::IN_CLOSE_WRITE
    | libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_ONLYDIR
    | libc::IN_DONT_FOLLOW
    | libc::IN_EXCL_UNLINK;

#[derive(Default)]
struct Left {
    by_path: HashMap<Vec<u8>, Version>,
    /// Inode -> the paths it was left at: a change to a file through one
    /// name changes it under its other names too (hard links).
    names: HashMap<u64, Vec<Vec<u8>>>,
}

/// What this session's own requests did, so their changes aren't sent back
/// to the client that made them.
#[derive(Default)]
pub struct Own {
    /// The version each inode was left at by our own last change to it
    /// (for conflicts: see `server::State::ours`).
    pub versions: Mutex<HashMap<u64, Version>>,
    /// The version our own last change left at each path. What decides
    /// whether a change is ours: inode numbers are reused, and times only
    /// move every clock tick, so someone else's new file can match a
    /// version we left on another (deleted) one; never at the same path.
    left: Mutex<Left>,
    /// Paths our own requests removed (or moved away), and when: until the
    /// watcher has seen that happen (soon after: see `REMOVED_FOR`).
    gone: Mutex<HashMap<Vec<u8>, std::time::Instant>>,
    /// Paths our own requests are changing right now: what happens to them
    /// is decided once the request is done.
    busy: Mutex<HashMap<Vec<u8>, u32>>,
}

impl Own {
    pub fn begin(&self, paths: &[Vec<u8>]) {
        let mut busy = self.busy.lock().unwrap();
        for p in paths {
            *busy.entry(p.clone()).or_default() += 1;
        }
    }

    /// After recording what the request did (`versions`, `removed`).
    pub fn end(&self, paths: &[Vec<u8>]) {
        let mut busy = self.busy.lock().unwrap();
        for p in paths {
            if let Some(n) = busy.get_mut(p) {
                *n -= 1;
                if *n == 0 {
                    busy.remove(p);
                }
            }
        }
    }

    /// Our own change left `version` at `path`.
    pub fn left(&self, path: &[u8], version: Version) {
        let mut guard = self.left.lock().unwrap();
        let left = &mut *guard;
        if left.by_path.len() > 100_000 {
            *left = Left::default(); // (only costs notices of our own changes)
        }
        if let Some(old) = left.by_path.insert(path.to_vec(), version) {
            if old.ino != version.ino {
                if let Some(names) = left.names.get_mut(&old.ino) {
                    names.retain(|p| p != path);
                }
            }
        }
        let names = left.names.entry(version.ino).or_default();
        if !names.iter().any(|p| p == path) {
            if names.len() >= 64 {
                names.remove(0); // (a file renamed over and over: its old names)
            }
            names.push(path.to_vec());
        }
        // Its other names, as we left them, are of this version now too.
        for other in names.iter() {
            if let Some(v) = left.by_path.get_mut(other) {
                if v.ino == version.ino {
                    *v = version;
                }
            }
        }
    }

    /// The paths our own changes left inode `ino` at (its names, as far as
    /// we know).
    pub fn names_of(&self, ino: u64) -> Vec<Vec<u8>> {
        self.left.lock().unwrap().names.get(&ino).cloned().unwrap_or_default()
    }

    /// Our own request removed `path` (call only if its directory is
    /// watched: the record is used up when the watcher sees it go).
    pub fn removed(&self, path: &[u8]) {
        let mut gone = self.gone.lock().unwrap();
        if gone.len() > 10_000 {
            gone.retain(|_, at| at.elapsed() < REMOVED_FOR);
        }
        gone.insert(path.to_vec(), std::time::Instant::now());
    }

    fn is_busy(&self, path: &[u8]) -> bool {
        self.busy.lock().unwrap().contains_key(path)
    }

    /// Whether what is at `path` now (`now`: its attributes, None if
    /// nothing) is just what our own last change left there. `named`: the
    /// question is about the name (it was added, removed or replaced): if
    /// something is there now, a record of our removing it isn't the last
    /// word, and is dropped, so it can't excuse someone else's removal of
    /// the name later.
    fn left_by_us(&self, path: &[u8], now: Option<&Attr>, named: bool) -> bool {
        match now {
            Some(a) => {
                if named {
                    self.gone.lock().unwrap().remove(path);
                }
                self.left.lock().unwrap().by_path.get(path) == Some(&a.version())
            }
            // Gone as we left it: nothing new, however many events (of its
            // making and removal) are still to be looked at. (The record
            // lasts until something is seen there, or REMOVED_FOR.)
            None => self.gone.lock().unwrap().get(path).is_some_and(|at| at.elapsed() < REMOVED_FOR),
        }
    }
}

/// What a batch of events says changed, before deciding what to send.
#[derive(Default)]
struct Marks {
    all: bool,
    /// Names added, removed or replaced: directory -> entries.
    entries: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>>,
    /// Attributes or content changed.
    attrs: BTreeSet<Vec<u8>>,
    /// Removed or replaced, with watches below it (never left out).
    gone: BTreeSet<Vec<u8>>,
}

pub struct Watcher {
    fd: OwnedFd,
    root: PathBuf,
    own: Arc<Own>,
    /// The number of the last batch made.
    seq: AtomicU64,
    watches: Mutex<Watches>,
    listeners: Mutex<Vec<Listener>>,
}

#[derive(Default)]
struct Watches {
    by_wd: std::collections::HashMap<i32, Vec<u8>>,
    by_path: BTreeMap<Vec<u8>, i32>,
    /// Each watched directory's inode number: a directory moved along with
    /// an ancestor whose own directory isn't watched sends no event, and
    /// its path then names something else.
    dir_ino: HashMap<i32, u64>,
    /// The system's limit on watches was reached.
    full: bool,
}

struct Listener {
    tx: mpsc::Sender<Arc<Vec<u8>>>,
    /// Batches were dropped (the client was too slow to take them): it must
    /// be told before anything else.
    lost: bool,
}

impl Watcher {
    pub fn new(root: PathBuf, own: Arc<Own>) -> io::Result<Arc<Self>> {
        // SAFETY: plain syscall; the result is checked.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is a new descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let watcher = Arc::new(Watcher {
            fd,
            root,
            own,
            seq: AtomicU64::new(0),
            watches: Mutex::new(Watches::default()),
            listeners: Mutex::new(Vec::new()),
        });
        let w = watcher.clone();
        std::thread::Builder::new().name("watch".into()).spawn(move || w.run())?;
        Ok(watcher)
    }

    /// The number of the last batch made. Read it before looking at the
    /// filesystem: any change after that comes with a higher number.
    pub fn seen(&self) -> u64 {
        self.seq.load(Ordering::SeqCst)
    }

    /// Watch the directory `rel` (at `abs`). Call before reading it, so
    /// changes after the read are noticed. False if it can't be watched.
    pub fn watch(&self, rel: &[u8], abs: &Path) -> bool {
        if !watchable(abs) {
            return false;
        }
        let ino_of = |abs: &Path| std::fs::symlink_metadata(abs).ok().map(|m| std::os::unix::fs::MetadataExt::ino(&m));
        let Some(ino) = ino_of(abs) else { return false };
        // Watches found to follow a directory that moved away unseen: what
        // was said under those names may be wrong, and is said again.
        let mut stale = Vec::new();
        let watched = {
            let mut w = self.watches.lock().unwrap();
            if let Some(&wd) = w.by_path.get(rel) {
                if w.by_wd.get(&wd).is_some_and(|p| p == rel) {
                    if w.dir_ino.get(&wd) == Some(&ino) {
                        return true;
                    }
                    self.forget(&mut w, rel);
                    stale.push(rel.to_vec());
                }
            }
            let mut watched = self.add_watch(&mut w, rel, abs, ino);
            if let Err(Some(other)) = &watched {
                if ino_of(&self.abs(other)) == Some(ino) {
                    // The same directory under another name (a bind
                    // mount): its notices would name only one of them.
                    if crate::tracing() {
                        log!("[trace] watch: {:?} is also known as {:?}", String::from_utf8_lossy(rel), String::from_utf8_lossy(other));
                    }
                } else {
                    // It moved here from there, unseen.
                    if crate::tracing() {
                        log!("[trace] watch: {:?} moved here from {:?}", String::from_utf8_lossy(rel), String::from_utf8_lossy(other));
                    }
                    let other = other.clone();
                    self.forget(&mut w, &other);
                    stale.push(other);
                    watched = self.add_watch(&mut w, rel, abs, ino);
                }
            }
            watched.is_ok()
        };
        if !stale.is_empty() {
            self.send(stale.into_iter().map(Change::Gone).collect());
        }
        watched
    }

    fn abs(&self, rel: &[u8]) -> PathBuf {
        if rel.is_empty() { self.root.clone() } else { self.root.join(std::ffi::OsStr::from_bytes(rel)) }
    }

    /// Watch directory `rel` (inode `ino`). Err(Some(path)): it already is,
    /// as `path`.
    fn add_watch(&self, w: &mut Watches, rel: &[u8], abs: &Path, ino: u64) -> Result<(), Option<Vec<u8>>> {
        if w.full {
            return Err(None);
        }
        let Ok(c) = CString::new(abs.as_os_str().as_bytes()) else { return Err(None) };
        // SAFETY: valid fd and NUL-terminated path.
        let wd = unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), c.as_ptr(), MASK) };
        if wd < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::ENOSPC) {
                log!("reached the system's limit on inotify watches (fs.inotify.max_user_watches): \
                             directories listed from now on are checked on each use instead");
                w.full = true;
            }
            return Err(None);
        }
        match w.by_wd.get(&wd) {
            Some(other) if other != rel => Err(Some(other.clone())),
            _ => {
                w.by_wd.insert(wd, rel.to_vec());
                w.by_path.insert(rel.to_vec(), wd);
                w.dir_ino.insert(wd, ino);
                Ok(())
            }
        }
    }

    /// Whether the directory `rel` is watched.
    pub fn is_watched(&self, rel: &[u8]) -> bool {
        let w = self.watches.lock().unwrap();
        w.by_path.get(rel).is_some_and(|wd| w.by_wd.get(wd).is_some_and(|p| p == rel))
    }

    /// Notices for a new connection, as encoded frames; the first is empty.
    pub fn listen(&self) -> mpsc::Receiver<Arc<Vec<u8>>> {
        let (tx, rx) = mpsc::channel(BACKLOG);
        let mut listeners = self.listeners.lock().unwrap();
        // Numbered as of now: changes before this aren't sent on it.
        let start = Notices { seq: self.seen(), changes: Vec::new() };
        let _ = tx.try_send(Arc::new(frame(&start)));
        listeners.push(Listener { tx, lost: false });
        rx
    }

    fn run(&self) {
        let mut buf = vec![0u8; 64 << 10];
        // Changes to paths our own requests were busy with, to decide on later.
        let mut held = Marks::default();
        loop {
            let waiting = self.listeners.lock().unwrap().iter().any(|l| l.lost);
            let holding = !held.entries.is_empty() || !held.attrs.is_empty();
            // With a client still to be told it lost notices, or changes held
            // back, look again soon.
            let timeout = if holding { 20 } else if waiting { 50 } else { -1 };
            let mut pfd = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one valid pollfd.
            let n = unsafe { libc::poll(&mut pfd, 1, timeout) };
            if n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                log!("watching for changes failed: {}", io::Error::last_os_error());
                return;
            }
            let mut marks = std::mem::take(&mut held);
            if n > 0 {
                std::thread::sleep(GATHER);
                while let Some(len) = self.read_events(&mut buf) {
                    self.parse(&buf[..len], &mut marks);
                }
            }
            let changes = self.decide(marks, &mut held);
            if !changes.is_empty() || waiting {
                self.send(changes);
            }
        }
    }

    /// Whatever events are queued, or None when there are none left.
    fn read_events(&self, buf: &mut [u8]) -> Option<usize> {
        // SAFETY: buf is valid for writes of its length.
        let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        (n > 0).then_some(n as usize)
    }

    fn parse(&self, mut buf: &[u8], marks: &mut Marks) {
        let header = std::mem::size_of::<libc::inotify_event>();
        let mut w = self.watches.lock().unwrap();
        while buf.len() >= header {
            // SAFETY: the kernel writes whole events; read_unaligned copes
            // with the buffer's alignment.
            let ev: libc::inotify_event = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast()) };
            let end = header + ev.len as usize;
            let Some(raw_name) = buf.get(header..end) else { break };
            let name = &raw_name[..raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len())];
            buf = &buf[end..];
            if ev.mask & libc::IN_Q_OVERFLOW != 0 {
                marks.all = true;
                continue;
            }
            let Some(dir) = w.by_wd.get(&ev.wd).cloned() else {
                if crate::tracing() && ev.mask & libc::IN_IGNORED == 0 {
                    log!("[trace] watch: event {:#x} {:?} for unknown watch {}", ev.mask, String::from_utf8_lossy(name), ev.wd);
                }
                continue;
            };
            if ev.mask & libc::IN_IGNORED != 0 {
                // The directory is gone (or no longer watched).
                w.by_wd.remove(&ev.wd);
                w.dir_ino.remove(&ev.wd);
                if w.by_path.get(&dir) == Some(&ev.wd) {
                    w.by_path.remove(&dir);
                }
                marks.gone.insert(dir);
                continue;
            }
            if name.is_empty() {
                // The directory itself.
                if ev.mask & (libc::IN_DELETE_SELF | libc::IN_MOVE_SELF) != 0 {
                    self.forget(&mut w, &dir);
                    marks.gone.insert(dir);
                } else if ev.mask & libc::IN_ATTRIB != 0 {
                    marks.attrs.insert(dir);
                }
                continue;
            }
            let path = join(&dir, name);
            if crate::tracing() && std::env::var_os("MOSHFS_TEST_TRACE_EVENTS").is_some() {
                log!("[trace] watch: event {:#x} {:?}", ev.mask, String::from_utf8_lossy(&path));
            }
            if ev.mask & (libc::IN_CREATE | libc::IN_DELETE | libc::IN_MOVED_FROM | libc::IN_MOVED_TO) != 0 {
                // Watches below a directory moved or removed keep following
                // it, under names that no longer hold: drop them, and say so
                // (even if we did it). A new one has none below yet.
                if ev.mask & libc::IN_ISDIR != 0 && ev.mask & libc::IN_CREATE == 0 && self.forget(&mut w, &path) {
                    marks.gone.insert(path.clone());
                }
                marks.entries.entry(dir).or_default().insert(path);
            } else {
                marks.attrs.insert(path);
            }
        }
    }

    /// Decide what to send for a batch: not what our own requests did, and
    /// nothing yet about paths they're still busy with (moved to `held`).
    fn decide(&self, mut marks: Marks, held: &mut Marks) -> Vec<Change> {
        if marks.all {
            *held = Marks::default();
            return vec![Change::All];
        }
        let stat = |path: &[u8]| -> Option<Attr> {
            let abs = if path.is_empty() { self.root.clone() } else { self.root.join(std::ffi::OsStr::from_bytes(path)) };
            std::fs::symlink_metadata(abs).ok().map(|m| crate::server::attr_of(&m))
        };
        let mut changes: Vec<Change> = marks.gone.iter().map(|p| Change::Gone(p.clone())).collect();
        for path in std::mem::take(&mut marks.attrs) {
            if self.own.is_busy(&path) {
                held.attrs.insert(path);
                continue;
            }
            let now = stat(&path);
            if !self.own.left_by_us(&path, now.as_ref(), false) {
                changes.push(Change::Attr(path));
            }
        }
        for (dir, names) in std::mem::take(&mut marks.entries) {
            let mut ours_only = true;
            let mut decided = false;
            for path in names {
                if self.own.is_busy(&path) {
                    held.entries.entry(dir.clone()).or_default().insert(path);
                    continue;
                }
                decided = true;
                if marks.gone.contains(&path) || !self.own.left_by_us(&path, stat(&path).as_ref(), true) {
                    ours_only = false;
                    changes.push(Change::Gone(path));
                }
            }
            if !decided {
                continue;
            }
            // The client made these changes itself, so its listing is right;
            // only the directory's own attributes (times) are news to it.
            match stat(&dir) {
                Some(attr) if ours_only => changes.push(Change::Attrs(dir, attr)),
                _ => changes.push(Change::Entries(dir)),
            }
        }
        dedup(changes)
    }

    /// Stop watching `path` and everything below it. False if none were.
    fn forget(&self, w: &mut Watches, path: &[u8]) -> bool {
        let below: Vec<(Vec<u8>, i32)> = subtree(&w.by_path, path).map(|(p, &wd)| (p.clone(), wd)).collect();
        let any = !below.is_empty();
        for (p, wd) in below {
            if crate::tracing() {
                log!("[trace] watch: forget {:?} (watch {wd})", String::from_utf8_lossy(&p));
            }
            w.by_path.remove(&p);
            w.by_wd.remove(&wd);
            w.dir_ino.remove(&wd);
            // SAFETY: valid fd; a stale wd just fails.
            unsafe { libc::inotify_rm_watch(self.fd.as_raw_fd(), wd) };
        }
        w.full = false;
        any
    }

    /// Send `changes` now, in a batch of their own.
    pub fn tell(&self, changes: Vec<Change>) {
        self.send(changes);
    }

    fn send(&self, changes: Vec<Change>) {
        let mut listeners = self.listeners.lock().unwrap();
        listeners.retain(|l| !l.tx.is_closed());
        if listeners.is_empty() {
            return;
        }
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let batch = (!changes.is_empty()).then(|| Arc::new(frame(&Notices { seq, changes })));
        let lost = Arc::new(frame(&Notices { seq, changes: vec![Change::All] }));
        for l in listeners.iter_mut() {
            // All covers this batch too.
            let next = if l.lost { Some(&lost) } else { batch.as_ref() };
            let Some(next) = next else { continue };
            match l.tx.try_send(next.clone()) {
                Ok(()) => l.lost = false,
                Err(mpsc::error::TrySendError::Full(_)) => l.lost = true,
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
    }
}

/// Whether inotify sees every change to a directory on this filesystem:
/// not on network ones, changed from other machines too.
fn watchable(abs: &Path) -> bool {
    const NFS: i64 = 0x6969;
    const SMB: i64 = 0x517B;
    const CIFS: i64 = 0xFF53_4D42;
    const SMB2: i64 = 0xFE53_4D42;
    const FUSE: i64 = 0x6573_5546;
    const CEPH: i64 = 0x00C3_6400;
    const V9FS: i64 = 0x0102_1997;
    const AFS: i64 = 0x5346_414F;
    const CODA: i64 = 0x7375_7245;
    const OCFS2: i64 = 0x7461_636F;
    const GFS2: i64 = 0x0116_1970;
    const LUSTRE: i64 = 0x0BD0_0BD0;
    const GPFS: i64 = 0x4750_4653;
    let Ok(c) = CString::new(abs.as_os_str().as_bytes()) else { return false };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: valid path and output buffer.
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return false;
    }
    let kind = st.f_type as i64 & 0xFFFF_FFFF;
    ![NFS, SMB, CIFS, SMB2, FUSE, CEPH, V9FS, AFS, CODA, OCFS2, GFS2, LUSTRE, GPFS].contains(&kind)
}

fn frame(n: &Notices) -> Vec<u8> {
    let body = proto::to_wire(n).unwrap_or_else(|_| proto::to_wire(&Notices { seq: n.seq, changes: vec![Change::All] }).expect("small"));
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// Drop repeats, keeping the first of each.
fn dedup(changes: Vec<Change>) -> Vec<Change> {
    if changes.contains(&Change::All) {
        return vec![Change::All];
    }
    let mut seen = std::collections::HashSet::new();
    changes.into_iter().filter(|c| seen.insert(c.clone())).collect()
}

pub fn join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    if dir.is_empty() {
        return name.to_vec();
    }
    let mut p = Vec::with_capacity(dir.len() + 1 + name.len());
    p.extend_from_slice(dir);
    p.push(b'/');
    p.extend_from_slice(name);
    p
}

/// The entries of a map keyed by relative path at or below `path`.
pub fn subtree<'a, V>(map: &'a BTreeMap<Vec<u8>, V>, path: &[u8]) -> impl Iterator<Item = (&'a Vec<u8>, &'a V)> {
    let (exact, below) = if path.is_empty() {
        (None, map.range::<Vec<u8>, _>(..))
    } else {
        let mut from = path.to_vec();
        from.push(b'/');
        let mut to = path.to_vec();
        to.push(b'/' + 1);
        (map.get_key_value(path), map.range(from..to))
    };
    exact.into_iter().chain(below)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subtrees_hold_only_whats_below() {
        let map: BTreeMap<Vec<u8>, ()> =
            ["a", "a b", "a/b", "a/b/c", "a.txt", "a0", "ab", "b"].iter().map(|k| (k.as_bytes().to_vec(), ())).collect();
        let keys = |p: &str| subtree(&map, p.as_bytes()).map(|(k, _)| String::from_utf8(k.clone()).unwrap()).collect::<Vec<_>>();
        assert_eq!(keys("a"), ["a", "a/b", "a/b/c"]);
        assert_eq!(keys("a/b"), ["a/b", "a/b/c"]);
        assert_eq!(keys("").len(), 8);
        assert_eq!(keys("c"), Vec::<String>::new());
    }

    /// A root with directory `d` (holding file `f` and directory `sub`),
    /// watched; and its notices.
    fn setup(name: &str, own: Arc<Own>) -> (PathBuf, Arc<Watcher>, mpsc::Receiver<Arc<Vec<u8>>>) {
        let root = std::env::temp_dir().join(format!("moshfs-watch-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("d/sub")).unwrap();
        std::fs::write(root.join("d/f"), b"x").unwrap();
        let w = Watcher::new(root.clone(), own).unwrap();
        let mut rx = w.listen();
        assert_eq!(decode(&rx.try_recv().unwrap()), Notices { seq: 0, changes: vec![] });
        assert!(w.watch(b"d", &root.join("d")));
        assert!(w.watch(b"d/sub", &root.join("d/sub")));
        (root, w, rx)
    }

    /// What arrives within `wait`, all numbered after `after`.
    fn collect(rx: &mut mpsc::Receiver<Arc<Vec<u8>>>, after: u64, wait: Duration) -> Vec<Change> {
        let mut got = Vec::new();
        let deadline = std::time::Instant::now() + wait;
        while std::time::Instant::now() < deadline {
            match rx.try_recv() {
                Ok(f) => {
                    let n = decode(&f);
                    assert!(n.seq > after);
                    got.extend(n.changes);
                }
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        got
    }

    #[test]
    fn changes_in_a_watched_directory_are_noticed() {
        let (root, w, mut rx) = setup("others", Arc::default());
        let before = w.seen();
        std::fs::write(root.join("d/f"), b"yy").unwrap();
        std::fs::write(root.join("d/new"), b"").unwrap();
        std::fs::rename(root.join("d/sub"), root.join("d/moved")).unwrap();
        let got = collect(&mut rx, before, Duration::from_millis(300));
        let has = |c: Change| got.contains(&c);
        assert!(has(Change::Attr(b"d/f".to_vec())), "{got:?}");
        assert!(has(Change::Entries(b"d".to_vec())), "{got:?}");
        assert!(has(Change::Gone(b"d/new".to_vec())), "{got:?}");
        assert!(has(Change::Gone(b"d/sub".to_vec())), "{got:?}");
        assert!(has(Change::Gone(b"d/moved".to_vec())), "{got:?}");
        // The moved directory's watch went with its old name.
        assert!(!w.watches.lock().unwrap().by_path.contains_key(b"d/sub".as_slice()));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn our_own_changes_arent_sent_back() {
        let own = Arc::new(Own::default());
        let (root, w, mut rx) = setup("own", own.clone());
        let before = w.seen();
        let version = |p: &str| {
            let a = crate::server::attr_of(&std::fs::symlink_metadata(root.join(p)).unwrap());
            own.left(p.as_bytes(), a.version());
        };
        // As the server does it: busy while changing, then recorded.
        let ours = |paths: &[&str], change: &dyn Fn()| {
            let paths: Vec<Vec<u8>> = paths.iter().map(|p| p.as_bytes().to_vec()).collect();
            own.begin(&paths);
            change();
            std::thread::sleep(Duration::from_millis(20)); // its events arrive meanwhile
            own.end(&paths);
        };
        ours(&["d/f"], &|| {
            std::fs::write(root.join("d/f"), b"changed").unwrap();
            version("d/f");
        });
        ours(&["d/new"], &|| {
            std::fs::write(root.join("d/new"), b"").unwrap();
            version("d/new");
        });
        ours(&["d/sub"], &|| {
            std::fs::remove_dir(root.join("d/sub")).unwrap();
            own.removed(b"d/sub");
        });
        let got = collect(&mut rx, before, Duration::from_millis(300));
        // Only the directory's new times, and that the removed one is gone
        // (its watch went with it).
        assert!(got.iter().all(|c| matches!(c, Change::Attrs(d, _) if d == b"d") || *c == Change::Gone(b"d/sub".to_vec())), "{got:?}");
        assert!(got.iter().any(|c| matches!(c, Change::Attrs(..))), "{got:?}");
        // Someone else's change still is.
        let before = w.seen();
        std::fs::write(root.join("d/f"), b"theirs").unwrap();
        let got = collect(&mut rx, before, Duration::from_millis(300));
        assert_eq!(got, [Change::Attr(b"d/f".to_vec())]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_directory_moved_unseen_is_watched_again_where_it_is() {
        let own = Arc::new(Own::default());
        let (root, w, mut rx) = setup("moved", own);
        // "a/b" watched, but not "a" or the top: moving "a" sends nothing.
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        assert!(w.watch(b"a/b", &root.join("a/b")));
        std::fs::rename(root.join("a"), root.join("x")).unwrap();
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        // Listed again: a different directory now, watched as such, and
        // what was said under the name is in doubt.
        let before = w.seen();
        assert!(w.watch(b"a/b", &root.join("a/b")));
        assert!(collect(&mut rx, before, Duration::from_millis(100)).contains(&Change::Gone(b"a/b".to_vec())));
        let before = w.seen();
        std::fs::write(root.join("a/b/new"), b"").unwrap();
        let got = collect(&mut rx, before, Duration::from_millis(300));
        assert!(got.contains(&Change::Gone(b"a/b/new".to_vec())), "{got:?}");
        // And the old one, listed where it is now, is watched there.
        assert!(w.watch(b"x/b", &root.join("x/b")));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn our_change_through_one_name_isnt_sent_back_under_another() {
        let own = Arc::new(Own::default());
        let (root, w, mut rx) = setup("links", own.clone());
        let version = |p: &str| crate::server::attr_of(&std::fs::symlink_metadata(root.join(p)).unwrap()).version();
        let ours = |paths: &[&str], change: &dyn Fn()| {
            let paths: Vec<Vec<u8>> = paths.iter().map(|p| p.as_bytes().to_vec()).collect();
            own.begin(&paths);
            change();
            std::thread::sleep(Duration::from_millis(20));
            own.end(&paths);
        };
        let before = w.seen();
        // Our link, then our write through "d/f", before the watcher looks
        // at the new name: it finds "d/link" changed since the link left it,
        // by the write, which was ours too.
        ours(&["d/link", "d/f"], &|| {
            std::fs::hard_link(root.join("d/f"), root.join("d/link")).unwrap();
            own.left(b"d/f", version("d/f"));
            own.left(b"d/link", version("d/link"));
            std::thread::sleep(Duration::from_millis(20)); // (a later clock tick)
            std::fs::write(root.join("d/f"), b"ours, under both names").unwrap();
            own.left(b"d/f", version("d/f"));
        });
        let got = collect(&mut rx, before, Duration::from_millis(300));
        assert!(got.iter().all(|c| matches!(c, Change::Attrs(d, _) if d == b"d")), "{got:?}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn our_request_inside_our_new_directory_doesnt_make_it_news() {
        let own = Arc::new(Own::default());
        let (root, w, mut rx) = setup("inside", own.clone());
        let left = |p: &str| own.left(p.as_bytes(), crate::server::attr_of(&std::fs::symlink_metadata(root.join(p)).unwrap()).version());
        let before = w.seen();
        // Our mkdir, recorded; then at once our create inside it, which
        // changes the new directory (size, times) while the watcher looks
        // at its making: held (the server holds a request's directories
        // busy too), not taken for someone else's.
        own.begin(&[b"d".to_vec(), b"d/new".to_vec()]);
        std::fs::create_dir(root.join("d/new")).unwrap();
        left("d/new");
        left("d");
        own.end(&[b"d".to_vec(), b"d/new".to_vec()]);
        own.begin(&[b"d/new".to_vec(), b"d/new/f".to_vec()]);
        std::fs::write(root.join("d/new/f"), b"").unwrap();
        std::thread::sleep(Duration::from_millis(50)); // the watcher decides meanwhile
        left("d/new/f");
        left("d/new");
        own.end(&[b"d/new".to_vec(), b"d/new/f".to_vec()]);
        let got = collect(&mut rx, before, Duration::from_millis(300));
        assert!(got.iter().all(|c| matches!(c, Change::Attrs(d, _) if d == b"d")), "{got:?}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn our_removal_doesnt_excuse_someone_elses_later() {
        let own = Arc::new(Own::default());
        let (root, w, mut rx) = setup("again", own.clone());
        let x = root.join("d/x");
        std::fs::write(&x, b"1").unwrap();
        collect(&mut rx, 0, Duration::from_millis(100)); // (its creation)
        let before = w.seen();
        // We remove the name and make it again, quickly (one batch).
        own.begin(&[b"d/x".to_vec()]);
        std::fs::remove_file(&x).unwrap();
        own.removed(b"d/x");
        std::fs::write(&x, b"2").unwrap();
        let a = crate::server::attr_of(&std::fs::symlink_metadata(&x).unwrap());
        own.left(b"d/x", a.version());
        own.end(&[b"d/x".to_vec()]);
        let got = collect(&mut rx, before, Duration::from_millis(200));
        assert!(!got.contains(&Change::Gone(b"d/x".to_vec())), "{got:?}");
        // Then someone else removes it: that is news.
        let before = w.seen();
        std::fs::remove_file(&x).unwrap();
        let got = collect(&mut rx, before, Duration::from_millis(200));
        assert!(got.contains(&Change::Gone(b"d/x".to_vec())), "{got:?}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    fn decode(frame: &[u8]) -> Notices {
        let len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
        proto::from_wire(&frame[4..4 + len]).unwrap()
    }
}
