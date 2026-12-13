//! FUSE side. Each kernel request is handed to the tokio runtime and answered
//! from there, so one operation waiting on the network never blocks the
//! others (or the FUSE thread).
//!
//! Inode numbers are local: the client maps each one to a path relative to
//! the export root, as sshfs does, and the server only ever sees paths. When
//! a rename or unlink succeeds, the map is updated to match.
//!
//! With the cache (the default) most operations are answered by `Cached`;
//! with --no-cache, and for files too big to cache, they go straight to the
//! server ("direct").

use crate::cache::LOCAL_INO;
use crate::cached::{Cached, KernelChanges, Obj, Opened, FLUSH_AFTER};
use crate::client::Rpc;
use crate::proto::{self, Attr, Kind, Request as P, Response, SetTime};
use fuser::{
    consts,
    FileAttr, FileType, Filesystem, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty,
    ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, TimeOrNow,
};
use libc::{EBADF, EIO, ENOENT, EROFS};
use foldhash::{HashMap, HashMapExt};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::runtime::Handle as Runtime;
use tokio::sync::watch;

/// The mount's lifecycle, for what Ctrl-C does (see client::mount).
pub const PHASE_STARTING: u8 = 0;
pub const PHASE_MOUNTED: u8 = 1;
pub const PHASE_STOPPING: u8 = 2;

/// How long the kernel may cache attributes, lookups (including "doesn't
/// exist") and listings, in milliseconds: --attr-timeout with the cache
/// (the cache itself trusts its answers that long), 1 s without.
static TTL_MS: AtomicU64 = AtomicU64::new(1000);

fn ttl() -> Duration {
    Duration::from_millis(TTL_MS.load(Ordering::Relaxed))
}
const ROOT_INO: u64 = 1;

/// Files owned by the remote user appear as owned by the local user, and
/// the other way round for chown.
#[derive(Clone, Copy)]
pub struct IdMap {
    pub remote_uid: u32,
    pub remote_gid: u32,
    pub local_uid: u32,
    pub local_gid: u32,
}

impl IdMap {
    fn to_remote_uid(self, uid: u32) -> u32 {
        if uid == self.local_uid { self.remote_uid } else { uid }
    }
    fn to_remote_gid(self, gid: u32) -> u32 {
        if gid == self.local_gid { self.remote_gid } else { gid }
    }
}

#[derive(Default)]
struct Inodes {
    /// Each inode's names: one, or several for a hard-linked file (requests
    /// about the inode use the first; any would do).
    names: HashMap<u64, Vec<PathBuf>>,
    /// Name -> inode. Keyed by the path's bytes: comparing those is one
    /// memcmp, where comparing Paths splits both into components every time.
    /// Everything below "a" is the range ["a/", "a0") ('0' follows '/').
    inos: std::collections::BTreeMap<Vec<u8>, u64>,
    /// File identity (see `file_identity`) -> inode, so that every name of
    /// a hard-linked file is the same inode to the kernel, as on a local
    /// disk (one page cache, one set of attributes, one st_ino, which is
    /// how rsync -H, cp -a, tar and du recognise hard links).
    by_file: HashMap<u64, u64>,
    /// Inode -> the identities it goes by.
    files_of: HashMap<u64, Vec<u64>>,
    /// How many times the kernel was given each inode (it forgets them).
    lookups: HashMap<u64, u64>,
    next: u64,
}

/// What makes two names the same file: the server's inode number (or the
/// cache's stand-in for a file linked before it reached the server). None
/// for directories (they have one name) and for files not identified yet.
fn file_identity(attr: &Attr) -> Option<u64> {
    (attr.kind != Kind::Dir && attr.ino != 0).then_some(attr.ino)
}

impl Inodes {
    fn new() -> Self {
        let mut inodes = Inodes { next: ROOT_INO + 1, ..Default::default() };
        inodes.names.insert(ROOT_INO, vec![PathBuf::new()]);
        inodes.inos.insert(Vec::new(), ROOT_INO);
        inodes
    }

    fn path(&self, ino: u64) -> Option<PathBuf> {
        self.names.get(&ino).and_then(|n| n.first()).cloned()
    }

    /// The inode for `path`: the one it has, else the one of the same file
    /// under another name, else a new one. `attr`: its attributes, if fresh
    /// (for its identity, and its number: see `new_ino`).
    fn ino_for(&mut self, path: &Path, attr: Option<&Attr>) -> u64 {
        let file = attr.and_then(file_identity);
        let key = path.as_os_str().as_bytes();
        if let Some(&ino) = self.inos.get(key) {
            match file.map(|f| (f, self.by_file.get(&f).copied())) {
                // Another name of a file that has its own inode already
                // (this name was seen before its identity was known): it
                // joins that inode. The kernel sees the new number on its
                // next lookup and drops its old entry.
                Some((_, Some(other))) if other != ino => {
                    self.drop_name(ino, path, false);
                    self.inos.insert(key.to_vec(), other);
                    self.names.entry(other).or_default().insert(0, path.to_path_buf());
                    return other;
                }
                // A different file from the one this inode stands for (the
                // name was replaced, or its old number was reused for a new
                // file), while other names share the inode: this name moves
                // to an inode of its own rather than merging two files.
                // (A stand-in identity, for a file linked before it reached
                // the server, giving way to the server's number is the same
                // file.)
                Some((f, None))
                    if self.files_of.get(&ino).is_some_and(|fs| fs.iter().any(|&g| g & LOCAL_INO == 0) && !fs.contains(&f))
                        && f & LOCAL_INO == 0
                        && self.names.get(&ino).is_some_and(|n| n.len() > 1) =>
                {
                    self.drop_name(ino, path, true);
                    let fresh = self.new_ino(attr.map(|a| a.ino));
                    self.inos.insert(key.to_vec(), fresh);
                    self.names.entry(fresh).or_default().push(path.to_path_buf());
                    self.identify(fresh, f);
                    return fresh;
                }
                Some((f, _)) => {
                    self.identify(ino, f);
                    self.confirmed(ino, path);
                }
                None => {}
            }
            return ino;
        }
        let ino = match file.and_then(|f| self.by_file.get(&f).copied()) {
            Some(ino) => ino,
            None => self.new_ino(attr.map(|a| a.ino)),
        };
        self.inos.insert(key.to_vec(), ino);
        let names = self.names.entry(ino).or_default();
        // Just confirmed (fresh attributes): first, so requests about the
        // inode go by it. Another name, known from before, may be gone
        // without word (moved out of a directory nobody watches).
        if file.is_some() {
            names.insert(0, path.to_path_buf());
        } else {
            names.push(path.to_path_buf());
        }
        if let Some(f) = file {
            self.identify(ino, f);
        }
        ino
    }

    /// `path`, a name of `ino`, was just confirmed by fresh attributes:
    /// requests about the inode go by it from now on.
    fn confirmed(&mut self, ino: u64, path: &Path) {
        if let Some(names) = self.names.get_mut(&ino) {
            if let Some(i) = names.iter().position(|p| p == path).filter(|&i| i > 0) {
                let p = names.remove(i);
                names.insert(0, p);
            }
        }
    }

    /// A number for a new inode. It's also what `stat` shows (fuser takes
    /// one for the other), so it's the server's inode number when known: the
    /// same at every mount, and as seen on the server. Otherwise (a file made
    /// here, not on the server yet), one of our own with the top bit set,
    /// which the server's never have; after a remount it shows the server's.
    /// Never a number the kernel may still hold for another file (a deleted
    /// file still open, whose number the server reused).
    fn new_ino(&mut self, server: Option<u64>) -> u64 {
        let free = |n: &u64| {
            *n > ROOT_INO
                && n & LOCAL_INO == 0
                && !self.names.contains_key(n)
                && !self.lookups.contains_key(n)
                && !self.files_of.contains_key(n)
        };
        match server.filter(free) {
            Some(n) => n,
            None => {
                self.next += 1;
                LOCAL_INO | self.next
            }
        }
    }

    /// Record that `ino` is file `f` (unless another live inode already is).
    fn identify(&mut self, ino: u64, f: u64) {
        if self.by_file.contains_key(&f) {
            return;
        }
        self.by_file.insert(f, ino);
        self.files_of.entry(ino).or_default().push(f);
    }

    /// The inode for `path`, counted as handed to the kernel (an entry
    /// reply), which will forget it again later.
    fn entry_ino(&mut self, path: &Path, attr: Option<&Attr>) -> u64 {
        let ino = self.ino_for(path, attr);
        *self.lookups.entry(ino).or_insert(0) += 1;
        ino
    }

    /// A new name for an existing inode (a hard link made here), counted as
    /// handed to the kernel.
    fn add_name(&mut self, ino: u64, path: &Path) {
        let key = bytes(path);
        if let Some(old) = self.inos.insert(key, ino) {
            if old != ino {
                self.drop_name(old, path, false);
            }
        }
        let names = self.names.entry(ino).or_default();
        if !names.iter().any(|p| p == path) {
            names.push(path.to_path_buf());
        }
        *self.lookups.entry(ino).or_insert(0) += 1;
    }

    /// Remove one name of `ino`. With none left, the inode keeps its number
    /// for the kernel (an open file may still use it) but has no path, and
    /// unless `keep_identity` (a rename, whose names come straight back) it
    /// no longer stands for its file: a new file may get its server inode
    /// number once it's deleted.
    fn drop_name(&mut self, ino: u64, path: &Path, keep_identity: bool) {
        if let Some(names) = self.names.get_mut(&ino) {
            names.retain(|p| p != path);
            if names.is_empty() {
                self.names.remove(&ino);
                if !keep_identity {
                    self.forget_identity(ino);
                }
            }
        }
    }

    fn forget_identity(&mut self, ino: u64) {
        for f in self.files_of.remove(&ino).unwrap_or_default() {
            if self.by_file.get(&f) == Some(&ino) {
                self.by_file.remove(&f);
            }
        }
    }

    /// The kernel dropped `n` references; with none left, the inode number
    /// is free to forget (it isn't reused: a later lookup gets a new one).
    fn forget(&mut self, ino: u64, n: u64) {
        if ino == ROOT_INO {
            return;
        }
        let left = match self.lookups.get_mut(&ino) {
            Some(count) => {
                *count = count.saturating_sub(n);
                *count
            }
            None => 0,
        };
        if left == 0 {
            self.lookups.remove(&ino);
            for path in self.names.remove(&ino).unwrap_or_default() {
                let key = path.as_os_str().as_bytes();
                if self.inos.get(key) == Some(&ino) {
                    self.inos.remove(key);
                }
            }
            self.forget_identity(ino);
        }
    }

    /// Take `path` and everything below it out of the map. `keep_identity`:
    /// for a rename (see `drop_name`).
    fn take_tree(&mut self, path: &Path, keep_identity: bool) -> Vec<(PathBuf, u64)> {
        let key = path.as_os_str().as_bytes();
        let mut keys: Vec<Vec<u8>> = if key.is_empty() {
            self.inos.keys().cloned().collect()
        } else {
            let lo = [key, b"/"].concat();
            let hi = [key, b"0"].concat();
            self.inos.range(lo..hi).map(|(k, _)| k.clone()).collect()
        };
        if !key.is_empty() && self.inos.contains_key(key) {
            keys.push(key.to_vec());
        }
        let mut taken = Vec::with_capacity(keys.len());
        for k in keys {
            if let Some(ino) = self.inos.remove(&k) {
                let p = PathBuf::from(OsString::from_vec(k));
                self.drop_name(ino, &p, keep_identity);
                taken.push((p, ino));
            }
        }
        taken
    }

    fn put_tree(&mut self, entries: Vec<(PathBuf, u64)>, from: &Path, to: &Path) {
        for (p, ino) in entries {
            let rest = p.strip_prefix(from).expect("taken from under `from`");
            // Not `to.join("")`: that adds a trailing slash, and the server
            // would then fail to open a file as "config/" with ENOTDIR.
            let new = if rest.as_os_str().is_empty() { to.to_path_buf() } else { to.join(rest) };
            self.inos.insert(bytes(&new), ino);
            self.names.entry(ino).or_default().push(new);
        }
    }

    fn removed(&mut self, path: &Path) {
        self.take_tree(path, false);
    }

    fn renamed(&mut self, from: &Path, to: &Path) {
        let moved = self.take_tree(from, true);
        self.take_tree(to, false); // whatever was replaced at the destination
        self.put_tree(moved, from, to);
    }

    fn exchanged(&mut self, a: &Path, b: &Path) {
        let at_a = self.take_tree(a, true);
        let at_b = self.take_tree(b, true);
        self.put_tree(at_a, a, b);
        self.put_tree(at_b, b, a);
    }
}

/// A directory's entries: inode, type, name, and attributes if known.
/// (inode, kind, name, attributes and how long the kernel may keep them)
type DirListing = Vec<(u64, FileType, OsString, Option<(FileAttr, Duration)>)>;

/// An open directory: its listing, or (when the kernel has one kept) the
/// means to build it if the kernel asks after all.
enum Dir {
    Built(DirListing),
    Deferred(u64, PathBuf),
}

/// What building a listing needs, apart from the file system itself.
struct Lister {
    rpc: Arc<Rpc>,
    cached: Option<Arc<Cached>>,
    inodes: Arc<Mutex<Inodes>>,
    idmap: IdMap,
    dir_given: Arc<Mutex<HashMap<u64, u64>>>,
}

impl Lister {
    /// The listing of directory `ino` at `path`; with the cache, also
    /// recorded as what the kernel was given.
    async fn build(&self, ino: u64, path: &Path) -> Result<DirListing, i32> {
        let idmap = self.idmap;
        // (name, kind, cached node, whether it's fresh and how long the
        // kernel may keep it, server attributes)
        let entries: Vec<(Vec<u8>, Kind, Option<(bool, Duration, crate::cache::Node)>, Option<Attr>)> = match &self.cached {
            // An entry's attributes go with it only if they're fresh
            // themselves: a listing can be current (no names added or
            // removed) while a file in it was rewritten on the server.
            // Without them, the kernel looks the entry up when needed.
            Some(c) => {
                let dir = bytes(path);
                let children = c.list(&dir).await?;
                let hash = crate::cached::names_hash(children.iter().map(|(name, node)| (name.as_slice(), node.attr.kind)));
                self.dir_given.lock().unwrap().insert(ino, hash);
                children
                    .into_iter()
                    .map(|(name, node)| {
                        let child = crate::cached::join(&dir, &name);
                        let kind = node.attr.kind;
                        // Not fresh: still the cached attributes, but for
                        // no time. The kernel applies even those to an inode
                        // it holds, so a blank stand-in (owner root, size 0)
                        // would make it refuse the owner's own utime/chmod.
                        let fresh = c.usable(&child, &node);
                        let valid = if fresh { c.kernel_ttl(&child, &node) } else { Duration::ZERO };
                        (name, kind, Some((fresh, valid, node)), None)
                    })
                    .collect()
            }
            None => match self.rpc.call(P::ReadDir { path: bytes(path), watch: false }).await? {
                Response::Entries { entries, .. } => entries.into_iter().map(|e| (e.name, e.kind, None, e.attr)).collect(),
                _ => return Err(EIO),
            },
        };
        let mut inodes = self.inodes.lock().unwrap();
        let parent_ino = path.parent().map_or(ROOT_INO, |p| inodes.ino_for(p, None));
        let mut listing = vec![
            (ino, FileType::Directory, OsString::from("."), None),
            (parent_ino, FileType::Directory, OsString::from(".."), None),
        ];
        for (name, kind, node, attr) in entries {
            let name = OsString::from_vec(name);
            // (Identity only from fresh attributes: a stale one could merge
            // two different files.)
            let fresh = node.as_ref().filter(|(fresh, _, _)| *fresh).map(|(_, _, n)| &n.attr).or(attr.as_ref());
            let child = inodes.ino_for(&path.join(&name), fresh);
            let attr = match (&self.cached, node, attr) {
                (Some(c), Some((_, valid, node)), _) => Some((to_fuse(child, &c.effective(child, &node), idmap), valid)),
                (_, _, Some(a)) => Some((to_fuse(child, &a, idmap), ttl())),
                _ => None,
            };
            listing.push((child, file_type(kind), name, attr));
        }
        Ok(listing)
    }
}

fn fill_readdir(listing: &DirListing, offset: i64, mut reply: ReplyDirectory) {
    for (i, (ino, kind, name, _)) in listing.iter().enumerate().skip(offset.max(0) as usize) {
        if reply.add(*ino, (i + 1) as i64, *kind, name) {
            break; // reply buffer is full; the kernel will ask again
        }
    }
    reply.ok();
}

fn fill_readdirplus(listing: &DirListing, offset: i64, mut reply: fuser::ReplyDirectoryPlus, inodes: &Mutex<Inodes>, idmap: IdMap) {
    let mut inodes = inodes.lock().unwrap();
    for (i, (ino, kind, name, attr)) in listing.iter().enumerate().skip(offset.max(0) as usize) {
        let dot = name == "." || name == "..";
        // Unknown attributes: a placeholder the kernel won't keep.
        let (attr, valid) = match attr {
            Some((a, valid)) => (*a, *valid),
            None => {
                let mut blank = to_fuse(*ino, &blank_attr(Kind::File), idmap);
                blank.kind = *kind;
                (blank, Duration::ZERO)
            }
        };
        if reply.add(*ino, (i + 1) as i64, name, &valid, &attr, 0) {
            break; // reply buffer is full; the kernel will ask again
        }
        if !dot {
            *inodes.lookups.entry(*ino).or_insert(0) += 1;
        }
    }
    reply.ok();
}

/// Tells the kernel to forget names (see `start_forgetting`).
#[derive(Clone)]
struct Forgetter {
    tx: Arc<Mutex<std::sync::mpsc::Sender<Vec<Forget>>>>,
    inodes: Arc<Mutex<Inodes>>,
}

impl Forgetter {
    /// The kernel had `path`, but it's gone: it must look it up again.
    fn name(&self, path: &[u8]) {
        let changes = KernelChanges { names: vec![path.to_vec()], ..KernelChanges::default() };
        let forget = self.inodes.lock().unwrap().to_forget(&changes);
        if !forget.is_empty() {
            let _ = self.tx.lock().unwrap().send(forget);
        }
    }
}

/// Something the kernel must forget.
enum Forget {
    /// A directory entry (or the record that there's none).
    Name { parent: u64, name: OsString },
    /// An inode's attributes and cached pages.
    Inode(u64),
    /// An inode's attributes only.
    Attrs(u64),
}

/// Tell the kernel what to forget, on a thread of its own: forgetting an
/// entry waits for its directory's lock, which a request in progress there
/// may hold until it's answered.
fn start_forgetting(notifier: Arc<std::sync::OnceLock<fuser::Notifier>>) -> std::sync::mpsc::Sender<Vec<Forget>> {
    let (tx, rx) = std::sync::mpsc::channel::<Vec<Forget>>();
    let _ = std::thread::Builder::new().name("moshfs-forget".into()).spawn(move || {
        while let Ok(batch) = rx.recv() {
            let Some(n) = notifier.get() else { continue };
            let trace = crate::tracing();
            for f in batch {
                if trace {
                    match &f {
                        Forget::Name { parent, name } => say!("moshfs: [trace] kernel forgets name {name:?} in inode {parent:#x}"),
                        Forget::Inode(ino) => say!("moshfs: [trace] kernel forgets inode {ino:#x}"),
                        Forget::Attrs(ino) => say!("moshfs: [trace] kernel forgets attributes of inode {ino:#x}"),
                    }
                }
                // (Errors only mean the kernel didn't have it.)
                let _ = match f {
                    Forget::Name { parent, name } => n.inval_entry(parent, &name),
                    Forget::Inode(ino) => n.inval_inode(ino, 0, 0),
                    // (A negative offset: the attributes, not the pages.)
                    Forget::Attrs(ino) => n.inval_inode(ino, -1, 0),
                };
            }
        }
    });
    tx
}

impl Inodes {
    /// Names gone on the server stop standing for their inode, if it has
    /// other names: requests about the inode use its first name, which must
    /// be one that still exists.
    fn drop_gone(&mut self, gone: &[Vec<u8>]) {
        for p in gone {
            let Some(&ino) = self.inos.get(p.as_slice()) else { continue };
            if self.names.get(&ino).is_some_and(|n| n.len() > 1) {
                self.inos.remove(p.as_slice());
                self.drop_name(ino, Path::new(OsStr::from_bytes(p)), true);
            }
        }
    }

    /// Files linked before they reached the server have a stand-in
    /// identity: they're also known by the server's inode number now, so a
    /// name of theirs that's looked up again finds the same inode.
    fn adopt(&mut self, adopted: &[(u64, u64)]) {
        for &(stand_in, server_ino) in adopted {
            if let Some(&ino) = self.by_file.get(&stand_in) {
                self.identify(ino, server_ino);
            }
        }
    }

    /// What the kernel must forget after `changes` on the server.
    fn to_forget(&self, changes: &KernelChanges) -> Vec<Forget> {
        let name_of = |path: &[u8]| -> Option<Forget> {
            let (dir, name) = match path.iter().rposition(|&b| b == b'/') {
                Some(i) => (&path[..i], &path[i + 1..]),
                None if !path.is_empty() => (&path[..0], path),
                None => return None,
            };
            let parent = *self.inos.get(dir)?;
            Some(Forget::Name { parent, name: OsStr::from_bytes(name).to_os_string() })
        };
        if changes.all {
            // Every inode's attributes and kept listing, but not the names
            // themselves: dropping every name at once makes the kernel
            // forget and look up everything in use again, and in that churn
            // (with changes being made through the mount) names went missing.
            // This is enough: a name gone from the server fails its next
            // attribute check, and "not found" is only kept for `ttl()`.
            let mut inos: Vec<u64> = self.inos.values().copied().collect();
            inos.sort_unstable();
            inos.dedup();
            return inos.into_iter().map(Forget::Inode).collect();
        }
        let mut out: Vec<Forget> = changes.names.iter().filter_map(|p| name_of(p)).collect();
        out.extend(changes.inodes.iter().filter_map(|p| self.inos.get(p.as_slice())).map(|&ino| Forget::Inode(ino)));
        out.extend(changes.attrs.iter().filter_map(|p| self.inos.get(p.as_slice())).map(|&ino| Forget::Attrs(ino)));
        out
    }
}

/// An open file.
enum Handle {
    /// A file handle on the server (no cache, or a file too big to cache).
    Direct { fh: u64 },
    /// The cached copy. `attr` is how the file looked when opened, for
    /// questions about it after it has been deleted.
    Cached { obj: Arc<Obj>, append: bool, attr: Attr },
}

/// Open files by (local) file handle, and by inode.
#[derive(Default)]
struct Handles {
    by_fh: Mutex<HashMap<u64, (u64, Arc<Handle>)>>,
    by_ino: Mutex<HashMap<u64, Vec<u64>>>,
    next: AtomicU64,
}

impl Handles {
    fn add(&self, ino: u64, handle: Handle) -> u64 {
        let fh = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        self.by_fh.lock().unwrap().insert(fh, (ino, Arc::new(handle)));
        self.by_ino.lock().unwrap().entry(ino).or_default().push(fh);
        fh
    }

    fn get(&self, fh: u64) -> Option<Arc<Handle>> {
        self.by_fh.lock().unwrap().get(&fh).map(|(_, h)| h.clone())
    }

    /// Any open handle for `ino` (fstat and fchmod arrive without one).
    fn any_for(&self, ino: u64) -> Option<Arc<Handle>> {
        let fh = *self.by_ino.lock().unwrap().get(&ino)?.first()?;
        self.get(fh)
    }

    fn remove(&self, fh: u64) -> Option<(u64, Arc<Handle>)> {
        let (ino, handle) = self.by_fh.lock().unwrap().remove(&fh)?;
        let mut by_ino = self.by_ino.lock().unwrap();
        if let Some(fhs) = by_ino.get_mut(&ino) {
            fhs.retain(|&f| f != fh);
            if fhs.is_empty() {
                by_ino.remove(&ino);
            }
        }
        Some((ino, handle))
    }
}

pub struct MoshFs {
    rt: Runtime,
    rpc: Arc<Rpc>,
    idmap: IdMap,
    read_only: bool,
    cached: Option<Arc<Cached>>,
    inodes: Arc<Mutex<Inodes>>,
    handles: Arc<Handles>,
    dirs: Arc<Mutex<HashMap<u64, Dir>>>,
    /// Per directory inode, a fingerprint of the entries of the listing the
    /// kernel was last given (see `opendir`).
    dir_given: Arc<Mutex<HashMap<u64, u64>>>,
    next_dh: Arc<AtomicU64>,
    /// Set when the user asks (with a second Ctrl-C) not to wait for
    /// queued changes at unmount.
    abort: watch::Receiver<bool>,
    phase: Arc<std::sync::atomic::AtomicU8>,
    /// Per inode, the content (object, version) it was last opened with.
    kept: Arc<Mutex<HashMap<u64, (u64, Option<proto::Version>)>>>,
    /// Tells the kernel to forget names (with the cache).
    forgetter: Option<Forgetter>,
}

impl MoshFs {
    pub fn new(
        rt: Runtime,
        rpc: Arc<Rpc>,
        idmap: IdMap,
        read_only: bool,
        cached: Option<Arc<Cached>>,
        abort: watch::Receiver<bool>,
        phase: Arc<std::sync::atomic::AtomicU8>,
        notifier: Arc<std::sync::OnceLock<fuser::Notifier>>,
    ) -> Self {
        let inodes = Arc::new(Mutex::new(Inodes::new()));
        let forgetter = cached.as_ref().map(|_| Forgetter {
            tx: Arc::new(Mutex::new(start_forgetting(notifier))),
            inodes: inodes.clone(),
        });
        if let (Some(c), Some(forgetter)) = (&cached, &forgetter) {
            // Changes on the server: the kernel drops what it kept of them.
            let (tx, inodes) = (forgetter.tx.clone(), inodes.clone());
            c.on_kernel_changes(Box::new(move |changes| {
                let forget = {
                    let mut inodes = inodes.lock().unwrap();
                    inodes.adopt(&changes.adopted);
                    let forget = inodes.to_forget(&changes);
                    inodes.drop_gone(&changes.names);
                    forget
                };
                if !forget.is_empty() {
                    let _ = tx.lock().unwrap().send(forget);
                }
            }));
        }
        if let Some(c) = &cached {
            TTL_MS.store(c.attr_ttl.as_millis() as u64, Ordering::Relaxed);
        }
        if let Some(c) = &cached {
            // Upload files that stay open and keep changing.
            let (c, inodes) = (c.clone(), inodes.clone());
            rt.spawn(async move {
                let mut ticks = 0u64;
                loop {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    ticks += 1;
                    if ticks % 6 == 0 {
                        // Keep cached content within --cache-size (every 30 s).
                        let c = c.clone();
                        let _ = tokio::task::spawn_blocking(move || c.cache.evict()).await;
                    }
                    c.flush_open(FLUSH_AFTER, |ino| inodes.lock().unwrap().path(ino).map(|p| bytes(&p)));
                }
            });
        }
        MoshFs {
            rt,
            rpc,
            idmap,
            read_only,
            cached,
            inodes,
            handles: Arc::new(Handles::default()),
            dirs: Arc::new(Mutex::new(HashMap::new())),
            dir_given: Arc::new(Mutex::new(HashMap::new())),
            next_dh: Arc::new(AtomicU64::new(1)),
            abort,
            phase,
            kept: Arc::new(Mutex::new(HashMap::new())),
            forgetter,
        }
    }

    fn path(&self, ino: u64) -> Option<PathBuf> {
        self.inodes.lock().unwrap().path(ino)
    }

    fn lister(&self) -> Lister {
        Lister {
            rpc: self.rpc.clone(),
            cached: self.cached.clone(),
            inodes: self.inodes.clone(),
            idmap: self.idmap,
            dir_given: self.dir_given.clone(),
        }
    }

    /// Call `f` with directory handle `fh`'s listing, building it first if
    /// it was left to the kernel's kept copy and the kernel asks after all.
    fn with_listing(&self, fh: u64, f: impl FnOnce(Result<&DirListing, i32>) + Send + 'static) {
        let deferred = match self.dirs.lock().unwrap().get(&fh) {
            None => return f(Err(EBADF)),
            Some(Dir::Built(listing)) => return f(Ok(listing)),
            Some(Dir::Deferred(ino, path)) => (*ino, path.clone()),
        };
        let (lister, dirs) = (self.lister(), self.dirs.clone());
        self.run(async move {
            match lister.build(deferred.0, &deferred.1).await {
                Ok(listing) => {
                    f(Ok(&listing));
                    if let Some(d) = dirs.lock().unwrap().get_mut(&fh) {
                        *d = Dir::Built(listing);
                    }
                }
                Err(errno) => f(Err(errno)),
            }
        });
    }

    /// Run a request's work right here on the FUSE thread if it can finish
    /// without waiting, which with the cache is the usual case, and hand it
    /// to the runtime only if it has to wait (for the server, say). Handing
    /// every request over costs a thread wake-up each, often more than the
    /// work. Not for work that may be slow before its first wait (copying
    /// a file's content): that would hold up every other request.
    fn run(&self, work: impl std::future::Future<Output = ()> + Send + 'static) {
        let _runtime = self.rt.enter();
        let mut work = Box::pin(work);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        if work.as_mut().poll(&mut cx).is_pending() {
            // Polled again by the runtime, which registers its own waker.
            self.rt.spawn(work);
        }
    }

    fn child(&self, parent: u64, name: &OsStr) -> Option<PathBuf> {
        self.path(parent).map(|p| p.join(name))
    }

    /// Without the cache: send a change to the server and expect the
    /// attributes of `path` back; reply with a directory entry.
    fn entry(&self, path: PathBuf, request: P, reply: ReplyEntry) {
        let (rpc, inodes, idmap) = (self.rpc.clone(), self.inodes.clone(), self.idmap);
        self.rt.spawn(async move {
            match rpc.call(request).await {
                Ok(Response::Attr(a)) => {
                    let ino = inodes.lock().unwrap().entry_ino(&path, Some(&a));
                    reply.entry(&ttl(), &to_fuse(ino, &a, idmap), 0);
                }
                Ok(_) => reply.error(EIO),
                Err(errno) => reply.error(errno),
            }
        });
    }

    /// Without the cache: send a change with no answer beyond success, then
    /// `on_success`.
    fn empty(&self, request: P, reply: ReplyEmpty, on_success: impl FnOnce(&mut Inodes) + Send + 'static) {
        let (rpc, inodes) = (self.rpc.clone(), self.inodes.clone());
        self.rt.spawn(async move {
            match rpc.call(request).await {
                Ok(Response::Ok | Response::Attr(_)) => {
                    on_success(&mut inodes.lock().unwrap());
                    reply.ok();
                }
                Ok(_) => reply.error(EIO),
                Err(errno) => reply.error(errno),
            }
        });
    }

    /// Before a change to names or attributes: upload files written and
    /// closed since, so the server gets the content first.
    fn upload_closed(&self) {
        if let Some(c) = &self.cached {
            let inodes = self.inodes.clone();
            c.upload_closed(|ino| inodes.lock().unwrap().path(ino).map(|p| bytes(&p)));
        }
    }

    /// With the cache: run a local change that yields the new item's
    /// attributes, and reply with a directory entry for `path`.
    fn cached_entry<F>(&self, path: PathBuf, reply: ReplyEntry, change: impl FnOnce(Arc<Cached>, Vec<u8>) -> F + Send + 'static)
    where
        F: std::future::Future<Output = Result<Attr, i32>> + Send + 'static,
    {
        self.cached_entry_with(true, path, reply, change)
    }

    /// `cached_entry`, on this thread first only if `inline` (see `run`).
    fn cached_entry_with<F>(
        &self,
        inline: bool,
        path: PathBuf,
        reply: ReplyEntry,
        change: impl FnOnce(Arc<Cached>, Vec<u8>) -> F + Send + 'static,
    ) where
        F: std::future::Future<Output = Result<Attr, i32>> + Send + 'static,
    {
        self.upload_closed();
        let (c, inodes, idmap) = (self.cached.clone().expect("cache mode"), self.inodes.clone(), self.idmap);
        let work = async move {
            match change(c, bytes(&path)).await {
                Ok(a) => {
                    let ino = inodes.lock().unwrap().entry_ino(&path, Some(&a));
                    reply.entry(&ttl(), &to_fuse(ino, &a, idmap), 0);
                }
                Err(errno) => reply.error(errno),
            }
        };
        if inline {
            self.run(work);
        } else {
            self.rt.spawn(work);
        }
    }

    /// With the cache: run a local change, then `on_success`.
    fn cached_empty<F>(
        &self,
        reply: ReplyEmpty,
        change: impl FnOnce(Arc<Cached>) -> F + Send + 'static,
        on_success: impl FnOnce(&mut Inodes) + Send + 'static,
    ) where
        F: std::future::Future<Output = Result<(), i32>> + Send,
    {
        self.upload_closed();
        let (c, inodes) = (self.cached.clone().expect("cache mode"), self.inodes.clone());
        self.run(async move {
            match change(c).await {
                Ok(()) => {
                    on_success(&mut inodes.lock().unwrap());
                    reply.ok();
                }
                Err(errno) => reply.error(errno),
            }
        });
    }

    /// Reply to a request about a file by asking the server directly.
    fn attr_direct(&self, ino: u64, request: P, reply: ReplyAttr) {
        let (rpc, idmap) = (self.rpc.clone(), self.idmap);
        self.rt.spawn(async move {
            match rpc.call(request).await {
                Ok(Response::Attr(a)) => reply.attr(&ttl(), &to_fuse(ino, &a, idmap)),
                Ok(_) => reply.error(EIO),
                Err(errno) => reply.error(errno),
            }
        });
    }
}

/// Attributes of an open cached file from its handle (it may be deleted).
fn handle_attr(c: &Cached, handle: &Handle) -> Option<Attr> {
    let Handle::Cached { obj, attr, .. } = handle else { return None };
    let mut attr = attr.clone();
    if let Some(m) = c.obj_meta(obj) {
        attr.size = m.len();
        if c.obj_written(obj) {
            attr.mtime = (m.mtime(), m.mtime_nsec() as u32);
        }
    }
    Some(attr)
}

fn bytes(path: &Path) -> Vec<u8> {
    path.as_os_str().as_bytes().to_vec()
}

fn file_type(kind: Kind) -> FileType {
    match kind {
        Kind::File => FileType::RegularFile,
        Kind::Dir => FileType::Directory,
        Kind::Symlink => FileType::Symlink,
        Kind::BlockDevice => FileType::BlockDevice,
        Kind::CharDevice => FileType::CharDevice,
        Kind::NamedPipe => FileType::NamedPipe,
        Kind::Socket => FileType::Socket,
    }
}

fn time((secs, nsecs): (i64, u32)) -> SystemTime {
    if secs >= 0 {
        UNIX_EPOCH + Duration::new(secs as u64, nsecs)
    } else {
        UNIX_EPOCH - Duration::from_secs(secs.unsigned_abs()) + Duration::from_nanos(nsecs.into())
    }
}

fn set_time(t: TimeOrNow) -> SetTime {
    match t {
        TimeOrNow::Now => SetTime::Now,
        TimeOrNow::SpecificTime(t) => match t.duration_since(UNIX_EPOCH) {
            Ok(d) => SetTime::At(d.as_secs() as i64, d.subsec_nanos()),
            Err(e) => {
                // Before 1970: whole seconds back, then nanoseconds forward.
                let d = e.duration();
                let secs = -(d.as_secs() as i64) - i64::from(d.subsec_nanos() > 0);
                let nanos = if d.subsec_nanos() > 0 { 1_000_000_000 - d.subsec_nanos() } else { 0 };
                SetTime::At(secs, nanos)
            }
        },
    }
}

fn to_fuse(ino: u64, a: &proto::Attr, idmap: IdMap) -> FileAttr {
    FileAttr {
        ino,
        size: a.size,
        blocks: a.blocks,
        atime: time(a.atime),
        mtime: time(a.mtime),
        ctime: time(a.ctime),
        crtime: time(a.ctime),
        kind: file_type(a.kind),
        perm: a.perm,
        nlink: a.nlink,
        uid: if a.uid == idmap.remote_uid { idmap.local_uid } else { a.uid },
        gid: if a.gid == idmap.remote_gid { idmap.local_gid } else { a.gid },
        rdev: a.rdev,
        blksize: a.blksize,
        flags: 0,
    }
}

/// Attributes for a file we know nothing else about.
fn blank_attr(kind: Kind) -> Attr {
    Attr {
        ino: 0,
        size: 0,
        blocks: 0,
        atime: (0, 0),
        mtime: (0, 0),
        ctime: (0, 0),
        kind,
        perm: 0o644,
        nlink: 1,
        uid: 0,
        gid: 0,
        rdev: 0,
        blksize: 4096,
    }
}

impl Filesystem for MoshFs {
    fn init(&mut self, _req: &Request<'_>, config: &mut fuser::KernelConfig) -> Result<(), libc::c_int> {
        // Let open() see O_TRUNC, instead of the kernel sending a separate
        // "set size 0" first. With the cache, `echo x > file` is then one
        // upload rather than two (an empty file, then the content), which
        // matters when it conflicts: one conflict copy, not an empty extra.
        let _ = config.add_capabilities(fuser::consts::FUSE_ATOMIC_O_TRUNC);
        // Listings with attributes; drop cached pages when a file's mtime or
        // size is seen to change (backing up FOPEN_KEEP_CACHE).
        let _ = config.add_capabilities(fuser::consts::FUSE_DO_READDIRPLUS | fuser::consts::FUSE_READDIRPLUS_AUTO);
        let _ = config.add_capabilities(fuser::consts::FUSE_AUTO_INVAL_DATA);
        self.phase.store(PHASE_MOUNTED, Ordering::SeqCst);
        Ok(())
    }

    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let path = self.child(parent, name);
        if crate::tracing() {
            say!("moshfs: [trace] lookup {name:?} in inode {parent:#x}: {path:?}");
        }
        let Some(path) = path else {
            return reply.error(ENOENT);
        };
        let Some(c) = self.cached.clone() else {
            let (rpc, inodes, idmap) = (self.rpc.clone(), self.inodes.clone(), self.idmap);
            self.rt.spawn(async move {
                match rpc.call(P::Stat { path: bytes(&path) }).await {
                    Ok(Response::Attr(a)) => {
                        let ino = inodes.lock().unwrap().entry_ino(&path, Some(&a));
                        reply.entry(&ttl(), &to_fuse(ino, &a, idmap), 0);
                    }
                    Ok(_) => reply.error(EIO),
                    Err(errno) => reply.error(errno),
                }
            });
            return;
        };
        let (inodes, idmap) = (self.inodes.clone(), self.idmap);
        self.run(async move {
            match c.stat(&bytes(&path)).await {
                Ok(node) => {
                    let ino = inodes.lock().unwrap().entry_ino(&path, Some(&node.attr));
                    let valid = c.kernel_ttl(&bytes(&path), &node);
                    if crate::tracing() {
                        say!("moshfs: [trace] lookup {path:?} -> inode {ino:#x} {:?} for {valid:?}", node.attr.kind);
                    }
                    reply.entry(&valid, &to_fuse(ino, &c.effective(ino, &node), idmap), 0);
                }
                // Let the kernel remember that it doesn't exist (inode 0 is
                // a negative entry): compilers and interpreters probe many
                // missing files. A create through the mount replaces it.
                Err(libc::ENOENT) => {
                    if crate::tracing() {
                        say!("moshfs: [trace] lookup {path:?} -> not found");
                    }
                    reply.entry(&ttl(), &to_fuse(0, &blank_attr(Kind::File), idmap), 0)
                }
                Err(errno) => reply.error(errno),
            }
        });
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, fh: Option<u64>, reply: ReplyAttr) {
        let path = self.path(ino);
        let handle = fh.and_then(|fh| self.handles.get(fh)).or_else(|| self.handles.any_for(ino));
        // A file too big to cache is written straight to the server: ask it.
        if let Some(Handle::Direct { fh }) = handle.as_deref() {
            return self.attr_direct(ino, P::FStat { fh: *fh }, reply);
        }
        let Some(c) = self.cached.clone() else {
            return match path {
                Some(path) => self.attr_direct(ino, P::Stat { path: bytes(&path) }, reply),
                None => reply.error(ENOENT),
            };
        };
        let fallback = handle.as_deref().and_then(|h| handle_attr(&c, h));
        let Some(path) = path else {
            // Deleted while open: answer from the open handle.
            return match fallback {
                Some(a) => reply.attr(&ttl(), &to_fuse(ino, &a, self.idmap)),
                None => reply.error(ENOENT),
            };
        };
        let (idmap, forgetter) = (self.idmap, self.forgetter.clone());
        self.run(async move {
            match c.stat(&bytes(&path)).await {
                Ok(node) => {
                    let valid = c.kernel_ttl(&bytes(&path), &node);
                    reply.attr(&valid, &to_fuse(ino, &c.effective(ino, &node), idmap))
                }
                Err(errno) => match fallback {
                    Some(a) => reply.attr(&ttl(), &to_fuse(ino, &a, idmap)),
                    None => {
                        // Gone on the server: the kernel must look the
                        // name up again rather than keep it.
                        if errno == ENOENT {
                            if let Some(f) = &forgetter {
                                f.name(&bytes(&path));
                            }
                        }
                        reply.error(errno)
                    }
                },
            }
        });
    }

    fn setattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        self.upload_closed();
        let idmap = self.idmap;
        let (uid, gid) = (uid.map(|u| idmap.to_remote_uid(u)), gid.map(|g| idmap.to_remote_gid(g)));
        let (atime, mtime) = (atime.map(set_time), mtime.map(set_time));
        let path = self.path(ino);
        let handle = fh.and_then(|fh| self.handles.get(fh)).or_else(|| self.handles.any_for(ino));
        let server_fh = match handle.as_deref() {
            Some(Handle::Direct { fh }) => Some(*fh),
            _ => None,
        };

        if let (Some(c), None) = (self.cached.clone(), server_fh) {
            match path {
                Some(path) => {
                    let work = async move {
                        match c.setattr(ino, &bytes(&path), mode, uid, gid, size, atime, mtime).await {
                            Ok(a) => reply.attr(&ttl(), &to_fuse(ino, &a, idmap)),
                            Err(errno) => reply.error(errno),
                        }
                    };
                    // A truncation may copy the content first.
                    if size.is_none() {
                        self.run(work);
                    } else {
                        self.rt.spawn(work);
                    }
                }
                // Deleted while open: only the content can still change.
                None => match handle.as_deref() {
                    Some(h @ Handle::Cached { obj, .. }) => {
                        if let Some(size) = size {
                            if let Err(e) = c.truncate_obj(obj, None, size) {
                                return reply.error(e);
                            }
                        }
                        match handle_attr(&c, h) {
                            Some(a) => reply.attr(&ttl(), &to_fuse(ino, &a, idmap)),
                            None => reply.error(ENOENT),
                        }
                    }
                    _ => reply.error(ENOENT),
                },
            }
            return;
        }

        // Direct: an unlinked file can only be changed through its handle;
        // the server then ignores the (empty) path.
        if path.is_none() && server_fh.is_none() {
            return reply.error(ENOENT);
        }
        let request = P::SetAttr {
            path: path.as_deref().map(bytes).unwrap_or_default(),
            fh: server_fh,
            mode,
            uid,
            gid,
            size,
            atime,
            mtime,
        };
        self.attr_direct(ino, request, reply);
    }

    fn readlink(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyData) {
        let Some(path) = self.path(ino) else {
            return reply.error(ENOENT);
        };
        let (rpc, cached) = (self.rpc.clone(), self.cached.clone());
        self.rt.spawn(async move {
            let result = match &cached {
                Some(c) => c.readlink(&bytes(&path)).await,
                None => match rpc.call(P::ReadLink { path: bytes(&path) }).await {
                    Ok(Response::Link(target)) => Ok(target),
                    Ok(_) => Err(EIO),
                    Err(e) => Err(e),
                },
            };
            match result {
                Ok(target) => reply.data(&target),
                Err(errno) => reply.error(errno),
            }
        });
    }

    fn mknod(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        rdev: u32,
        reply: ReplyEntry,
    ) {
        let Some(path) = self.child(parent, name) else {
            return reply.error(ENOENT);
        };
        let mode = mode & !umask;
        if self.cached.is_some() {
            return self.cached_entry(path, reply, move |c, p| async move { c.mknod(&p, mode, rdev).await });
        }
        let request = P::Mknod { path: bytes(&path), mode, rdev };
        self.entry(path, request, reply);
    }

    fn mkdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, mode: u32, umask: u32, reply: ReplyEntry) {
        let Some(path) = self.child(parent, name) else {
            return reply.error(ENOENT);
        };
        let mode = mode & !umask;
        if self.cached.is_some() {
            return self.cached_entry(path, reply, move |c, p| async move { c.mkdir(&p, mode).await });
        }
        let request = P::Mkdir { path: bytes(&path), mode };
        self.entry(path, request, reply);
    }

    fn unlink(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let Some(path) = self.child(parent, name) else {
            return reply.error(ENOENT);
        };
        let raw = bytes(&path);
        if self.cached.is_some() {
            return self.cached_empty(reply, move |c| async move { c.unlink(&raw).await }, move |inodes| inodes.removed(&path));
        }
        self.empty(P::Unlink { path: raw, expect: None }, reply, move |inodes| inodes.removed(&path));
    }

    fn rmdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let Some(path) = self.child(parent, name) else {
            return reply.error(ENOENT);
        };
        let raw = bytes(&path);
        if self.cached.is_some() {
            return self.cached_empty(reply, move |c| async move { c.rmdir(&raw).await }, move |inodes| inodes.removed(&path));
        }
        self.empty(P::Rmdir { path: raw }, reply, move |inodes| inodes.removed(&path));
    }

    fn symlink(&mut self, _req: &Request<'_>, parent: u64, link_name: &OsStr, target: &Path, reply: ReplyEntry) {
        let Some(path) = self.child(parent, link_name) else {
            return reply.error(ENOENT);
        };
        let target = bytes(target);
        if self.cached.is_some() {
            return self.cached_entry(path, reply, move |c, p| async move { c.symlink(&p, &target).await });
        }
        let request = P::Symlink { target, path: bytes(&path) };
        self.entry(path, request, reply);
    }

    fn rename(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        flags: u32,
        reply: ReplyEmpty,
    ) {
        let (Some(from), Some(to)) = (self.child(parent, name), self.child(newparent, newname)) else {
            return reply.error(ENOENT);
        };
        let (raw_from, raw_to) = (bytes(&from), bytes(&to));
        let update_inodes = move |inodes: &mut Inodes| {
            if flags & libc::RENAME_EXCHANGE != 0 {
                inodes.exchanged(&from, &to);
            } else {
                inodes.renamed(&from, &to);
            }
        };
        if self.cached.is_some() {
            let (c, inodes) = (self.cached.clone().expect("cache mode"), self.inodes.clone());
            self.upload_closed();
            self.run(async move {
                match c.rename(&raw_from, &raw_to, flags).await {
                    Ok(moved) => {
                        if moved {
                            update_inodes(&mut inodes.lock().unwrap());
                        }
                        reply.ok();
                    }
                    Err(errno) => reply.error(errno),
                }
            });
            return;
        }
        let request = P::Rename { from: raw_from, to: raw_to, flags, to_guard: proto::Guard::Any };
        self.empty(request, reply, update_inodes);
    }

    fn link(&mut self, _req: &Request<'_>, ino: u64, newparent: u64, newname: &OsStr, reply: ReplyEntry) {
        let (Some(from), Some(to)) = (self.path(ino), self.child(newparent, newname)) else {
            return reply.error(ENOENT);
        };
        if let Some(c) = self.cached.clone() {
            // The new name is the same inode as the source, as on a local
            // disk (the cache shares its content and attributes too).
            self.upload_closed();
            let (inodes, idmap, from) = (self.inodes.clone(), self.idmap, bytes(&from));
            self.rt.spawn(async move {
                match c.link(&from, &bytes(&to)).await {
                    Ok(a) => {
                        let mut inodes = inodes.lock().unwrap();
                        inodes.add_name(ino, &to);
                        if let Some(f) = file_identity(&a) {
                            inodes.identify(ino, f);
                        }
                        reply.entry(&ttl(), &to_fuse(ino, &a, idmap), 0);
                    }
                    Err(errno) => reply.error(errno),
                }
            });
            return;
        }
        let request = P::Link { from: bytes(&from), to: bytes(&to) };
        self.entry(to, request, reply);
    }

    fn open(&mut self, _req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        if self.read_only && flags & libc::O_ACCMODE != libc::O_RDONLY {
            return reply.error(EROFS);
        }
        let Some(path) = self.path(ino) else {
            return reply.error(ENOENT);
        };
        let (rpc, cached, handles, kept) = (self.rpc.clone(), self.cached.clone(), self.handles.clone(), self.kept.clone());
        let forgetter = self.forgetter.clone();
        let append = flags & libc::O_APPEND != 0;
        let work = async move {
            let mut keep = false;
            let path = bytes(&path);
            let opened = match &cached {
                Some(c) => match c.open(ino, &path, flags).await {
                    // The kernel still had the name, but it's gone on the
                    // server: it must look the name up again.
                    Err(ENOENT) => {
                        if let Some(f) = &forgetter {
                            f.name(&path);
                        }
                        Err(ENOENT)
                    }
                    other => other,
                },
                None => match rpc.call(P::Open { path: path.clone(), flags }).await {
                    Ok(Response::Opened { fh }) => Ok(Opened::Direct(fh)),
                    Ok(_) => Err(EIO),
                    Err(e) => Err(e),
                },
            };
            let handle = match opened {
                Ok(Opened::Direct(fh)) => Handle::Direct { fh },
                Ok(Opened::Cached(obj)) => {
                    let c = cached.as_ref().expect("cached open");
                    let attr = c.cache.get(&path).map(|n| n.attr).unwrap_or_else(|| blank_attr(Kind::File));
                    // The same content as last time this inode was opened:
                    // the kernel may keep the pages it already has.
                    let content = c.content_key(&obj);
                    keep = kept.lock().unwrap().insert(ino, content) == Some(content);
                    Handle::Cached { obj, append, attr }
                }
                Err(errno) => return reply.error(errno),
            };
            let flags = if keep { fuser::consts::FOPEN_KEEP_CACHE } else { 0 };
            reply.opened(handles.add(ino, handle), flags);
        };
        // O_TRUNC may copy the content first.
        if flags & libc::O_TRUNC == 0 {
            self.run(work);
        } else {
            self.rt.spawn(work);
        }
    }

    fn create(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        let Some(path) = self.child(parent, name) else {
            return reply.error(ENOENT);
        };
        self.upload_closed();
        let mode = mode & !umask;
        let append = flags & libc::O_APPEND != 0;
        let (rpc, cached, inodes, handles, idmap) =
            (self.rpc.clone(), self.cached.clone(), self.inodes.clone(), self.handles.clone(), self.idmap);
        self.run(async move {
            let Some(c) = cached else {
                return match rpc.call(P::Create { path: bytes(&path), mode, flags }).await {
                    Ok(Response::Created { fh, attr }) => {
                        let ino = inodes.lock().unwrap().entry_ino(&path, Some(&attr));
                        let fh = handles.add(ino, Handle::Direct { fh });
                        reply.created(&ttl(), &to_fuse(ino, &attr, idmap), 0, fh, 0);
                    }
                    Ok(_) => reply.error(EIO),
                    Err(errno) => reply.error(errno),
                };
            };
            let raw = bytes(&path);
            let ino_for = {
                let (inodes, path) = (inodes.clone(), path.clone());
                move || inodes.lock().unwrap().entry_ino(&path, None)
            };
            match c.create(ino_for, &raw, mode).await {
                Ok((ino, obj, attr)) => {
                    let fh = handles.add(ino, Handle::Cached { obj, append, attr: attr.clone() });
                    reply.created(&ttl(), &to_fuse(ino, &attr, idmap), 0, fh, 0);
                }
                // It exists after all (our cache said it didn't): without
                // O_EXCL, that just means open it.
                Err(libc::EEXIST) if flags & libc::O_EXCL == 0 => {
                    let node = match c.stat(&raw).await {
                        Ok(node) => node,
                        Err(e) => return reply.error(e),
                    };
                    let ino = inodes.lock().unwrap().entry_ino(&path, Some(&node.attr));
                    let handle = match c.open(ino, &raw, flags & !libc::O_CREAT).await {
                        Ok(Opened::Cached(obj)) => Handle::Cached { obj, append, attr: node.attr.clone() },
                        Ok(Opened::Direct(fh)) => Handle::Direct { fh },
                        Err(e) => return reply.error(e),
                    };
                    let fh = handles.add(ino, handle);
                    reply.created(&ttl(), &to_fuse(ino, &c.effective(ino, &node), idmap), 0, fh, 0);
                }
                Err(errno) => reply.error(errno),
            }
        });
    }

    fn read(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        let Some(handle) = self.handles.get(fh) else {
            return reply.error(EBADF);
        };
        match &*handle {
            Handle::Cached { obj, .. } => {
                let c = self.cached.clone().expect("cached handle");
                let offset = offset.max(0) as u64;
                if c.has(obj, offset, u64::from(size)) {
                    // All here: answer at once (unless reset meanwhile).
                    match c.read(obj, offset, size) {
                        Ok(data) => {
                            reply.data(&data);
                            if c.is_partial(obj) {
                                let path = self.path(ino).map(|p| bytes(&p));
                                let _runtime = self.rt.enter(); // it may start fetching
                                c.read_ahead(obj, path.as_deref(), offset, size);
                            }
                            return;
                        }
                        Err(crate::cached::NOT_HERE) => {}
                        Err(errno) => return reply.error(errno),
                    }
                }
                let (obj, path) = (obj.clone(), self.path(ino).map(|p| bytes(&p)));
                self.rt.spawn(async move {
                    match c.read_fetching(&obj, path.as_deref(), offset, size).await {
                        Ok(data) => reply.data(&data),
                        Err(errno) => reply.error(errno),
                    }
                });
            }
            Handle::Direct { fh } => {
                let (rpc, fh) = (self.rpc.clone(), *fh);
                self.rt.spawn(async move {
                    match rpc.call(P::Read { fh, offset: offset.max(0) as u64, size }).await {
                        Ok(Response::Data(data)) => reply.data(&data),
                        Ok(_) => reply.error(EIO),
                        Err(errno) => reply.error(errno),
                    }
                });
            }
        }
    }

    fn write(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        data: &[u8],
        write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        let Some(handle) = self.handles.get(fh) else {
            return reply.error(EBADF);
        };
        match &*handle {
            Handle::Cached { obj, append, .. } => {
                let c = self.cached.clone().expect("cached handle");
                let path = self.path(ino).map(|p| bytes(&p));
                // Pages written back from a shared mmap (FUSE_WRITE_CACHE)
                // go where they belong, even through an O_APPEND handle.
                const FUSE_WRITE_CACHE: u32 = 1;
                let append = *append && write_flags & FUSE_WRITE_CACHE == 0;
                let offset = offset.max(0) as u64;
                // Inline only if nothing slow is needed: not fetching the rest
                // of the file, not copying it (an upload of it is queued).
                if c.is_complete(obj) && !c.needs_copy(obj) {
                    match c.write(obj, path.as_deref(), offset, data, append) {
                        Ok(n) => reply.written(n),
                        Err(errno) => reply.error(errno),
                    }
                    return;
                }
                // The first write to a partly fetched file fetches the rest.
                let (obj, data) = (obj.clone(), data.to_vec());
                self.rt.spawn(async move {
                    match c.write_fetching(&obj, path.as_deref(), offset, &data, append).await {
                        Ok(n) => reply.written(n),
                        Err(errno) => reply.error(errno),
                    }
                });
            }
            Handle::Direct { fh } => {
                let request = P::Write { fh: *fh, offset: offset.max(0) as u64, data: data.to_vec() };
                let rpc = self.rpc.clone();
                self.rt.spawn(async move {
                    match rpc.call(request).await {
                        Ok(Response::Written(n)) => reply.written(n),
                        Ok(_) => reply.error(EIO),
                        Err(errno) => reply.error(errno),
                    }
                });
            }
        }
    }

    /// Called on every close() of a file descriptor. RELEASE (which
    /// uploads) comes later and asynchronously, so a rename or link right
    /// after close() could reach the queue before the content: note the
    /// close, and any such change uploads the content first.
    fn flush(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, _lock_owner: u64, reply: ReplyEmpty) {
        if let Some(Handle::Cached { obj, .. }) = self.handles.get(fh).as_deref() {
            self.cached.as_ref().expect("cached handle").note_closed(obj);
        }
        reply.ok();
    }

    fn fsync(&mut self, _req: &Request<'_>, ino: u64, fh: u64, datasync: bool, reply: ReplyEmpty) {
        self.upload_closed();
        let Some(handle) = self.handles.get(fh) else {
            return reply.error(EBADF);
        };
        let path = self.path(ino).map(|p| bytes(&p));
        let (rpc, cached) = (self.rpc.clone(), self.cached.clone());
        self.rt.spawn(async move {
            let result = match (&*handle, &cached) {
                (Handle::Cached { obj, .. }, Some(c)) => c.fsync(Some(obj), path.as_deref()).await,
                (Handle::Direct { fh }, _) => rpc.call(P::Fsync { fh: *fh, datasync }).await.map(|_| ()),
                _ => Err(EIO),
            };
            match result {
                Ok(()) => reply.ok(),
                Err(errno) => reply.error(errno),
            }
        });
    }

    fn release(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let Some((ino, handle)) = self.handles.remove(fh) else {
            return reply.ok();
        };
        match &*handle {
            Handle::Cached { obj, .. } => {
                // Queues the upload (if the content changed); never waits.
                let path = self.path(ino).map(|p| bytes(&p));
                if crate::tracing() {
                    say!("moshfs: [trace] release inode {ino:#x} as {:?}", path.as_deref().map(String::from_utf8_lossy));
                }
                self.cached.as_ref().expect("cached handle").release(ino, obj, path.as_deref());
                reply.ok();
            }
            Handle::Direct { fh } => {
                // close() shouldn't wait on the network.
                reply.ok();
                let (rpc, fh) = (self.rpc.clone(), *fh);
                self.rt.spawn(async move {
                    let _ = rpc.call(P::Release { fh }).await;
                });
            }
        }
    }

    /// fsync() on a directory, e.g. `sync ~/mnt`: upload every change made
    /// so far, including to files still open, and wait until the server has
    /// them all.
    fn fsyncdir(&mut self, _req: &Request<'_>, _ino: u64, _fh: u64, _datasync: bool, reply: ReplyEmpty) {
        if crate::tracing() {
            say!("moshfs: [trace] {:.3} fsyncdir", crate::cache::now_ms() as f64 / 1000.0);
        }
        let Some(c) = self.cached.clone() else {
            // Nothing is held back without the cache; just flush the server.
            let rpc = self.rpc.clone();
            self.rt.spawn(async move {
                match rpc.call(P::SyncPath { path: None }).await {
                    Ok(_) => reply.ok(),
                    Err(errno) => reply.error(errno),
                }
            });
            return;
        };
        let inodes = self.inodes.clone();
        c.flush_open(Duration::ZERO, |ino| inodes.lock().unwrap().path(ino).map(|p| bytes(&p)));
        self.rt.spawn(async move {
            match c.fsync(None, None).await {
                Ok(()) => reply.ok(),
                Err(errno) => reply.error(errno),
            }
        });
    }

    fn opendir(&mut self, _req: &Request<'_>, ino: u64, _flags: i32, reply: ReplyOpen) {
        let Some(path) = self.path(ino) else {
            return reply.error(ENOENT);
        };
        // The kernel keeps a listing it was given (FOPEN_CACHE_DIR), and
        // drops it when told the directory changed. It may use it again
        // (FOPEN_KEEP_CACHE) if notices vouch for the listing and its
        // entries are still the ones it was given: then nothing needs
        // building, unless it asks after all (it may have let it go).
        if let Some(c) = &self.cached {
            let given = self.dir_given.lock().unwrap().get(&ino).copied();
            if given.is_some() && c.trusted_listing_hash(&bytes(&path)) == given {
                let dh = self.next_dh.fetch_add(1, Ordering::SeqCst);
                self.dirs.lock().unwrap().insert(dh, Dir::Deferred(ino, path));
                return reply.opened(dh, consts::FOPEN_CACHE_DIR | consts::FOPEN_KEEP_CACHE);
            }
        }
        let (lister, dirs, next_dh) = (self.lister(), self.dirs.clone(), self.next_dh.clone());
        let cache_dir = if self.cached.is_some() { consts::FOPEN_CACHE_DIR } else { 0 };
        self.rt.spawn(async move {
            match lister.build(ino, &path).await {
                Ok(listing) => {
                    let dh = next_dh.fetch_add(1, Ordering::SeqCst);
                    dirs.lock().unwrap().insert(dh, Dir::Built(listing));
                    reply.opened(dh, cache_dir);
                }
                Err(errno) => reply.error(errno),
            }
        });
    }

    fn readdir(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, offset: i64, reply: ReplyDirectory) {
        self.with_listing(fh, move |listing| match listing {
            Ok(listing) => fill_readdir(listing, offset, reply),
            Err(errno) => reply.error(errno),
        });
    }

    /// A listing with every entry's attributes, so `ls -l` needs no lookup
    /// per entry. Each entry given counts as a lookup (the kernel forgets
    /// them later), except "." and "..".
    fn readdirplus(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, offset: i64, reply: fuser::ReplyDirectoryPlus) {
        let (inodes, idmap) = (self.inodes.clone(), self.idmap);
        self.with_listing(fh, move |listing| match listing {
            Ok(listing) => fill_readdirplus(listing, offset, reply, &inodes, idmap),
            Err(errno) => reply.error(errno),
        });
    }

    fn forget(&mut self, _req: &Request<'_>, ino: u64, nlookup: u64) {
        self.inodes.lock().unwrap().forget(ino, nlookup);
    }

    fn releasedir(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, _flags: i32, reply: ReplyEmpty) {
        self.dirs.lock().unwrap().remove(&fh);
        reply.ok();
    }

    fn statfs(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        let (rpc, cached) = (self.rpc.clone(), self.cached.clone());
        self.rt.spawn(async move {
            let result = match &cached {
                Some(c) => c.statfs().await,
                None => rpc.call(P::StatFs).await,
            };
            match result {
                Ok(Response::StatFs(s)) => {
                    reply.statfs(s.blocks, s.bfree, s.bavail, s.files, s.ffree, s.bsize, s.namelen, s.frsize)
                }
                Ok(_) => reply.error(EIO),
                Err(errno) => reply.error(errno),
            }
        });
    }

    fn destroy(&mut self) {
        // Called after unmount, on the FUSE thread (not a runtime worker).
        self.phase.store(PHASE_STOPPING, Ordering::SeqCst);
        if let Some(c) = &self.cached {
            let queued = c.up.queued();
            if queued > 0 {
                say!(
                    "moshfs: uploading {queued} queued change(s) before exiting; \
                     press Ctrl-C again to keep them for the next mount instead"
                );
                let mut abort = self.abort.clone();
                self.rt.block_on(async {
                    tokio::select! {
                        _ = c.up.drain() => say!("moshfs: all changes uploaded"),
                        _ = abort.wait_for(|&a| a) => say!(
                            "moshfs: {} change(s) kept in the cache; they will be uploaded when you next mount this directory",
                            c.up.queued()
                        ),
                    }
                });
            }
        }
        self.rt.block_on(self.rpc.shutdown());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Inodes {
        fn ino_for_test(&mut self, path: &Path) -> u64 {
            self.ino_for(path, None)
        }
    }

    /// Fresh attributes of a file with server inode number `ino`.
    fn file(ino: u64) -> Attr {
        Attr { ino, ..blank_attr(Kind::File) }
    }

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    /// The exact bytes sent to the server. (PathBuf's == ignores a trailing
    /// slash, which hid a bug here once.)
    fn wire(t: &Inodes, ino: u64) -> Option<String> {
        t.path(ino).map(|p| String::from_utf8(bytes(&p)).unwrap())
    }

    #[test]
    fn rename_moves_a_whole_subtree() {
        let mut t = Inodes::new();
        let dir = t.ino_for_test(&p("a"));
        let file = t.ino_for_test(&p("a/b/c.txt"));
        let sibling = t.ino_for_test(&p("ab")); // shares a string prefix, not a path prefix
        t.renamed(&p("a"), &p("x/y"));
        assert_eq!(wire(&t, dir).as_deref(), Some("x/y"));
        assert_eq!(wire(&t, file).as_deref(), Some("x/y/b/c.txt"));
        assert_eq!(wire(&t, sibling).as_deref(), Some("ab"));
        assert_eq!(t.inos.get(b"a".as_slice()), None);
    }

    #[test]
    fn subtrees_dont_include_siblings_that_sort_nearby() {
        // '-' and '.' sort before '/', '0' right after it.
        let mut t = Inodes::new();
        let inside = [t.ino_for_test(&p("a")), t.ino_for_test(&p("a/x")), t.ino_for_test(&p("a/x/y"))];
        let outside = [t.ino_for_test(&p("a-1")), t.ino_for_test(&p("a.b")), t.ino_for_test(&p("a0")), t.ino_for_test(&p("b"))];
        t.removed(&p("a"));
        assert!(inside.iter().all(|&i| t.path(i).is_none()));
        assert!(outside.iter().all(|&i| t.path(i).is_some()));
    }

    #[test]
    fn rename_over_an_existing_file_forgets_it() {
        let mut t = Inodes::new();
        let src = t.ino_for_test(&p("new"));
        let old = t.ino_for_test(&p("target"));
        t.renamed(&p("new"), &p("target"));
        assert_eq!(wire(&t, src).as_deref(), Some("target"));
        assert_eq!(t.path(old), None);
    }

    #[test]
    fn exchange_swaps_two_subtrees() {
        let mut t = Inodes::new();
        let a = t.ino_for_test(&p("a/f"));
        let b = t.ino_for_test(&p("b/g"));
        let (dir_a, dir_b) = (t.ino_for_test(&p("a")), t.ino_for_test(&p("b")));
        t.exchanged(&p("a"), &p("b"));
        assert_eq!(wire(&t, dir_a).as_deref(), Some("b"));
        assert_eq!(wire(&t, dir_b).as_deref(), Some("a"));
        assert_eq!(wire(&t, a).as_deref(), Some("b/f"));
        assert_eq!(wire(&t, b).as_deref(), Some("a/g"));
    }

    #[test]
    fn a_name_found_to_be_another_file_leaves_the_shared_inode() {
        let mut t = Inodes::new();
        let file = |ino: u64| Attr { ino, nlink: 2, ..blank_attr(Kind::File) };
        let a = t.ino_for(Path::new("a"), Some(&file(10)));
        let b = t.ino_for(Path::new("b"), Some(&file(10)));
        assert_eq!(a, b);
        // "b" turns out to be another file now.
        let b2 = t.ino_for(Path::new("b"), Some(&file(20)));
        assert_ne!(b2, a);
        assert_eq!(t.ino_for(Path::new("a"), Some(&file(10))), a);
        assert_eq!(t.path(a), Some(PathBuf::from("a")));
    }

    #[test]
    fn requests_go_by_the_name_confirmed_last() {
        let mut t = Inodes::new();
        let file = Attr { ino: 10, nlink: 1, ..blank_attr(Kind::File) };
        // Known as "old"; renamed to "new" behind our back (no word of it).
        let ino = t.ino_for(Path::new("old"), Some(&file));
        assert_eq!(t.ino_for(Path::new("new"), Some(&file)), ino);
        assert_eq!(t.path(ino), Some(PathBuf::from("new")));
        // Seen again under the old name: that one is first again.
        t.ino_for(Path::new("old"), Some(&file));
        assert_eq!(t.path(ino), Some(PathBuf::from("old")));
    }

    #[test]
    fn a_name_of_a_file_linked_before_upload_comes_back_to_its_inode() {
        let mut t = Inodes::new();
        let stand_in = crate::cache::LOCAL_INO | 5;
        // Made, then linked, before the server had it: a stand-in identity.
        let ino = t.ino_for(Path::new("a"), None);
        t.add_name(ino, Path::new("b"));
        t.identify(ino, stand_in);
        // The server's number arrives; then "a" is said to have changed,
        // and is looked up again with the server's attributes.
        t.adopt(&[(stand_in, 900)]);
        t.drop_gone(&[b"a".to_vec()]);
        assert_eq!(t.ino_for(Path::new("a"), Some(&file(900))), ino, "the same file: the same inode");
    }

    #[test]
    fn names_of_one_file_share_an_inode() {
        let mut t = Inodes::new();
        let a = t.entry_ino(&p("a"), Some(&file(77)));
        let b = t.entry_ino(&p("d/b"), Some(&file(77)));
        let other = t.entry_ino(&p("c"), Some(&file(78)));
        assert_eq!(a, b, "hard links: one inode");
        assert_ne!(a, other);
        // One name goes: the other still reaches the inode.
        t.removed(&p("a"));
        assert_eq!(wire(&t, b).as_deref(), Some("d/b"));
        // Renaming a name keeps the sharing.
        t.add_name(b, &p("e"));
        t.renamed(&p("e"), &p("f"));
        assert_eq!(t.entry_ino(&p("f"), Some(&file(77))), b);
        assert_eq!(t.entry_ino(&p("d/b"), Some(&file(77))), b);
    }

    #[test]
    fn a_name_seen_before_its_identity_joins_its_file() {
        let mut t = Inodes::new();
        let a = t.entry_ino(&p("a"), Some(&file(5)));
        let early = t.ino_for(&p("b"), None); // e.g. listed with stale attributes
        assert_ne!(early, a);
        assert_eq!(t.entry_ino(&p("b"), Some(&file(5))), a, "joins the file's inode once known");
        assert_eq!(t.path(early), None, "the stand-in inode has no name left");
    }

    #[test]
    fn inode_numbers_are_the_servers_when_free() {
        let mut t = Inodes::new();
        assert_eq!(t.entry_ino(&p("a"), Some(&file(1234))), 1234, "the server's number, stable across mounts");
        let made_here = t.entry_ino(&p("new"), None);
        assert!(made_here & LOCAL_INO != 0, "a file not on the server yet: our own range");
        // The number is still held for a deleted file (e.g. open): a new
        // file the server gave the same number gets one of our own.
        t.removed(&p("a"));
        let reused = t.entry_ino(&p("b"), Some(&file(1234)));
        assert!(reused & LOCAL_INO != 0);
        // A further name with that number is another name of b's file.
        assert_eq!(t.entry_ino(&p("b2"), Some(&file(1234))), reused);
        // Once all that is gone and forgotten, the number is free again.
        t.forget(1234, 1);
        t.removed(&p("b"));
        t.removed(&p("b2"));
        t.forget(reused, 2);
        assert_eq!(t.entry_ino(&p("c"), Some(&file(1234))), 1234);
    }

    #[test]
    fn a_deleted_files_identity_isnt_reused() {
        // Server inode numbers are reused after a delete: a new file with
        // the old number must not be taken for the deleted one.
        let mut t = Inodes::new();
        let old = t.entry_ino(&p("a"), Some(&file(9)));
        t.removed(&p("a"));
        let new = t.entry_ino(&p("b"), Some(&file(9)));
        assert_ne!(old, new);
    }

    #[test]
    fn removing_forgets_descendants() {
        let mut t = Inodes::new();
        let f = t.ino_for_test(&p("d/f"));
        t.removed(&p("d"));
        assert_eq!(t.path(f), None);
        assert_eq!(t.path(ROOT_INO), Some(p("")));
    }
}
