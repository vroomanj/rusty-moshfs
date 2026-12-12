//! Wire protocol. Each request travels on its own QUIC bidirectional stream:
//! the client writes one encoded `Call` and finishes the stream, the server
//! answers with one encoded `Response`. The first stream on every connection
//! carries `Hello` / `HelloOk` to authenticate the session token.
//!
//! Requests that change state carry a sequence number and are executed
//! exactly once: the server keeps each one's reply until the client confirms
//! it has received it (`Call::ack_below`), and answers a retried request from
//! that cache instead of running it again.
//!
//! Requests from the client's upload queue also carry an `order`: the server
//! runs those strictly in that order, so the client can send many at once
//! (one round trip per burst, not per request) without reordering them.
//!
//! Paths are byte strings relative to the exported root, so non-UTF-8 names
//! survive the round trip.
//!
//! Change notices: the server watches the directories the client lists and
//! tells it what changed there, on one unidirectional stream per connection
//! (length-prefixed `Notices` frames, the first one empty). Each batch has a
//! number, and every reply says how many batches there were when its
//! request began (`Reply::seen`): an answer read before a change it hasn't
//! heard about yet is never trusted past that change's notice.

use bincode::Options;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 8;
pub const ALPN: &[u8] = b"moshfs/8";
/// Upper bound on any encoded message.
pub const MAX_MESSAGE: usize = 16 << 20;
/// Upper bound on the data returned by one Read.
pub const MAX_READ: u32 = 4 << 20;

/// Every reply as sent.
#[derive(Serialize, Deserialize, Debug)]
pub struct Reply {
    /// The number of the last notice batch the server had made when the
    /// request began: changes after that come with higher numbers.
    pub seen: u64,
    /// A directory this request made is watched (see `Response::Entries`).
    pub watched: bool,
    pub response: Response,
}

/// One batch of change notices.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Notices {
    /// Counts up from 1 (0: the empty batch that starts the stream).
    pub seq: u64,
    pub changes: Vec<Change>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
pub enum Change {
    /// Names in this directory were added, removed or replaced (so its own
    /// attributes changed too).
    Entries(Vec<u8>),
    /// The attributes or content of what's at this path changed.
    Attr(Vec<u8>),
    /// A directory's entries changed only as this client changed them, so
    /// its listing is still right; these are its attributes now.
    Attrs(Vec<u8>, Attr),
    /// What was at this path was removed, replaced or moved away, along
    /// with anything below it.
    Gone(Vec<u8>),
    /// Notices were lost: nothing learned before this batch can be trusted.
    All,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Hello {
    pub version: u32,
    pub token: Vec<u8>,
    /// The client's host name, used in the names of conflict copies.
    pub client_name: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct HelloOk {
    /// The server process's uid and gid, so the client can map them to the
    /// local user.
    pub uid: u32,
    pub gid: u32,
    /// The canonical path of the exported directory, which (with the host)
    /// identifies the client's cache for this export.
    pub root: Vec<u8>,
}

/// One request as sent on the wire.
#[derive(Serialize, Deserialize, Debug)]
pub struct Call {
    /// Set for requests that change state (see `Request::is_mutation`).
    pub seq: Option<u64>,
    /// Position in the client's upload queue. Requests with an order run
    /// strictly one after another in this order (starting at 1 per session),
    /// whatever order they arrive in.
    pub order: Option<u64>,
    /// The client has received the reply to every request numbered below
    /// this, so the server may drop those replies, and must ignore any late
    /// copy of such a request instead of executing it.
    pub ack_below: u64,
    pub request: Request,
}

/// What to do when an upload finds the server's file changed since the
/// version the client's edits started from.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictPolicy {
    /// Leave the server's file alone and write the client's version next to
    /// it under a conflict name.
    KeepBoth,
    /// Replace the server's file with the client's version.
    Overwrite,
}

/// The changes to a file since a known version: truncate to `truncate_to`
/// (if set), write the data ranges (offset, length) in order, then set the
/// length to `final_len`. Bytes past a truncation that the file is later
/// extended over must read as zeros, which the truncation guarantees.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct Patch {
    pub truncate_to: Option<u64>,
    pub ranges: Vec<(u64, u64)>,
    pub final_len: u64,
}

impl Patch {
    /// Bytes of data the ranges carry.
    pub fn data_len(&self) -> u64 {
        self.ranges.iter().map(|&(_, len)| len).sum()
    }
}

/// Identifies one state of a file on the server. Any change to the file
/// (content, metadata, or replacing it) changes at least the ctime.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    pub ino: u64,
    pub size: u64,
    pub mtime: (i64, u32),
    pub ctime: (i64, u32),
}

/// What a rename may find at its destination on the server. Changes queued
/// while offline say what they expect, so they never clobber something
/// someone else made or changed meanwhile.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guard {
    /// No check.
    Any,
    /// Nothing may exist there (EEXIST otherwise).
    Absent,
    /// Whatever is there must still be at this version (ESTALE otherwise).
    Version(Version),
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy)]
pub enum SetTime {
    Now,
    At(i64, u32),
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Request {
    // Reads: safe to repeat, never sequenced.
    Stat { path: Vec<u8> },
    FStat { fh: u64 },
    /// With `watch`, the server also watches the directory for changes
    /// (when it can: see `Response::Entries`).
    ReadDir { path: Vec<u8>, watch: bool },
    ReadLink { path: Vec<u8> },
    Read { fh: u64, offset: u64, size: u32 },
    /// Read without a file handle; the reply includes the file's version,
    /// so a client fetching a whole file in pieces can tell if it changed.
    ReadPath { path: Vec<u8>, offset: u64, size: u32 },
    StatFs,
    /// Flush to the server's disk: one file, or (None) the whole export.
    SyncPath { path: Option<Vec<u8>> },

    // State changes: sequenced, executed exactly once.
    Open { path: Vec<u8>, flags: i32 },
    Create { path: Vec<u8>, mode: u32, flags: i32 },
    Write {
        fh: u64,
        offset: u64,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    Fsync { fh: u64, datasync: bool },
    Release { fh: u64 },
    SetAttr {
        path: Vec<u8>,
        fh: Option<u64>,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<SetTime>,
        mtime: Option<SetTime>,
    },
    Mkdir { path: Vec<u8>, mode: u32 },
    Mknod { path: Vec<u8>, mode: u32, rdev: u32 },
    /// With `expect`, only if the file is still at that version (ESTALE
    /// otherwise: someone changed it since the client last saw it).
    Unlink { path: Vec<u8>, expect: Option<Version> },
    Rmdir { path: Vec<u8> },
    Rename { from: Vec<u8>, to: Vec<u8>, flags: u32, to_guard: Guard },
    Symlink { target: Vec<u8>, path: Vec<u8> },
    Link { from: Vec<u8>, to: Vec<u8> },
    /// Create an empty regular file; fails if anything exists at `path`.
    CreateFile { path: Vec<u8>, mode: u32 },
    /// Stage part of an upload (identified by the client's `id`) on the server.
    Upload {
        id: u64,
        offset: u64,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// Write a whole new content for `path`, from `inline` data or a staged
    /// upload, provided the file is still at version `base` (None: the file
    /// must not exist). Otherwise `policy` decides. Sets mtime to `mtime`.
    ///
    /// With `patch`, the data is only the changed ranges, applied on top of
    /// the file in place. That needs the file to be exactly at `base`; if it
    /// isn't, nothing is written and the answer is ESTALE (the client then
    /// sends the whole content instead).
    Commit {
        path: Vec<u8>,
        id: Option<u64>,
        #[serde(with = "serde_bytes")]
        inline: Option<Vec<u8>>,
        /// Length of the data (inline or staged).
        len: u64,
        patch: Option<Patch>,
        base: Option<Version>,
        mode: u32,
        mtime: (i64, u32),
        policy: ConflictPolicy,
    },
    /// Does nothing; fills a place in the order when the client could not
    /// prepare the request meant for it.
    Noop,

    Shutdown,
}

impl Request {
    /// Whether repeating this request could change the outcome. (Open counts:
    /// a repeated open would leak a server file handle.)
    pub fn is_mutation(&self) -> bool {
        !matches!(
            self,
            Request::Stat { .. }
                | Request::FStat { .. }
                | Request::ReadDir { .. }
                | Request::ReadLink { .. }
                | Request::Read { .. }
                | Request::ReadPath { .. }
                | Request::StatFs
                | Request::SyncPath { .. }
                | Request::Shutdown
        )
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Response {
    Ok,
    Attr(Attr),
    /// `watched`: the server watches this directory, so changes to its
    /// entries (names, attributes or content, but not of what is inside
    /// subdirectories) will be noticed.
    /// `dir`: the directory's own attributes, read after it was watched.
    Entries { entries: Vec<DirEntry>, watched: bool, dir: Option<Attr> },
    Link(Vec<u8>),
    Opened { fh: u64 },
    Created { fh: u64, attr: Attr },
    Data(#[serde(with = "serde_bytes")] Vec<u8>),
    /// Data read by ReadPath, with the file's version at the time.
    DataAt {
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
        version: Version,
    },
    Written(u32),
    Committed {
        /// The file at `path` afterwards (the client's version, or with
        /// KeepBoth after a conflict, the server's).
        attr: Attr,
        /// Where the client's version went, if it conflicted.
        conflict: Option<Vec<u8>>,
        /// The file already had exactly this content (e.g. a retried upload
        /// from before a crash), so nothing was written.
        unchanged: bool,
    },
    StatFs(StatFs),
    /// An errno value.
    Err(i32),
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    BlockDevice,
    CharDevice,
    NamedPipe,
    Socket,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
pub struct Attr {
    /// The inode number on the server (part of the version).
    pub ino: u64,
    pub size: u64,
    pub blocks: u64,
    pub atime: (i64, u32),
    pub mtime: (i64, u32),
    pub ctime: (i64, u32),
    pub kind: Kind,
    pub perm: u16,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u32,
    pub blksize: u32,
}

impl Version {
    /// Whether two versions have the same content: same file, size and
    /// mtime. The ctime is left out on purpose: it also changes for metadata
    /// changes (permissions, a hard link made or removed under another
    /// name), which are not edits and must not count as conflicts.
    pub fn same_content(&self, other: &Version) -> bool {
        self.ino == other.ino && self.size == other.size && self.mtime == other.mtime
    }
}

impl Attr {
    pub fn version(&self) -> Version {
        Version { ino: self.ino, size: self.size, mtime: self.mtime, ctime: self.ctime }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DirEntry {
    pub name: Vec<u8>,
    pub kind: Kind,
    /// The entry's attributes, so listing a directory with `ls -l` takes one
    /// round trip instead of one per entry. None if it vanished meanwhile.
    pub attr: Option<Attr>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct StatFs {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub namelen: u32,
    pub frsize: u32,
}

fn options() -> impl Options {
    bincode::DefaultOptions::new().with_limit(MAX_MESSAGE as u64)
}

pub fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    options().serialize(value).expect("message exceeds MAX_MESSAGE")
}

pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> anyhow::Result<T> {
    Ok(options().deserialize(bytes)?)
}

/// On the wire, requests and replies are one byte saying how the rest is
/// packed, then their encoding: as is, or compressed with zstd.
const WIRE_PLAIN: u8 = 0;
const WIRE_ZSTD: u8 = 1;
/// Shorter messages aren't worth compressing.
const COMPRESS_FROM: usize = 512;
/// zstd's fastest regular level: text and source code shrink 2.5-3.5x at
/// several hundred MB/s; higher levels gain a few percent for much more time.
const ZSTD_LEVEL: i32 = 1;
/// Longer messages (file data) are first tried on a sample from their
/// middle: if that doesn't shrink, the rest won't either (photos, video,
/// archives), and isn't tried. Compressing the sample costs about 1/16 of
/// trying a 256 KiB piece, 1/256 of a 4 MiB one.
const SAMPLE_FROM: usize = 64 << 10;
const SAMPLE: usize = 16 << 10;

thread_local! {
    // Kept per thread: setting one up costs more than compressing a small
    // message.
    static COMPRESSOR: std::cell::RefCell<Option<zstd::bulk::Compressor<'static>>> = const { std::cell::RefCell::new(None) };
    static DECOMPRESSOR: std::cell::RefCell<Option<zstd::bulk::Decompressor<'static>>> = const { std::cell::RefCell::new(None) };
}

/// A message as sent: compressed if that makes it noticeably smaller (so
/// not photos, archives and other already-compressed data).
pub fn to_wire<T: Serialize>(value: &T) -> anyhow::Result<Vec<u8>> {
    let mut out = vec![WIRE_PLAIN];
    options().serialize_into(&mut out, value)?;
    let raw = &out[1..];
    if raw.len() >= COMPRESS_FROM {
        let packed = COMPRESSOR.with(|c| {
            let mut c = c.borrow_mut();
            if c.is_none() {
                *c = zstd::bulk::Compressor::new(ZSTD_LEVEL).ok();
            }
            let c = c.as_mut()?;
            if raw.len() >= SAMPLE_FROM {
                let start = raw.len() / 2 - SAMPLE / 2;
                let sample = c.compress(&raw[start..start + SAMPLE]).ok()?;
                if sample.len() + SAMPLE / 16 >= SAMPLE {
                    return None; // doesn't compress
                }
            }
            c.compress(raw).ok()
        });
        if let Some(packed) = packed.filter(|p| p.len() + raw.len() / 32 < raw.len()) {
            let mut compressed = Vec::with_capacity(1 + packed.len());
            compressed.push(WIRE_ZSTD);
            compressed.extend_from_slice(&packed);
            return Ok(compressed);
        }
    }
    Ok(out)
}

/// A message as received (see `to_wire`).
pub fn from_wire<T: DeserializeOwned>(bytes: &[u8]) -> anyhow::Result<T> {
    match bytes.split_first() {
        Some((&WIRE_PLAIN, raw)) => decode(raw),
        Some((&WIRE_ZSTD, packed)) => {
            // Never more than a message may be: the frame records its size,
            // and anything claiming more is refused before allocating.
            let raw = DECOMPRESSOR.with(|d| -> anyhow::Result<Vec<u8>> {
                let mut d = d.borrow_mut();
                if d.is_none() {
                    *d = Some(zstd::bulk::Decompressor::new()?);
                }
                Ok(d.as_mut().expect("just set").decompress(packed, MAX_MESSAGE)?)
            })?;
            decode(&raw)
        }
        Some((other, _)) => anyhow::bail!("unknown message packing {other}"),
        None => anyhow::bail!("empty message"),
    }
}

/// The name for a conflict copy of `name`, e.g. "report.txt" ->
/// "report.moshfs-conflict-20261211-153000-laptop.txt" (n > 1 appends "-n").
/// The extension stays last so the copy still opens in the right program.
pub fn conflict_name(name: &[u8], client: &str, n: u32) -> Vec<u8> {
    let (stem, ext) = match name.iter().rposition(|&b| b == b'.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, &b""[..]),
    };
    let mut tag = format!(".moshfs-conflict-{}-{client}", local_timestamp()).into_bytes();
    if n > 1 {
        tag.extend_from_slice(format!("-{n}").as_bytes());
    }
    // Names are at most 255 bytes: shorten the stem (and then the extension)
    // to make room for the tag.
    let ext = &ext[..ext.len().min(255usize.saturating_sub(tag.len() + 1))];
    let stem = &stem[..stem.len().min(255 - tag.len() - ext.len())];
    let mut out = stem.to_vec();
    out.extend_from_slice(&tag);
    out.extend_from_slice(ext);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Byte buffers are marked serde_bytes (encoded as one block instead of
    /// byte by byte); bincode must still write exactly the same bytes, so
    /// the wire format is unchanged.
    #[test]
    fn bytes_encode_as_before() {
        #[derive(serde::Serialize)]
        struct Plain {
            data: Vec<u8>,
            inline: Option<Vec<u8>>,
        }
        #[derive(serde::Serialize)]
        struct Marked {
            #[serde(with = "serde_bytes")]
            data: Vec<u8>,
            #[serde(with = "serde_bytes")]
            inline: Option<Vec<u8>>,
        }
        let (data, inline) = ((0..=255u8).collect::<Vec<_>>(), Some(vec![1, 2, 3]));
        assert_eq!(
            super::encode(&Plain { data: data.clone(), inline: inline.clone() }),
            super::encode(&Marked { data, inline })
        );
    }

    #[test]
    fn wire_compresses_only_what_shrinks() {
        let text = Response::Data(b"the quick brown fox jumps over the lazy dog. ".repeat(200));
        let wire = to_wire(&text).unwrap();
        assert_eq!(wire[0], WIRE_ZSTD);
        assert!(wire.len() < encode(&text).len() / 4);
        assert!(matches!(from_wire(&wire).unwrap(), Response::Data(d) if d == b"the quick brown fox jumps over the lazy dog. ".repeat(200)));

        let noise: Vec<u8> = (0..100_000).map(|_| rand::random::<u8>()).collect();
        let random = Response::Data(noise.clone());
        let wire = to_wire(&random).unwrap();
        assert_eq!(wire[0], WIRE_PLAIN, "incompressible data goes as is");
        assert!(matches!(from_wire(&wire).unwrap(), Response::Data(d) if d == noise));

        // Long messages: decided on a sample, same outcome.
        let long_text = Response::Data(b"all work and no play makes jack a dull boy. ".repeat(10_000));
        assert_eq!(to_wire(&long_text).unwrap()[0], WIRE_ZSTD);
        let long_noise = Response::Data((0..1_000_000).map(|_| rand::random::<u8>()).collect());
        assert_eq!(to_wire(&long_noise).unwrap()[0], WIRE_PLAIN);

        let small = Response::Ok;
        assert_eq!(to_wire(&small).unwrap()[0], WIRE_PLAIN);
        assert!(matches!(from_wire(&to_wire(&small).unwrap()).unwrap(), Response::Ok));
    }

    #[test]
    fn wire_refuses_bad_input() {
        assert!(from_wire::<Response>(&[]).is_err());
        assert!(from_wire::<Response>(&[7, 1, 2, 3]).is_err());
        assert!(from_wire::<Response>(&[WIRE_ZSTD, 1, 2, 3]).is_err());
        // A frame that would expand past MAX_MESSAGE is refused.
        let bomb = zstd::bulk::compress(&vec![0u8; MAX_MESSAGE + 1], 1).unwrap();
        let mut wire = vec![WIRE_ZSTD];
        wire.extend_from_slice(&bomb);
        assert!(from_wire::<Response>(&wire).is_err());
    }

    #[test]
    fn conflict_names_fit_in_255_bytes() {
        let long = vec![b'x'; 250];
        let mut name = long.clone();
        name.extend_from_slice(b".txt");
        let c = super::conflict_name(&name, "laptop", 3);
        assert!(c.len() <= 255, "{}", c.len());
        assert!(c.ends_with(b"-laptop-3.txt"));
        assert_eq!(super::conflict_name(b"notes.txt", "pc", 1).len(), "notes.moshfs-conflict-20261211-153000-pc.txt".len());
    }
}

/// Local time as YYYYMMDD-HHMMSS.
pub fn local_timestamp() -> String {
    // SAFETY: localtime_r fills a zeroed tm from a valid time_t.
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&now, &mut tm);
        format!(
            "{:04}{:02}{:02}-{:02}{:02}{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    }
}
