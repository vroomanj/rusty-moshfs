//! What the client may take from its cache without asking the server,
//! thanks to change notices (see `proto` and `watch`).
//!
//! The server watches the directories the client lists. What it said about
//! a watched directory's entries stays true until it says otherwise, as long
//! as its notices keep arriving: so attributes and listings learned that way
//! are trusted until a notice about them comes, the connection is lost, or
//! RECHECK passes (for the few changes inotify can't see).
//!
//! A reply can be overtaken by a notice: the server reads a directory, then
//! something changes it and the notice arrives before the reply. So each
//! reply's `seen` is checked against the notices already received: one
//! numbered higher about the same path means the reply is out of date.

use crate::client::{NoticeEvent, Seen};
use crate::proto::{Attr, Change};
use crate::watch::subtree;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Trust lapses after this, even without a notice: inotify misses a few
/// kinds of change (writes through shared memory maps, changes through
/// another name of a hard link).
const RECHECK: Duration = Duration::from_secs(600);
/// Notices remembered for checking replies against.
const RECENT: usize = 10_000;

#[derive(Default)]
pub struct Trust {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    /// The connection whose notices are being followed (0: none).
    conn: u64,
    /// Directories the server watches, with the batch number it had made
    /// when it confirmed so.
    watched: BTreeMap<Vec<u8>, u64>,
    /// Paths whose attributes are known current, and since when.
    attrs: BTreeMap<Vec<u8>, Instant>,
    /// Directories whose entries (names) are known current, and since when.
    listings: BTreeMap<Vec<u8>, Instant>,
    /// The latest notices, oldest first.
    recent: VecDeque<(u64, Change)>,
    /// Notices numbered up to this aren't in `recent` any more.
    forgotten: u64,
}

/// What a notice makes the cache do: entries to check with the server
/// again, listings to read again, and attributes to take as they are.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Invalidate {
    pub nodes: Vec<Vec<u8>>,
    pub listings: Vec<Vec<u8>>,
    pub attrs: Vec<(Vec<u8>, Attr)>,
}

impl Trust {
    pub fn attrs_current(&self, path: &[u8]) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.conn != 0 && inner.attrs.get(path).is_some_and(|t| t.elapsed() < RECHECK)
    }

    pub fn listing_current(&self, dir: &[u8]) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.conn != 0 && inner.listings.get(dir).is_some_and(|t| t.elapsed() < RECHECK)
    }

    /// A listing of `dir` arrived. `own`: with the directory's own
    /// attributes. `children`: (path, is a directory) of the entries it gave
    /// attributes for.
    pub fn listed(&self, dir: &[u8], seen: Seen, watched: bool, own: bool, children: &[(Vec<u8>, bool)]) {
        let mut inner = self.inner.lock().unwrap();
        if !watched || seen.conn != inner.conn || inner.conn == 0 {
            return;
        }
        // Overtaken (by a notice that it was removed, say): its watch may be
        // gone already.
        if inner.overtaken(dir, seen.seq) {
            return;
        }
        let watch = inner.watched.entry(dir.to_vec()).or_insert(seen.seq);
        *watch = (*watch).min(seen.seq);
        let now = Instant::now();
        inner.listings.insert(dir.to_vec(), now);
        if own {
            inner.attrs.insert(dir.to_vec(), now);
        }
        for (path, is_dir) in children {
            // A subdirectory's own attributes (its mtime, when its entries
            // change) are noticed only if it is watched itself.
            if inner.covered(path, *is_dir, seen.seq) && !inner.overtaken(path, seen.seq) {
                inner.attrs.insert(path.clone(), now);
            }
        }
    }

    /// Attributes of `path` arrived.
    pub fn stated(&self, path: &[u8], seen: Seen, is_dir: bool) {
        let mut inner = self.inner.lock().unwrap();
        if seen.conn != inner.conn || inner.conn == 0 {
            return;
        }
        if inner.covered(path, is_dir, seen.seq) && !inner.overtaken(path, seen.seq) {
            inner.attrs.insert(path.to_vec(), Instant::now());
        }
    }

    /// Stop vouching for these paths' attributes (other names of a file that
    /// changed, which notices don't name).
    pub fn distrust(&self, paths: &[Vec<u8>]) {
        let mut inner = self.inner.lock().unwrap();
        for p in paths {
            inner.attrs.remove(p);
        }
    }

    /// A change on the notice stream; returns what the cache must check again.
    pub fn notice(&self, event: NoticeEvent) -> Invalidate {
        let mut inner = self.inner.lock().unwrap();
        let mut out = Invalidate::default();
        match event {
            NoticeEvent::Started { conn, seq } => {
                *inner = Inner { conn, forgotten: seq, ..Inner::default() };
            }
            NoticeEvent::Lost { conn } if conn == inner.conn => {
                *inner = Inner::default();
            }
            NoticeEvent::Lost { .. } => {}
            NoticeEvent::Batch { conn, notices } if conn == inner.conn => {
                for change in notices.changes {
                    inner.apply(&change, notices.seq, &mut out);
                    inner.recent.push_back((notices.seq, change));
                }
                while inner.recent.len() > RECENT {
                    let (seq, _) = inner.recent.pop_front().expect("not empty");
                    inner.forgotten = inner.forgotten.max(seq);
                }
            }
            NoticeEvent::Batch { .. } => {}
        }
        out
    }
}

impl Inner {
    /// Whether a notice about `path` would come if it changed (for a reply
    /// that began after batch `seq`).
    fn covered(&self, path: &[u8], is_dir: bool, seq: u64) -> bool {
        let watcher = if is_dir { Some(path.to_vec()) } else { parent_of(path) };
        watcher.and_then(|w| self.watched.get(&w).copied()).is_some_and(|since| since <= seq)
    }

    /// Whether a notice after batch `seq` (already received) concerns `path`.
    fn overtaken(&self, path: &[u8], seq: u64) -> bool {
        if seq < self.forgotten {
            return true;
        }
        self.recent.iter().rev().take_while(|(s, _)| *s > seq).any(|(_, change)| match change {
            Change::All => true,
            Change::Entries(p) | Change::Attr(p) | Change::Attrs(p, _) => p == path,
            Change::Gone(p) => is_at_or_below(path, p),
        })
    }

    fn apply(&mut self, change: &Change, seq: u64, out: &mut Invalidate) {
        match change {
            Change::All => {
                self.watched.clear();
                self.attrs.clear();
                out.listings.extend(self.listings.keys().cloned());
                self.listings.clear();
            }
            Change::Entries(dir) => {
                self.attrs.remove(dir);
                self.listings.remove(dir);
                out.nodes.push(dir.clone());
                out.listings.push(dir.clone());
            }
            Change::Attr(path) => {
                self.attrs.remove(path);
                out.nodes.push(path.clone());
            }
            Change::Attrs(path, attr) => {
                if self.covered(path, attr.kind == crate::proto::Kind::Dir, seq) {
                    self.attrs.insert(path.clone(), Instant::now());
                } else {
                    self.attrs.remove(path);
                }
                out.attrs.push((path.clone(), attr.clone()));
            }
            Change::Gone(path) => {
                for map in [&mut self.attrs, &mut self.listings] {
                    let below: Vec<Vec<u8>> = subtree(map, path).map(|(p, _)| p.clone()).collect();
                    for p in below {
                        map.remove(&p);
                    }
                }
                let below: Vec<Vec<u8>> = subtree(&self.watched, path).map(|(p, _)| p.clone()).collect();
                for p in below {
                    self.watched.remove(&p);
                }
                out.nodes.push(path.clone());
            }
        }
    }
}

fn parent_of(path: &[u8]) -> Option<Vec<u8>> {
    if path.is_empty() {
        return None;
    }
    Some(path.iter().rposition(|&b| b == b'/').map_or(Vec::new(), |i| path[..i].to_vec()))
}

fn is_at_or_below(path: &[u8], top: &[u8]) -> bool {
    top.is_empty() || path == top || (path.starts_with(top) && path.get(top.len()) == Some(&b'/'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::Notices;

    fn v(s: &str) -> Vec<u8> {
        s.as_bytes().to_vec()
    }

    fn started() -> Trust {
        let t = Trust::default();
        t.notice(NoticeEvent::Started { conn: 1, seq: 5 });
        t
    }

    fn batch(t: &Trust, seq: u64, changes: Vec<Change>) -> Invalidate {
        t.notice(NoticeEvent::Batch { conn: 1, notices: Notices { seq, changes } })
    }

    const AT5: Seen = Seen { conn: 1, seq: 5, watched: false };

    #[test]
    fn a_watched_listing_is_trusted_until_a_notice() {
        let t = started();
        t.listed(b"d", AT5, true, false, &[(v("d/f"), false), (v("d/sub"), true)]);
        assert!(t.listing_current(b"d"));
        assert!(t.attrs_current(b"d/f"));
        // Not watched itself: its mtime could change unnoticed.
        assert!(!t.attrs_current(b"d/sub"));
        let inv = batch(&t, 6, vec![Change::Attr(v("d/f"))]);
        assert_eq!(inv.nodes, [v("d/f")]);
        assert!(!t.attrs_current(b"d/f"));
        assert!(t.listing_current(b"d"));
        batch(&t, 7, vec![Change::Entries(v("d")), Change::Gone(v("d/g"))]);
        assert!(!t.listing_current(b"d"));
    }

    #[test]
    fn a_files_attributes_from_our_own_change_are_trusted_under_a_watched_directory() {
        let t = started();
        t.listed(b"d", AT5, true, false, &[(v("d/f"), false)]);
        batch(&t, 6, vec![Change::Attr(v("d/f"))]);
        assert!(!t.attrs_current(b"d/f"));
        // Our unlink of another name of "d/f": its new attributes, as ours.
        let attr = crate::proto::Attr { nlink: 1, ..crate::server::attr_of(&std::fs::metadata("/").unwrap()) };
        let attr = crate::proto::Attr { kind: crate::proto::Kind::File, ..attr };
        let inv = batch(&t, 7, vec![Change::Attrs(v("d/f"), attr.clone())]);
        assert_eq!(inv.attrs, [(v("d/f"), attr)]);
        assert!(t.attrs_current(b"d/f"), "covered by the watch on d");
    }

    #[test]
    fn unwatched_or_other_connections_arent_trusted() {
        let t = started();
        t.listed(b"d", AT5, false, false, &[(v("d/f"), false)]);
        assert!(!t.listing_current(b"d"));
        t.listed(b"d", Seen { conn: 2, seq: 5, watched: false }, true, false, &[(v("d/f"), false)]);
        assert!(!t.listing_current(b"d"));
        t.listed(b"d", AT5, true, false, &[(v("d/f"), false)]);
        assert!(t.listing_current(b"d"));
        t.notice(NoticeEvent::Lost { conn: 1 });
        assert!(!t.listing_current(b"d") && !t.attrs_current(b"d/f"));
    }

    #[test]
    fn a_reply_overtaken_by_a_notice_isnt_trusted() {
        let t = started();
        t.listed(b"d", AT5, true, false, &[]);
        // The change came after the server began on the stat (seen 5), and
        // its notice arrived first.
        batch(&t, 6, vec![Change::Attr(v("d/f"))]);
        t.stated(b"d/f", AT5, false);
        assert!(!t.attrs_current(b"d/f"));
        // A stat begun after the change is fine.
        t.stated(b"d/f", Seen { conn: 1, seq: 6, watched: false }, false);
        assert!(t.attrs_current(b"d/f"));
        // A listing begun before a directory was removed.
        batch(&t, 7, vec![Change::Gone(v("d"))]);
        t.listed(b"d", Seen { conn: 1, seq: 6, watched: false }, true, false, &[(v("d/f"), false)]);
        assert!(!t.listing_current(b"d") && !t.attrs_current(b"d/f"));
    }

    #[test]
    fn a_stat_counts_only_if_the_watch_was_there_first() {
        let t = started();
        t.listed(b"d", Seen { conn: 1, seq: 8, watched: false }, true, false, &[]);
        t.stated(b"d/f", Seen { conn: 1, seq: 7, watched: false }, false);
        assert!(!t.attrs_current(b"d/f"));
        t.stated(b"d/f", Seen { conn: 1, seq: 8, watched: false }, false);
        assert!(t.attrs_current(b"d/f"));
    }

    #[test]
    fn gone_and_all_drop_everything_they_cover() {
        let t = started();
        t.listed(b"a", AT5, true, false, &[(v("a/b"), true)]);
        t.listed(b"a/b", AT5, true, false, &[(v("a/b/f"), false)]);
        t.listed(b"ab", AT5, true, false, &[(v("ab/f"), false)]);
        batch(&t, 6, vec![Change::Gone(v("a"))]);
        assert!(!t.listing_current(b"a/b") && !t.attrs_current(b"a/b/f"));
        assert!(t.listing_current(b"ab") && t.attrs_current(b"ab/f"));
        // Its watch went too: a stat of something there isn't covered.
        t.stated(b"a/b/f", Seen { conn: 1, seq: 6, watched: false }, false);
        assert!(!t.attrs_current(b"a/b/f"));
        let inv = batch(&t, 7, vec![Change::All]);
        assert_eq!(inv.listings, [v("ab")]);
        assert!(!t.listing_current(b"ab") && !t.attrs_current(b"ab/f"));
    }
}
