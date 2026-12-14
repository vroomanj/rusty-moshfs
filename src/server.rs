//! `moshfs server`: binds a UDP port, prints the connect line for the client
//! (which reads it over SSH), detaches, and serves the exported directory.
//!
//! Session state (open file handles and the reply cache) lives in this
//! process, not in any one QUIC connection, so a client that loses its
//! connection reconnects with the same token and carries on with its files
//! still open and its unanswered requests still deduplicated.

use crate::proto::{
    self, Attr, Call, ConflictPolicy, DirEntry, Guard, Hello, HelloOk, Kind, Reply, Request, Response, SetTime, StatFs, Version,
};
use crate::{tls, ServerArgs};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Notify};

/// Test hook: when set to N, the server executes every Nth state-changing
/// request but then closes the connection instead of replying, as if the
/// reply were lost. The client must retry, and the retry must be answered
/// from the reply cache rather than executed again.
const DROP_REPLY_ENV: &str = "MOSHFS_TEST_DROP_REPLY_EVERY";

/// A server no client connects to within this long exits.
const FIRST_CLIENT_WITHIN: Duration = Duration::from_secs(60);

/// UDP ports tried in order, as mosh does.
const PORT_RANGE: std::ops::RangeInclusive<u16> = 60001..=60999;

macro_rules! log {
    ($($arg:tt)*) => {
        say!("[{}] {}", crate::server::timestamp(), format!($($arg)*))
    };
}

pub fn timestamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}.{:03}", now.as_secs(), now.subsec_millis())
}

pub fn run(args: ServerArgs) -> Result<()> {
    // The client sends modes with its own umask already applied; don't let
    // this process's umask (inherited from the SSH session) mask them again.
    // SAFETY: umask cannot fail.
    unsafe { libc::umask(0) };

    let root = fs::canonicalize(&args.path)
        .with_context(|| format!("cannot export {}", args.path.display()))?;
    if !root.is_dir() {
        bail!("{} is not a directory", root.display());
    }

    let (server_config, fingerprint) = tls::server_config()?;

    // Under SSH, SSH_CONNECTION is "client_ip client_port server_ip server_port".
    // Advertising server_ip lets the client reach us even when its SSH
    // destination was an alias from ~/.ssh/config.
    let ssh_ip: Option<IpAddr> = std::env::var("SSH_CONNECTION")
        .ok()
        .and_then(|v| v.split_whitespace().nth(2).and_then(|s| s.parse().ok()));
    // Listen on [::], which on Linux also accepts IPv4, so the client can
    // reach us whichever address family its resolver picks. Fall back to
    // IPv4 only where IPv6 is disabled.
    // Everything that can fail goes before the CONNECT line, so failures
    // reach the user through SSH rather than as a silent timeout.
    let log_path = match &args.log {
        Some(p) => Some(std::path::absolute(p)?), // the daemon changes to "/"
        None => None,
    };
    // A fresh, unpredictable name, so a stale directory from a crashed
    // server (or another local user) can't block startup.
    // SAFETY: getuid cannot fail.
    let staging = std::env::temp_dir().join(format!(
        "moshfs-{}-{}-{}",
        unsafe { libc::getuid() },
        std::process::id(),
        hex::encode(rand::random::<[u8; 6]>())
    ));
    fs::DirBuilder::new().mode(0o700).create(&staging).context("cannot create staging directory")?;
    let socket = match ssh_ip {
        Some(IpAddr::V4(_)) | None => bind_in_range(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
            .or_else(|_| bind_in_range(IpAddr::V4(Ipv4Addr::UNSPECIFIED)))?,
        Some(IpAddr::V6(_)) => bind_in_range(IpAddr::V6(Ipv6Addr::UNSPECIFIED))?,
    };
    let port = socket.local_addr()?.port();
    let token: [u8; 32] = rand::random();

    let advertised = ssh_ip.map_or_else(|| "-".to_string(), |ip| ip.to_string());
    let mut out = io::stdout().lock();
    writeln!(out, "MOSHFS CONNECT {advertised} {port} {fingerprint} {}", hex::encode(token))?;
    out.flush()?;
    drop(out);

    if !args.foreground {
        daemonize(log_path.as_deref())?;
    } else if let Some(path) = &log_path {
        redirect_stderr(path)?;
    }

    log!("serving {} on UDP port {port}", root.display());
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let result = runtime.block_on(serve(root, server_config, socket, token, args.idle_exit, staging));
    log!("exiting");
    result
}

fn bind_in_range(ip: IpAddr) -> Result<UdpSocket> {
    for port in PORT_RANGE {
        if let Ok(socket) = UdpSocket::bind(SocketAddr::new(ip, port)) {
            return Ok(socket);
        }
    }
    bail!("no free UDP port in {}-{}", PORT_RANGE.start(), PORT_RANGE.end())
}

/// Fork into the background so SSH can exit, the way mosh-server does.
/// Must run before any threads (the tokio runtime) exist.
fn daemonize(log: Option<&Path>) -> Result<()> {
    // SAFETY: the process is single-threaded here, so fork is safe.
    unsafe {
        match libc::fork() {
            -1 => return Err(io::Error::last_os_error()).context("fork"),
            0 => {}
            _ => libc::_exit(0),
        }
        if libc::setsid() == -1 {
            return Err(io::Error::last_os_error()).context("setsid");
        }
    }
    std::env::set_current_dir("/")?;
    let devnull = OpenOptions::new().read(true).write(true).open("/dev/null")?;
    let out = match log {
        Some(path) => OpenOptions::new().create(true).append(true).mode(0o600).open(path)?,
        None => devnull.try_clone()?,
    };
    // SAFETY: dup2 on valid descriptors we own.
    unsafe {
        libc::dup2(devnull.as_raw_fd(), 0);
        libc::dup2(out.as_raw_fd(), 1);
        libc::dup2(out.as_raw_fd(), 2);
    }
    Ok(())
}

fn redirect_stderr(path: &Path) -> Result<()> {
    let file = OpenOptions::new().create(true).append(true).mode(0o600).open(path)?;
    // SAFETY: dup2 on a valid descriptor we own.
    unsafe { libc::dup2(file.as_raw_fd(), 2) };
    Ok(())
}

struct State {
    root: PathBuf,
    token: [u8; 32],
    files: Mutex<HashMap<u64, Arc<File>>>,
    next_fh: AtomicU64,
    replies: Mutex<ReplyCache>,
    active_connections: AtomicUsize,
    last_disconnect: Mutex<Instant>,
    shutdown: Notify,
    drop_reply_every: Option<u64>,
    sequenced_replies: AtomicU64,
    /// Whether a client has ever connected (authenticated).
    ever_connected: std::sync::atomic::AtomicBool,
    /// The version each inode was left at by this session's own last change
    /// to it. A client's idea of a file's version can lag behind its own
    /// changes (made through another name of the file, or still on their
    /// way back); a file still at our own last version wasn't changed by
    /// anyone else since, so expectations about it are met (see `ours`).
    own: Arc<crate::watch::Own>,
    /// Ordered requests waiting for their turn; one thread runs them.
    ordered: Mutex<OrderedQueue>,
    ordered_ready: std::sync::Condvar,
    /// Partial uploads, one file per upload id (private to this session).
    staging: PathBuf,
    /// The client's host name, for conflict copy names.
    client_name: Mutex<String>,
    /// Watches listed directories for changes (None if inotify is unavailable).
    watcher: Option<Arc<crate::watch::Watcher>>,
}

/// The encoded reply to a sequenced request; `None` while it is running.
type Slot = watch::Receiver<Option<Arc<Vec<u8>>>>;

/// Requests that must run in the client's order (`Call::order`): each runs
/// once every one before it has, one at a time.
struct OrderedQueue {
    /// The next order number allowed to run. Only ever moves forward.
    next: u64,
    /// Requests that arrived ahead of their turn (or are about to run).
    waiting: std::collections::BTreeMap<u64, (Request, watch::Sender<Option<Arc<Vec<u8>>>>)>,
}

/// Replies to state-changing requests, kept until the client acknowledges
/// receiving them. This is what makes a retry safe: a request seen before is
/// answered with its original reply, never executed twice.
#[derive(Default)]
struct ReplyCache {
    /// Every request numbered below this has been answered and acknowledged.
    watermark: u64,
    slots: HashMap<u64, Slot>,
}

async fn serve(
    root: PathBuf,
    config: quinn::ServerConfig,
    socket: UdpSocket,
    token: [u8; 32],
    idle_exit: u64,
    staging: PathBuf,
) -> Result<()> {
    let drop_reply_every = std::env::var(DROP_REPLY_ENV).ok().and_then(|v| v.parse().ok()).filter(|&n| n > 0);
    if let Some(n) = drop_reply_every {
        log!("TEST MODE: dropping the reply to every {n}th state-changing request");
    }
    if let Some(hint) = tls::size_socket_buffers(&socket) {
        log!("{hint}");
    }
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    if let Ok(m) = fs::metadata(&root) {
        let _ = ROOT_DEV.set(m.dev());
    }
    let own = Arc::new(crate::watch::Own::default());
    let root_for_watch = root.clone();
    let state = Arc::new(State {
        root,
        token,
        files: Mutex::new(HashMap::new()),
        next_fh: AtomicU64::new(1),
        replies: Mutex::new(ReplyCache::default()),
        active_connections: AtomicUsize::new(0),
        last_disconnect: Mutex::new(Instant::now()),
        shutdown: Notify::new(),
        drop_reply_every,
        sequenced_replies: AtomicU64::new(0),
        ever_connected: std::sync::atomic::AtomicBool::new(false),
        own: own.clone(),
        ordered: Mutex::new(OrderedQueue { next: 1, waiting: std::collections::BTreeMap::new() }),
        ordered_ready: std::sync::Condvar::new(),
        staging: staging.clone(),
        client_name: Mutex::new("client".into()),
        watcher: match crate::watch::Watcher::new(root_for_watch, own) {
            Ok(w) => Some(w),
            Err(e) => {
                log!("can't watch for changes ({e}): the client will check with us on each use");
                None
            }
        },
    });
    {
        let state = state.clone();
        std::thread::Builder::new().name("ordered".into()).spawn(move || run_ordered(&state))?;
    }
    let idle_exit = Duration::from_secs(idle_exit);
    // A fixed tick: connection attempts (even failed ones) must not keep
    // postponing the idle check.
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    let started = Instant::now();
    // kill, or the system shutting down: exit cleanly (staging removed).
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;

    loop {
        tokio::select! {
            incoming = endpoint.accept() => match incoming {
                Some(incoming) => { tokio::spawn(handle_connection(state.clone(), incoming)); }
                None => break,
            },
            _ = state.shutdown.notified() => {
                log!("client asked to shut down");
                break;
            }
            _ = terminate.recv() => {
                log!("terminated by a signal");
                break;
            }
            _ = interrupt.recv() => {
                log!("interrupted");
                break;
            }
            _ = tick.tick() => {
                // Nobody ever came (the client couldn't reach us, or gave up
                // while starting): don't wait the whole idle timeout.
                if !state.ever_connected.load(Ordering::SeqCst) && started.elapsed() >= FIRST_CLIENT_WITHIN {
                    log!("no client connected within {}s of starting", FIRST_CLIENT_WITHIN.as_secs());
                    break;
                }
                let idle = state.active_connections.load(Ordering::SeqCst) == 0
                    && state.last_disconnect.lock().unwrap().elapsed() >= idle_exit;
                if idle {
                    log!("no client for {}s", idle_exit.as_secs());
                    break;
                }
            }
        }
    }

    endpoint.close(0u32.into(), b"server exiting");
    let _ = tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
    let _ = fs::remove_dir_all(&staging);
    Ok(())
}

async fn handle_connection(state: Arc<State>, incoming: quinn::Incoming) {
    let remote = incoming.remote_address();
    let conn = match incoming.await {
        Ok(conn) => conn,
        Err(e) => {
            log!("handshake with {remote} failed: {e}");
            return;
        }
    };

    let auth = tokio::time::timeout(Duration::from_secs(10), authenticate(&state, &conn)).await;
    if !matches!(auth, Ok(Ok(()))) {
        log!("rejected connection from {remote}");
        conn.close(1u32.into(), b"unauthorized");
        return;
    }

    state.ever_connected.store(true, Ordering::SeqCst);
    // Before taking any request: their replies' `seen` must count only
    // batches this connection gets.
    if let Some(w) = &state.watcher {
        tokio::spawn(send_notices(conn.clone(), w.listen()));
    }
    let n = state.active_connections.fetch_add(1, Ordering::SeqCst) + 1;
    log!("client connected from {remote} ({n} active)");

    let reason = loop {
        match conn.accept_bi().await {
            Ok((send, recv)) => {
                tokio::spawn(handle_stream(state.clone(), conn.clone(), send, recv));
            }
            Err(e) => break e,
        }
    };

    *state.last_disconnect.lock().unwrap() = Instant::now();
    let n = state.active_connections.fetch_sub(1, Ordering::SeqCst) - 1;
    log!(
        "connection from {} closed: {reason} ({n} active, {} files open)",
        conn.remote_address(),
        state.files.lock().unwrap().len()
    );
}

/// Change notices for one connection, on a stream of their own.
async fn send_notices(conn: quinn::Connection, mut frames: tokio::sync::mpsc::Receiver<Arc<Vec<u8>>>) {
    let Ok(mut send) = conn.open_uni().await else { return };
    while let Some(frame) = frames.recv().await {
        if send.write_all(&frame).await.is_err() {
            return;
        }
    }
}

async fn authenticate(state: &State, conn: &quinn::Connection) -> Result<()> {
    let (mut send, mut recv) = conn.accept_bi().await?;
    let hello: Hello = proto::decode(&recv.read_to_end(4096).await?)?;
    if hello.version != proto::PROTOCOL_VERSION {
        bail!("protocol version {} not supported", hello.version);
    }
    if !constant_time_eq(&hello.token, &state.token) {
        bail!("bad session token");
    }
    *state.client_name.lock().unwrap() = sanitize_name(&hello.client_name);
    // SAFETY: getuid/getgid cannot fail.
    let ok = HelloOk {
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
        root: state.root.as_os_str().as_bytes().to_vec(),
    };
    send.write_all(&proto::encode(&ok)).await?;
    send.finish()?;
    Ok(())
}

/// Encode a reply; one too big for a message (a directory with hundreds of
/// thousands of entries) becomes an error reply instead of a panic.
/// The thread that runs ordered requests: each as soon as every one before
/// it has run, and the next straight after if it has arrived (no hand-over
/// between threads per request: they run one after another anyway).
fn run_ordered(state: &State) {
    let mut queue = state.ordered.lock().unwrap();
    loop {
        let due = queue.waiting.first_key_value().is_some_and(|(&order, _)| order <= queue.next);
        if !due {
            queue = state.ordered_ready.wait(queue).unwrap();
            continue;
        }
        let (order, (request, tx)) = queue.waiting.pop_first().expect("checked above");
        drop(queue);
        let reply = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| state.handle(request)))
            .unwrap_or(plain(Response::Err(libc::EIO)));
        let _ = tx.send(Some(Arc::new(encode_reply(reply))));
        queue = state.ordered.lock().unwrap();
        queue.next = queue.next.max(order + 1);
    }
}

fn encode_reply(reply: Reply) -> Vec<u8> {
    proto::to_wire(&reply).unwrap_or_else(|_| {
        log!("reply too big to send; answering EFBIG");
        proto::to_wire(&Reply { response: Response::Err(libc::EFBIG), ..reply }).expect("a small reply")
    })
}

/// A reply that doesn't come from looking at the filesystem.
fn plain(response: Response) -> Reply {
    Reply { seen: 0, watched: false, response }
}

thread_local! {
    /// Set by a Mkdir whose new directory is watched (see `Reply::watched`).
    static MADE_WATCHED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn parent_of(path: &[u8]) -> &[u8] {
    path.iter().rposition(|&b| b == b'/').map_or(&path[..0], |i| &path[..i])
}

/// The paths a request changes: what happens to them meanwhile is our own
/// doing, not news for the client.
fn touched_paths(request: &Request) -> Vec<Vec<u8>> {
    match request {
        Request::SetAttr { path, fh: None, .. }
        | Request::Mkdir { path, .. }
        | Request::Mknod { path, .. }
        | Request::Unlink { path, .. }
        | Request::Rmdir { path }
        | Request::Symlink { path, .. }
        | Request::CreateFile { path, .. }
        | Request::Commit { path, .. } => vec![path.clone()],
        Request::Rename { from, to, .. } => vec![from.clone(), to.clone()],
        Request::Link { to, .. } => vec![to.clone()],
        _ => Vec::new(),
    }
}

/// The paths whose changes during a request are its own doing, so the
/// watcher waits for them until it's done and recorded: what it changes,
/// their directories (times, size: recorded after it too), and a link's
/// source (link count, ctime).
fn busy_paths(request: &Request, touched: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut busy = touched.to_vec();
    for p in touched {
        busy.push(parent_of(p).to_vec());
    }
    if let Request::Link { from, .. } = request {
        busy.push(from.clone());
    }
    busy.sort_unstable();
    busy.dedup();
    busy
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn handle_stream(
    state: Arc<State>,
    conn: quinn::Connection,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) {
    let call: Call = match recv.read_to_end(proto::MAX_MESSAGE).await {
        Ok(bytes) => match proto::from_wire(&bytes) {
            Ok(call) => call,
            Err(e) => {
                log!("bad request: {e}");
                return;
            }
        },
        Err(_) => return, // connection went away mid-request; the client retries
    };

    if matches!(call.request, Request::Shutdown) {
        let _ = send.write_all(&encode_reply(plain(Response::Ok))).await;
        let _ = send.finish();
        let _ = tokio::time::timeout(Duration::from_secs(1), send.stopped()).await;
        state.shutdown.notify_one();
        return;
    }

    let reply = match call.seq {
        None => {
            let worker = state.clone();
            let reply = tokio::task::spawn_blocking(move || worker.handle(call.request))
                .await
                .unwrap_or_else(|_| plain(Response::Err(libc::EIO)));
            Arc::new(encode_reply(reply))
        }
        Some(seq) => {
            let Some(mut slot) = state.exactly_once(seq, call.order, call.ack_below, call.request) else {
                log!("ignoring late copy of request #{seq}, which was already answered");
                return;
            };
            let reply = match slot.wait_for(Option::is_some).await {
                Ok(reply) => reply.clone().expect("checked by wait_for"),
                Err(_) => Arc::new(encode_reply(plain(Response::Err(libc::EIO)))),
            };
            if let Some(n) = state.drop_reply_every {
                if state.sequenced_replies.fetch_add(1, Ordering::SeqCst) % n == n - 1 {
                    log!("TEST: request #{seq} done; dropping its reply and the connection");
                    conn.close(2u32.into(), b"test: reply dropped");
                    return;
                }
            }
            reply
        }
    };
    let _ = send.write_all(&reply).await;
    let _ = send.finish();
}

impl State {
    /// Run a sequenced request at most once and return where its reply will
    /// appear. Returns None for a request the client has already acknowledged
    /// the reply to (a stale duplicate, e.g. delayed on an old connection).
    fn exactly_once(self: &Arc<Self>, seq: u64, order: Option<u64>, ack_below: u64, request: Request) -> Option<Slot> {
        let mut cache = self.replies.lock().unwrap();
        if ack_below > cache.watermark {
            cache.watermark = ack_below;
            cache.slots.retain(|&s, _| s >= ack_below);
        }
        if seq < cache.watermark {
            return None;
        }
        if let Some(slot) = cache.slots.get(&seq) {
            log!("request #{seq} is a retry; answering from the reply cache");
            return Some(slot.clone());
        }
        let (tx, rx) = watch::channel(None);
        cache.slots.insert(seq, rx.clone());
        drop(cache);

        // Either way it runs, and its reply is recorded, even if the stream
        // that delivered it dies meanwhile.
        if let Some(order) = order {
            let mut queue = self.ordered.lock().unwrap();
            let due = order <= queue.next;
            queue.waiting.insert(order, (request, tx));
            if due {
                self.ordered_ready.notify_one();
            }
            return Some(rx);
        }
        let worker = self.clone();
        tokio::spawn(async move {
            let reply = tokio::task::spawn_blocking(move || worker.handle(request))
                .await
                .unwrap_or_else(|_| plain(Response::Err(libc::EIO)));
            let _ = tx.send(Some(Arc::new(encode_reply(reply))));
        });
        Some(rx)
    }

    fn handle(&self, request: Request) -> Reply {
        // Before looking at anything: changes from here on are numbered higher.
        let seen = self.watcher.as_ref().map_or(0, |w| w.seen());
        let trace = crate::tracing().then(|| match &request {
            Request::Commit { path, len, base, patch, .. } => format!(
                "Commit {} len={len} base={} patch={}",
                String::from_utf8_lossy(path),
                base.is_some(),
                patch.as_ref().map_or("none".to_string(), |p| format!("{} ranges", p.ranges.len()))
            ),
            other => format!("{other:?}").chars().take(90).collect(),
        });
        // Only changes count as ours, not lookups (a Stat of a file someone
        // else just changed must not make their version look like ours).
        let changes = matches!(
            request,
            Request::SetAttr { .. }
                | Request::Mkdir { .. }
                | Request::Mknod { .. }
                | Request::Symlink { .. }
                | Request::Link { .. }
                | Request::Rename { .. }
                | Request::CreateFile { .. }
                | Request::Commit { .. }
        );
        // What it changes isn't reported back to the client until it's done
        // and recorded as ours.
        let touched = touched_paths(&request);
        let removes: Vec<Vec<u8>> = match &request {
            Request::Unlink { path, .. } | Request::Rmdir { path } => vec![path.clone()],
            Request::Rename { from, flags, .. } if flags & libc::RENAME_EXCHANGE == 0 => vec![from.clone()],
            _ => Vec::new(),
        };
        // A link changes its source too (link count, ctime): the same inode,
        // so it's left as the attributes returned say.
        let linked_from = match &request {
            Request::Link { from, .. } => Some(from.clone()),
            _ => None,
        };
        // A file losing one of its names (unlinked, or replaced by a rename)
        // changes under the others (link count, ctime): those we know of are
        // held back meanwhile and recorded after, as left by us.
        let losing = match &request {
            Request::Unlink { path, .. } => Some(path),
            Request::Rename { to, .. } => Some(to),
            _ => None,
        }
        .and_then(|p| self.resolve(p).ok())
        .and_then(|p| fs::symlink_metadata(p).ok())
        .filter(|m| !m.is_dir() && m.nlink() > 1)
        .map(|m| m.ino());
        let other_names = losing.map(|ino| self.own.names_of(ino)).unwrap_or_default();
        let busy = busy_paths(&request, &touched);
        self.own.begin(&other_names);
        self.own.begin(&busy);
        MADE_WATCHED.set(false);
        let response = match self.dispatch(request) {
            Ok(response) => response,
            Err(e) => Response::Err(e.raw_os_error().unwrap_or(libc::EIO)),
        };
        let watched = MADE_WATCHED.get();
        match &response {
            // (A conflict left the server's file as someone else made it.)
            Response::Attr(a) | Response::Committed { attr: a, conflict: None, .. } if changes && a.ino != 0 => {
                self.own.versions.lock().unwrap().insert(a.ino, a.version());
                // The path the attributes are of: where the item is now.
                if let Some(target) = touched.last() {
                    self.own.left(target, a.version());
                }
                if let Some(from) = &linked_from {
                    self.own.left(from, a.version());
                }
            }
            _ => {}
        }
        // Its new attributes go to the client as its own change: it may not
        // know them all (its names of the file can be apart in its cache).
        let mut left_names = Vec::new();
        if let (Some(ino), false) = (losing, matches!(response, Response::Err(_))) {
            for name in &other_names {
                if let Ok(m) = self.resolve(name).and_then(fs::symlink_metadata) {
                    if m.ino() == ino {
                        let a = attr_of(&m);
                        self.own.versions.lock().unwrap().insert(ino, a.version());
                        self.own.left(name, a.version());
                        if self.watcher.as_ref().is_some_and(|w| w.is_watched(parent_of(name))) {
                            left_names.push(crate::proto::Change::Attrs(name.clone(), a));
                        }
                    }
                }
            }
        }
        self.own.end(&other_names);
        if let (false, Some(w)) = (left_names.is_empty(), &self.watcher) {
            w.tell(left_names);
        }
        if !matches!(response, Response::Err(_)) {
            for p in &removes {
                if self.watcher.as_ref().is_some_and(|w| w.is_watched(parent_of(p))) {
                    self.own.removed(p);
                }
            }
            // Their directories changed too (times, size): as we left them.
            // (Anyone else's change there is reported for what it changed.)
            let mut dirs: Vec<&[u8]> = touched.iter().map(|p| parent_of(p)).collect();
            dirs.dedup();
            for dir in dirs {
                if let Ok(m) = self.resolve(dir).and_then(fs::symlink_metadata) {
                    let a = attr_of(&m);
                    self.own.versions.lock().unwrap().insert(a.ino, a.version());
                    self.own.left(dir, a.version());
                }
            }
        }
        self.own.end(&busy);
        if let Some(t) = trace {
            let outcome = match &response {
                Response::Err(e) => format!("errno {e}"),
                Response::Committed { conflict, unchanged, .. } => format!("committed conflict={} unchanged={unchanged}", conflict.is_some()),
                _ => "ok".into(),
            };
            log!("[trace] {t} -> {outcome}");
        }
        Reply { seen, watched, response }
    }

    fn dispatch(&self, request: Request) -> io::Result<Response> {
        Ok(match request {
            Request::Stat { path } => Response::Attr(attr_of(&fs::symlink_metadata(self.resolve(&path)?)?)),
            Request::ReadDir { path, watch } => {
                let dir = self.resolve(&path)?;
                // Watch first: what changes after the read is then noticed.
                let watched = watch && self.watcher.as_ref().is_some_and(|w| w.watch(&path, &dir));
                let dir_attr = watch.then(|| fs::symlink_metadata(&dir).ok().map(|m| attr_of(&m))).flatten();
                let mut entries = Vec::new();
                for entry in fs::read_dir(dir)? {
                    let entry = entry?;
                    entries.push(DirEntry {
                        name: entry.file_name().into_vec(),
                        kind: kind_of_file_type(entry.file_type()?),
                        attr: entry.metadata().ok().map(|m| attr_of(&m)),
                    });
                }
                Response::Entries { entries, watched, dir: dir_attr }
            }
            Request::ReadLink { path } => {
                Response::Link(fs::read_link(self.resolve(&path)?)?.into_os_string().into_vec())
            }
            Request::FStat { fh } => Response::Attr(attr_of(&self.file(fh)?.metadata()?)),
            Request::Open { path, flags } => {
                let file = open_file(&self.resolve(&path)?, open_flags(flags), 0)?;
                Response::Opened { fh: self.add_file(file) }
            }
            Request::Create { path, mode, flags } => {
                let file = open_file(&self.resolve(&path)?, open_flags(flags) | libc::O_CREAT, mode)?;
                let attr = attr_of(&file.metadata()?);
                Response::Created { fh: self.add_file(file), attr }
            }
            Request::Write { fh, offset, data } => {
                let file = self.file(fh)?;
                let mut done = 0;
                while done < data.len() {
                    match file.write_at(&data[done..], offset + done as u64) {
                        Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                        Ok(n) => done += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                Response::Written(done as u32)
            }
            Request::Fsync { fh, datasync } => {
                let file = self.file(fh)?;
                if datasync {
                    file.sync_data()?
                } else {
                    file.sync_all()?
                }
                Response::Ok
            }
            Request::SetAttr { path, fh, mode, uid, gid, size, atime, mtime } => {
                // When a file handle is given every change goes through it,
                // and `path` may be empty (the file was unlinked).
                let path = self.resolve(&path)?;
                // Prefer the open file when there is one: it still works after
                // the path was unlinked or renamed.
                let file = fh.map(|fh| self.file(fh)).transpose()?;
                if let Some(size) = size {
                    match &file {
                        Some(f) => f.set_len(size)?,
                        None => truncate(&path, size)?,
                    }
                }
                if let Some(mode) = mode {
                    let perms = fs::Permissions::from_mode(mode & 0o7777);
                    match &file {
                        Some(f) => f.set_permissions(perms)?,
                        None => fs::set_permissions(&path, perms)?,
                    }
                }
                if uid.is_some() || gid.is_some() {
                    match &file {
                        Some(f) => std::os::unix::fs::fchown(f, uid, gid)?,
                        None => std::os::unix::fs::lchown(&path, uid, gid)?,
                    }
                }
                if atime.is_some() || mtime.is_some() {
                    set_times(&path, file.as_deref(), atime, mtime)?;
                }
                let meta = match &file {
                    Some(f) => f.metadata()?,
                    None => fs::symlink_metadata(&path)?,
                };
                Response::Attr(attr_of(&meta))
            }
            Request::Mkdir { path, mode } => {
                let rel = path;
                let path = self.resolve_entry(&rel)?;
                fs::DirBuilder::new().mode(mode & 0o7777).create(&path)?;
                // Watch it at once (the client will list it, as it fills
                // it): it's ours and empty, unless someone was quick.
                if let Some(w) = &self.watcher {
                    let watched = w.watch(&rel, &path) && fs::read_dir(&path).is_ok_and(|mut d| d.next().is_none());
                    MADE_WATCHED.set(watched);
                }
                Response::Attr(attr_of(&fs::symlink_metadata(&path)?))
            }
            Request::Mknod { path, mode, rdev } => {
                let path = self.resolve_entry(&path)?;
                let c_path = c_path(&path)?;
                // SAFETY: valid NUL-terminated path.
                if unsafe { libc::mknod(c_path.as_ptr(), mode, rdev as libc::dev_t) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                Response::Attr(attr_of(&fs::symlink_metadata(&path)?))
            }
            Request::Unlink { path, expect } => {
                let path = self.resolve_entry(&path)?;
                if let Some(expect) = expect {
                    let current = attr_of(&fs::symlink_metadata(&path)?).version();
                    if !current.same_content(&expect) && !self.ours(&current) {
                        return Err(io::Error::from_raw_os_error(libc::ESTALE));
                    }
                }
                fs::remove_file(path)?;
                Response::Ok
            }
            Request::Rmdir { path } => {
                fs::remove_dir(self.resolve_entry(&path)?)?;
                Response::Ok
            }
            Request::Rename { from, to, mut flags, to_guard } => {
                match to_guard {
                    Guard::Any => {}
                    Guard::Absent if flags & libc::RENAME_EXCHANGE == 0 => flags |= libc::RENAME_NOREPLACE,
                    Guard::Absent => {}
                    Guard::Version(expect) => match fs::symlink_metadata(self.resolve(&to)?) {
                        Ok(m) if !attr_of(&m).version().same_content(&expect) && !self.ours(&attr_of(&m).version()) => {
                            return Err(io::Error::from_raw_os_error(libc::ESTALE))
                        }
                        _ => {} // as expected, or gone meanwhile: nothing to clobber
                    },
                }
                let (from, to) = (c_path(&self.resolve_entry(&from)?)?, c_path(&self.resolve_entry(&to)?)?);
                // renameat2 supports RENAME_NOREPLACE and RENAME_EXCHANGE.
                // SAFETY: valid NUL-terminated paths.
                let rc = unsafe {
                    libc::renameat2(libc::AT_FDCWD, from.as_ptr(), libc::AT_FDCWD, to.as_ptr(), flags)
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
                let to = Path::new(OsStr::from_bytes(to.as_bytes()));
                Response::Attr(attr_of(&fs::symlink_metadata(to)?))
            }
            Request::Symlink { target, path } => {
                let path = self.resolve_entry(&path)?;
                std::os::unix::fs::symlink(OsStr::from_bytes(&target), &path)?;
                Response::Attr(attr_of(&fs::symlink_metadata(&path)?))
            }
            Request::Link { from, to } => {
                let to = self.resolve_entry(&to)?;
                fs::hard_link(self.resolve_entry(&from)?, &to)?;
                Response::Attr(attr_of(&fs::symlink_metadata(&to)?))
            }
            Request::Read { fh, offset, size } => {
                let file = self.file(fh)?;
                let mut buf = vec![0u8; size.min(proto::MAX_READ) as usize];
                let mut filled = 0;
                while filled < buf.len() {
                    match file.read_at(&mut buf[filled..], offset + filled as u64) {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                buf.truncate(filled);
                Response::Data(buf)
            }
            Request::Release { fh } => {
                self.files.lock().unwrap().remove(&fh);
                Response::Ok
            }
            Request::ReadPath { path, offset, size } => {
                // O_NONBLOCK: opening a FIFO must not wait for a writer.
                let file = open_file(&self.resolve(&path)?, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK, 0)?;
                if !file.metadata()?.is_file() {
                    return Err(io::Error::from_raw_os_error(libc::EINVAL));
                }
                let data = read_full_at(&file, offset, size.min(proto::MAX_READ) as usize)?;
                Response::DataAt { data, version: attr_of(&file.metadata()?).version() }
            }
            Request::CreateFile { path, mode } => {
                let path = self.resolve_entry(&path)?;
                open_file(&path, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, mode)?;
                Response::Attr(attr_of(&fs::symlink_metadata(&path)?))
            }
            Request::Upload { id, offset, data } => {
                let file = open_file(&self.staging.join(id.to_string()), libc::O_WRONLY | libc::O_CREAT, 0o600)?;
                file.write_all_at(&data, offset)?;
                Response::Ok
            }
            Request::Commit { path, id, inline, len, patch, base, mode, mtime, policy } => {
                let staged = id.map(|id| self.staging.join(id.to_string()));
                let path = self.resolve_entry(&path)?;
                let result = match patch {
                    Some(patch) => self.commit_patch(&path, staged.as_deref(), inline.as_deref(), len, &patch, base, mode, mtime),
                    None => self.commit(&path, staged.as_deref(), inline.as_deref(), len, base, mode, mtime, policy),
                };
                if let Some(staged) = staged {
                    let _ = fs::remove_file(staged);
                }
                result?
            }
            Request::Noop => Response::Ok,
            Request::SyncPath { path: Some(path) } => {
                File::open(self.resolve(&path)?)?.sync_all()?;
                Response::Ok
            }
            Request::SyncPath { path: None } => {
                let root = File::open(&self.root)?;
                // SAFETY: syncfs on a descriptor we own.
                if unsafe { libc::syncfs(root.as_raw_fd()) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                Response::Ok
            }
            Request::StatFs => Response::StatFs(statvfs(&self.root)?),
            Request::Shutdown => Response::Ok,
        })
    }

    /// Whether `current` is still the version this session's own last change
    /// left the file at (so nobody else changed it since).
    fn ours(&self, current: &Version) -> bool {
        self.own.versions.lock().unwrap().get(&current.ino).is_some_and(|v| v.same_content(current))
    }

    /// Write a new content for `path` if it is still at version `base`; see
    /// `Request::Commit`.
    #[allow(clippy::too_many_arguments)]
    fn commit(
        &self,
        path: &Path,
        staged: Option<&Path>,
        inline: Option<&[u8]>,
        len: u64,
        base: Option<Version>,
        mode: u32,
        mtime: (i64, u32),
        policy: ConflictPolicy,
    ) -> io::Result<Response> {
        let source = Source::new(staged, inline, len)?;
        let current = match fs::symlink_metadata(path) {
            Ok(m) => Some(m),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let unchanged_since_base = match (&current, base) {
            (Some(m), Some(base)) => attr_of(m).version().same_content(&base) || self.ours(&attr_of(m).version()),
            (None, None) => true,
            _ => false,
        };

        if !unchanged_since_base {
            // A retry of an upload that already happened (say, before a
            // client crash) would look like a conflict; recognise it.
            if let Some(m) = &current {
                if m.is_file() && m.len() == len && source.equals_file(path)? {
                    return Ok(Response::Committed { attr: attr_of(m), conflict: None, unchanged: true });
                }
            }
            match (policy, &current) {
                // Deleted on the server: nothing there to keep, so restore it.
                (_, None) => log!("{}: deleted on the server since the client's edit; recreating it", path.display()),
                (ConflictPolicy::Overwrite, Some(_)) => {
                    log!("{}: changed on the server since the client's edit; overwriting (--on-conflict=overwrite)", path.display())
                }
                (ConflictPolicy::KeepBoth, Some(_)) => {
                    let copy = self.conflict_path(path);
                    let file = open_file(&copy, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, mode & 0o7777)?;
                    source.write_to(&file)?;
                    set_times(&copy, Some(&file), None, Some(SetTime::At(mtime.0, mtime.1)))?;
                    log!("{}: changed on the server since the client's edit; client's version saved as {}", path.display(), copy.display());
                    if crate::tracing() {
                        log!("[trace] conflict: base {:?}, server has {:?}", base, current.as_ref().map(|m| attr_of(m).version()));
                    }
                    let rel = copy.strip_prefix(&self.root).unwrap_or(&copy).as_os_str().as_bytes().to_vec();
                    let attr = attr_of(&fs::symlink_metadata(path)?);
                    return Ok(Response::Committed { attr, conflict: Some(rel), unchanged: false });
                }
            }
        }

        // Write in place (not via rename), so the file keeps its inode, hard
        // links, owner and permissions.
        let file = open_for_upload(path, mode & 0o7777)?;
        source.write_to(&file)?;
        set_times(path, Some(&file), None, Some(SetTime::At(mtime.0, mtime.1)))?;
        Ok(Response::Committed { attr: attr_of(&file.metadata()?), conflict: None, unchanged: false })
    }

    /// Apply changed ranges on top of the file, provided it is exactly the
    /// version they were made against.
    #[allow(clippy::too_many_arguments)]
    fn commit_patch(
        &self,
        path: &Path,
        staged: Option<&Path>,
        inline: Option<&[u8]>,
        len: u64,
        patch: &proto::Patch,
        base: Option<Version>,
        mode: u32,
        mtime: (i64, u32),
    ) -> io::Result<Response> {
        let source = Source::new(staged, inline, len)?;
        let current = fs::symlink_metadata(path).ok();
        let at_base = match (&current, base) {
            // Exactly (ctime included): a patch on top of anything else
            // would mix two versions. A false "no" just costs a whole upload.
            (Some(m), Some(base)) => m.is_file() && attr_of(m).version() == base,
            _ => false,
        };
        let total = patch.ranges.iter().try_fold(0u64, |sum, &(o, l)| o.checked_add(l).and(sum.checked_add(l)));
        if !at_base || total != Some(len) {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        let file = open_for_upload(path, mode & 0o7777)?;
        if let Some(t) = patch.truncate_to {
            file.set_len(t)?;
        }
        source.write_ranges(&file, &patch.ranges)?;
        file.set_len(patch.final_len)?;
        set_times(path, Some(&file), None, Some(SetTime::At(mtime.0, mtime.1)))?;
        Ok(Response::Committed { attr: attr_of(&file.metadata()?), conflict: None, unchanged: false })
    }

    /// A free name for a conflict copy of `path`, next to it.
    fn conflict_path(&self, path: &Path) -> PathBuf {
        let name = path.file_name().map(|n| n.as_bytes().to_vec()).unwrap_or_default();
        let client = self.client_name.lock().unwrap().clone();
        let dir = path.parent().unwrap_or(Path::new("/"));
        (1..)
            .map(|n| dir.join(OsStr::from_bytes(&proto::conflict_name(&name, &client, n))))
            .find(|candidate| matches!(fs::symlink_metadata(candidate), Err(e) if e.kind() == io::ErrorKind::NotFound))
            .expect("some name is free")
    }

    fn add_file(&self, file: File) -> u64 {
        let fh = self.next_fh.fetch_add(1, Ordering::SeqCst);
        self.files.lock().unwrap().insert(fh, Arc::new(file));
        fh
    }

    fn file(&self, fh: u64) -> io::Result<Arc<File>> {
        self.files
            .lock()
            .unwrap()
            .get(&fh)
            .cloned()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))
    }

    /// Join a client-supplied relative path onto the root. The client is the
    /// same user who ran SSH, so this is about sanity, not a security boundary.
    /// Like `resolve`, for changes that name an entry: never the root.
    fn resolve_entry(&self, rel: &[u8]) -> io::Result<PathBuf> {
        if rel.is_empty() {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        self.resolve(rel)
    }

    fn resolve(&self, rel: &[u8]) -> io::Result<PathBuf> {
        let rel = Path::new(OsStr::from_bytes(rel));
        for component in rel.components() {
            match component {
                Component::Normal(_) | Component::CurDir => {}
                _ => return Err(io::Error::from_raw_os_error(libc::EINVAL)),
            }
        }
        Ok(self.root.join(rel))
    }
}

/// The open(2) flags worth passing through. O_CREAT is added by Create, and
/// O_APPEND matters: with it, the kernel appends however stale the client's
/// idea of the file size is.
fn open_flags(flags: i32) -> i32 {
    flags
        & (libc::O_ACCMODE
            | libc::O_APPEND
            | libc::O_TRUNC
            | libc::O_EXCL
            | libc::O_SYNC
            | libc::O_DSYNC
            | libc::O_NOFOLLOW)
}

/// Open a file to write uploaded content into. The client's kernel already
/// allowed the writes when the file was opened, which may have been with a
/// descriptor from creating it read-only (git does this: O_CREAT|O_RDWR with
/// mode 0444). By upload time the mode forbids writing, so the owner
/// briefly adds write permission and puts the original mode back.
fn open_for_upload(path: &Path, create_mode: u32) -> io::Result<File> {
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_NOFOLLOW;
    match open_file(path, flags, create_mode) {
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
            // If even that fails (a read-only or unreadable directory),
            // report the original "permission denied", not its error.
            let Ok(meta) = fs::symlink_metadata(path) else { return Err(e) };
            // SAFETY: geteuid cannot fail.
            if meta.uid() != unsafe { libc::geteuid() } {
                return Err(e);
            }
            let original = meta.permissions();
            fs::set_permissions(path, fs::Permissions::from_mode(original.mode() | 0o200))?;
            let result = open_file(path, flags, create_mode);
            match &result {
                Ok(file) => file.set_permissions(original)?,
                Err(_) => fs::set_permissions(path, original)?,
            }
            result
        }
        other => other,
    }
}

fn c_path(path: &Path) -> io::Result<CString> {
    Ok(CString::new(path.as_os_str().as_bytes())?)
}

fn open_file(path: &Path, flags: i32, mode: u32) -> io::Result<File> {
    let c_path = c_path(path)?;
    // SAFETY: valid NUL-terminated path; on success we own the descriptor.
    let fd = unsafe { libc::open(c_path.as_ptr(), flags | libc::O_CLOEXEC, mode as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn truncate(path: &Path, size: u64) -> io::Result<()> {
    let c_path = c_path(path)?;
    // SAFETY: valid NUL-terminated path.
    if unsafe { libc::truncate(c_path.as_ptr(), size as libc::off_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_times(path: &Path, file: Option<&File>, atime: Option<SetTime>, mtime: Option<SetTime>) -> io::Result<()> {
    fn timespec(t: Option<SetTime>) -> libc::timespec {
        // SAFETY: timespec is plain data; zero is valid.
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        match t {
            None => ts.tv_nsec = libc::UTIME_OMIT,
            Some(SetTime::Now) => ts.tv_nsec = libc::UTIME_NOW,
            Some(SetTime::At(secs, nsecs)) => {
                ts.tv_sec = secs as libc::time_t;
                ts.tv_nsec = nsecs as _;
            }
        }
        ts
    }
    let times = [timespec(atime), timespec(mtime)];
    // SAFETY: valid descriptor or NUL-terminated path, and a 2-element array.
    let rc = match file {
        Some(f) => unsafe { libc::futimens(f.as_raw_fd(), times.as_ptr()) },
        None => {
            let c_path = c_path(path)?;
            unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) }
        }
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The new content of a Commit: inline bytes or a staged upload.
enum Source<'a> {
    Inline(&'a [u8]),
    Staged(File),
}

impl<'a> Source<'a> {
    fn new(staged: Option<&Path>, inline: Option<&'a [u8]>, len: u64) -> io::Result<Self> {
        let source = match (inline, staged) {
            (Some(data), _) => Source::Inline(data),
            (None, Some(path)) => match File::open(path) {
                Ok(file) => Source::Staged(file),
                // A zero-length upload stages nothing.
                Err(e) if e.kind() == io::ErrorKind::NotFound && len == 0 => Source::Inline(&[]),
                Err(e) => return Err(e),
            },
            (None, None) => Source::Inline(&[]),
        };
        let actual = match &source {
            Source::Inline(d) => d.len() as u64,
            Source::Staged(f) => f.metadata()?.len(),
        };
        if actual != len {
            log!("upload incomplete: {actual} of {len} bytes");
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        Ok(source)
    }

    fn write_to(&self, file: &File) -> io::Result<()> {
        match self {
            Source::Inline(data) => file.write_all_at(data, 0)?,
            Source::Staged(src) => {
                let mut offset = 0u64;
                let mut buf = vec![0u8; 1 << 20];
                loop {
                    let n = src.read_at(&mut buf, offset)?;
                    if n == 0 {
                        break;
                    }
                    file.write_all_at(&buf[..n], offset)?;
                    offset += n as u64;
                }
            }
        }
        file.set_len(self.len()?)
    }

    /// Write the data, in order, into `ranges` of `file`.
    fn write_ranges(&self, file: &File, ranges: &[(u64, u64)]) -> io::Result<()> {
        let mut pos = 0u64;
        for &(offset, len) in ranges {
            let mut done = 0u64;
            while done < len {
                let n = (len - done).min(1 << 20) as usize;
                let data = match self {
                    Source::Inline(d) => d[(pos + done) as usize..(pos + done) as usize + n].to_vec(),
                    Source::Staged(f) => read_full_at(f, pos + done, n)?,
                };
                if data.len() != n {
                    return Err(io::Error::from_raw_os_error(libc::EIO));
                }
                file.write_all_at(&data, offset + done)?;
                done += n as u64;
            }
            pos += len;
        }
        Ok(())
    }

    fn len(&self) -> io::Result<u64> {
        Ok(match self {
            Source::Inline(d) => d.len() as u64,
            Source::Staged(f) => f.metadata()?.len(),
        })
    }

    fn equals_file(&self, path: &Path) -> io::Result<bool> {
        let other = File::open(path)?;
        let len = self.len()?;
        let mut offset = 0u64;
        while offset < len {
            let chunk = ((len - offset) as usize).min(1 << 20);
            let theirs = read_full_at(&other, offset, chunk)?;
            let ours = match self {
                Source::Inline(d) => d[offset as usize..offset as usize + chunk].to_vec(),
                Source::Staged(f) => read_full_at(f, offset, chunk)?,
            };
            if theirs != ours {
                return Ok(false);
            }
            offset += chunk as u64;
        }
        Ok(true)
    }
}

fn read_full_at(file: &File, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let mut filled = 0;
    while filled < len {
        match file.read_at(&mut buf[filled..], offset + filled as u64) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

/// Keep conflict-copy names to safe characters.
fn sanitize_name(name: &str) -> String {
    let clean: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    if clean.is_empty() { "client".into() } else { clean }
}

/// The device the export is on (see `ino_of`).
static ROOT_DEV: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

/// A file's number for the client: its inode number if it's on the
/// export's own filesystem; for one on another filesystem mounted inside
/// the export, a number made from its device and inode, with bit 62 set,
/// since inode numbers are only unique within a filesystem (and the client
/// takes equal numbers for one file under several names). Real numbers of
/// 2^62 and up, never seen in practice, go the same way, so the two ranges
/// can't meet. (The client's own numbers, for files not here yet, have bit
/// 63 set.)
fn ino_of(m: &fs::Metadata) -> u64 {
    const FOREIGN: u64 = 1 << 62;
    match ROOT_DEV.get() {
        Some(&dev) if m.dev() != dev || m.ino() >= FOREIGN => {
            // splitmix64 of (dev, ino): spreads them over the 62 bits left.
            let mix = |mut z: u64| {
                z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            };
            FOREIGN | (mix(m.dev() ^ mix(m.ino())) & (FOREIGN - 1))
        }
        _ => m.ino(),
    }
}

pub(crate) fn attr_of(m: &fs::Metadata) -> Attr {
    Attr {
        ino: ino_of(m),
        size: m.size(),
        blocks: m.blocks(),
        atime: (m.atime(), m.atime_nsec() as u32),
        mtime: (m.mtime(), m.mtime_nsec() as u32),
        ctime: (m.ctime(), m.ctime_nsec() as u32),
        kind: kind_of_mode(m.mode()),
        perm: (m.mode() & 0o7777) as u16,
        nlink: m.nlink() as u32,
        uid: m.uid(),
        gid: m.gid(),
        rdev: m.rdev() as u32,
        blksize: m.blksize() as u32,
    }
}

fn kind_of_mode(mode: u32) -> Kind {
    match mode & libc::S_IFMT {
        libc::S_IFDIR => Kind::Dir,
        libc::S_IFLNK => Kind::Symlink,
        libc::S_IFBLK => Kind::BlockDevice,
        libc::S_IFCHR => Kind::CharDevice,
        libc::S_IFIFO => Kind::NamedPipe,
        libc::S_IFSOCK => Kind::Socket,
        _ => Kind::File,
    }
}

fn kind_of_file_type(t: fs::FileType) -> Kind {
    if t.is_dir() {
        Kind::Dir
    } else if t.is_symlink() {
        Kind::Symlink
    } else if t.is_block_device() {
        Kind::BlockDevice
    } else if t.is_char_device() {
        Kind::CharDevice
    } else if t.is_fifo() {
        Kind::NamedPipe
    } else if t.is_socket() {
        Kind::Socket
    } else {
        Kind::File
    }
}

fn statvfs(path: &Path) -> io::Result<StatFs> {
    let c_path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: statvfs fills a zeroed, correctly sized struct.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut s) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(StatFs {
        blocks: s.f_blocks as u64,
        bfree: s.f_bfree as u64,
        bavail: s.f_bavail as u64,
        files: s.f_files as u64,
        ffree: s.f_ffree as u64,
        bsize: s.f_bsize as u32,
        namelen: s.f_namemax as u32,
        frsize: s.f_frsize as u32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn busy(request: Request) -> Vec<String> {
        busy_paths(&request, &touched_paths(&request)).into_iter().map(|p| String::from_utf8(p).unwrap()).collect()
    }

    #[test]
    fn a_request_holds_what_it_changes_and_the_directories_it_changes_in() {
        let v = |s: &str| s.as_bytes().to_vec();
        // The new directory "o5" itself: a request inside it changes its
        // times while it runs.
        assert_eq!(busy(Request::CreateFile { path: v("o5/tmp"), mode: 0o644 }), ["o5", "o5/tmp"]);
        assert_eq!(busy(Request::Mkdir { path: v("o5"), mode: 0o755 }), ["", "o5"]);
        // A link changes its source too.
        assert_eq!(busy(Request::Link { from: v("a/f"), to: v("b/g") }), ["a/f", "b", "b/g"]);
        let rename = Request::Rename { from: v("a/x"), to: v("b/y"), flags: 0, to_guard: Guard::Any };
        assert_eq!(busy(rename), ["a", "a/x", "b", "b/y"]);
        assert!(busy(Request::Stat { path: v("a") }).is_empty());
    }
}
