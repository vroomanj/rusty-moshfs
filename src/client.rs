//! Client side: start the server over SSH, then keep a QUIC session to it
//! alive for as long as the filesystem is mounted.
//!
//! Every file operation goes through `Rpc::call`, which retries across lost
//! connections. While the network is down, calls wait (or fail with EIO after
//! `--timeout`); when it comes back, a new connection authenticates with the
//! same session token and the waiting calls carry on.

use crate::cache::Cache;
use crate::cached::Cached;
use crate::fs::{IdMap, MoshFs};
use crate::sync::Uploader;
use crate::proto::{self, Call, Hello, HelloOk, Notices, Reply, Request, Response};
use crate::{tls, MountArgs, OnConflict};
use sha2::{Digest, Sha256};
use anyhow::{anyhow, bail, Context, Result};
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::collections::BTreeSet;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{watch, Notify};
use tokio::time::{sleep, timeout, timeout_at, Instant};

/// What the server printed on its "MOSHFS CONNECT" line.
struct ConnectInfo {
    ip: Option<IpAddr>,
    port: u16,
    fingerprint: [u8; 32],
    token: Vec<u8>,
}

pub fn mount(args: MountArgs) -> Result<()> {
    let (host, path) = if args.local {
        ("127.0.0.1".to_string(), args.remote.clone())
    } else {
        split_remote(&args.remote)
    };
    if !args.mountpoint.is_dir() {
        bail!("mount point {} is not a directory", args.mountpoint.display());
    }

    // Catch Ctrl-C from the very start: during startup it must stop the
    // server cleanly (below), not kill us and leave it running. (ssh shares
    // our terminal and gets it too, so an interrupted ssh just fails.)
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let mut signals = runtime.block_on(async { Signals::new() })?;

    let info = start_server(&args, &host, &path)?;

    let rpc = runtime.block_on(async {
        // The address the server sees itself at (from SSH), then the host
        // name as given: behind NAT or a jump host, only the name works.
        let mut addrs: Vec<SocketAddr> = info.ip.map(|ip| SocketAddr::new(ip, info.port)).into_iter().collect();
        let name = host.rsplit_once('@').map_or(host.as_str(), |(_, h)| h);
        if let Ok(resolved) = tokio::net::lookup_host((name, info.port)).await {
            for addr in resolved {
                if !addrs.contains(&addr) {
                    addrs.push(addr);
                }
            }
        }
        if addrs.is_empty() {
            bail!("cannot resolve {name}");
        }
        let mut last_error = None;
        for (i, addr) in addrs.iter().enumerate() {
            let wait = Duration::from_secs(if i + 1 == addrs.len() { 15 } else { 5 });
            match Rpc::connect(*addr, &info, args.timeout.map(Duration::from_secs), wait).await {
                Ok(rpc) => return Ok(rpc),
                Err(e) => last_error = Some(e),
            }
        }
        Err(last_error.expect("at least one address"))
    })?;

    say!(
        "moshfs: {} mounted on {} (UDP {}); Ctrl-C to unmount",
        args.remote,
        args.mountpoint.display(),
        rpc.addr
    );

    if let Some(secs) = args.rebind_every {
        let rpc = rpc.clone();
        runtime.spawn(async move {
            loop {
                sleep(Duration::from_secs(secs.max(1))).await;
                match rpc.rebind() {
                    Ok(local) => say!("moshfs: [test] moved to new local UDP socket {local}"),
                    Err(e) => say!("moshfs: [test] rebind failed: {e}"),
                }
            }
        });
    }

    let cached = if args.no_cache {
        None
    } else {
        let id = cache_id(if args.local { "local" } else { &host }, &rpc.remote_root);
        let dir = args.cache_dir.clone().unwrap_or_else(default_cache_dir).join(id);
        let cache = Arc::new(Cache::open(&dir, args.cache_size)?);
        let policy = match args.on_conflict {
            OnConflict::KeepBoth => proto::ConflictPolicy::KeepBoth,
            OnConflict::Overwrite => proto::ConflictPolicy::Overwrite,
        };
        let up = runtime.block_on(async { Uploader::start(cache.clone(), rpc.clone(), policy, args.max_inflight as usize) });
        // Files still open with changes when an earlier mount ended abruptly:
        // their changes are in the cache but no upload was queued.
        let unsaved = cache.unsaved_changes();
        if !unsaved.is_empty() {
            say!("moshfs: uploading {} file(s) changed before the last mount ended abruptly", unsaved.len());
        }
        for (path, node, object) in unsaved {
            up.enqueue(crate::cache::Op::Store { path, object, node });
        }
        let ttl = Duration::from_secs_f64(args.attr_timeout.max(0.0));
        say!("moshfs: cache in {}", dir.display());
        Some(Cached::new(cache, up, rpc.clone(), ttl, args.max_cached_file))
    };

    // Ctrl-C (or SIGTERM/SIGHUP), by phase. Before the mount is up: stop
    // the server and exit. Mounted: unmount (and upload what's queued).
    // Unmounting: stop waiting for the uploads. Again: exit at once, even if
    // programs still hold files open on the mount (which keeps a lazily
    // unmounted filesystem alive). Queued changes stay on disk either way.
    let (abort_tx, abort_rx) = tokio::sync::watch::channel(false);
    let phase = Arc::new(std::sync::atomic::AtomicU8::new(PHASE_STARTING));
    {
        let (mountpoint, phase, session) = (args.mountpoint.clone(), phase.clone(), rpc.clone());
        runtime.spawn(async move {
            let (mut unmounting, mut aborted) = (false, false);
            loop {
                signals.recv().await;
                match phase.load(std::sync::atomic::Ordering::SeqCst) {
                    PHASE_STARTING => {
                        say!("moshfs: interrupted before the mount was ready; stopping");
                        session.shutdown().await;
                        crate::cache::save_before_exit();
                        std::process::exit(130);
                    }
                    PHASE_MOUNTED if !unmounting => {
                        unmounting = true;
                        say!("moshfs: unmounting {}", mountpoint.display());
                        unmount(&mountpoint).await;
                    }
                    _ if !aborted => {
                        aborted = true;
                        let _ = abort_tx.send(true);
                        say!("moshfs: not waiting for uploads; press Ctrl-C again to exit at once");
                    }
                    _ => {
                        say!("moshfs: exiting now; queued changes stay in the cache for the next mount");
                        crate::cache::save_before_exit();
                        std::process::exit(1);
                    }
                }
            }
        });
    }

    // SAFETY: getuid/getgid cannot fail.
    let (local_uid, local_gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let idmap = IdMap { remote_uid: rpc.remote_ids.uid, remote_gid: rpc.remote_ids.gid, local_uid, local_gid };
    let session = rpc.clone();
    // For telling the kernel what changed on the server; the session it
    // belongs to exists only once mounted.
    let notifier = Arc::new(std::sync::OnceLock::new());
    let fs = MoshFs::new(runtime.handle().clone(), rpc, idmap, args.read_only, cached, abort_rx, phase, notifier.clone());
    let options = [
        fuser::MountOption::FSName(format!("moshfs:{}", args.remote)),
        fuser::MountOption::Subtype("moshfs".into()),
        if args.read_only { fuser::MountOption::RO } else { fuser::MountOption::RW },
        fuser::MountOption::NoDev,
        fuser::MountOption::NoSuid,
        fuser::MountOption::DefaultPermissions,
    ];
    let mounted = fuser::Session::new(fs, &args.mountpoint, &options).and_then(|mut session| {
        let _ = notifier.set(session.notifier());
        session.run()
    });
    if let Err(e) = mounted {
        // Don't leave the server waiting a day for a client that never comes.
        runtime.block_on(session.shutdown());
        return Err(e).context("mount failed");
    }
    Ok(())
}

/// Run `ssh host moshfs server PATH` (or the server binary directly with
/// --local) and read its connect line. The server then detaches, so the
/// command exits and SSH is no longer involved.
fn start_server(args: &MountArgs, host: &str, path: &str) -> Result<ConnectInfo> {
    let mut server_flags = vec!["--idle-exit".to_string(), args.server_idle_exit.to_string()];
    if let Some(log) = &args.server_log {
        server_flags.push("--log".into());
        server_flags.push(log.clone());
    }

    let mut cmd = if args.local {
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.arg("server").args(&server_flags).arg("--").arg(if path.is_empty() { "." } else { path });
        cmd
    } else {
        let mut words = args.ssh.split_whitespace();
        let mut cmd = Command::new(words.next().context("empty --ssh command")?);
        cmd.args(words);
        // The remote side runs this through a shell, so quote everything.
        let path = path.strip_prefix("~/").unwrap_or(path);
        let path = if path.is_empty() || path == "~" { "." } else { path };
        let mut remote = vec![shell_quote(&args.remote_command), "server".into()];
        remote.extend(server_flags.iter().map(|f| shell_quote(f)));
        remote.push("--".into());
        remote.push(shell_quote(path));
        // "--": a host can't be taken for an ssh option.
        cmd.arg("--").arg(host).arg(remote.join(" "));
        cmd
    };
    // stdin and stderr stay on the terminal so SSH can prompt for passwords.
    cmd.stdout(Stdio::piped()).stdin(Stdio::inherit()).stderr(Stdio::inherit());

    let mut child = cmd.spawn().context("cannot start the server command")?;
    let stdout = child.stdout.take().expect("piped stdout");
    let mut info = None;
    for line in BufReader::new(stdout).lines() {
        let line = line?;
        match line.strip_prefix("MOSHFS CONNECT ") {
            Some(rest) if info.is_none() => info = Some(parse_connect(rest)?),
            _ => say!("{line}"),
        }
    }
    let status = child.wait()?;
    info.ok_or_else(|| anyhow!("the server did not start ({status}); is moshfs installed on the remote host?"))
}

/// Identifies one export (host and canonical remote path) for its cache.
fn cache_id(host: &str, remote_root: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(host.as_bytes());
    h.update([0]);
    h.update(remote_root);
    hex::encode(&h.finalize()[..12])
}

fn default_cache_dir() -> std::path::PathBuf {
    match std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        Some(dir) => std::path::PathBuf::from(dir).join("moshfs"),
        None => std::path::PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into())).join(".cache/moshfs"),
    }
}

fn parse_connect(rest: &str) -> Result<ConnectInfo> {
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let [ip, port, fingerprint, token] = fields[..] else {
        bail!("malformed connect line from server");
    };
    Ok(ConnectInfo {
        ip: if ip == "-" { None } else { Some(ip.parse()?) },
        port: port.parse()?,
        fingerprint: hex::decode(fingerprint)?
            .try_into()
            .map_err(|_| anyhow!("bad certificate fingerprint"))?,
        token: hex::decode(token)?,
    })
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

pub use crate::fs::{PHASE_MOUNTED, PHASE_STARTING};

/// SIGINT, SIGTERM and SIGHUP, listened to for the whole run (so none is
/// lost between stages of shutting down).
struct Signals {
    int: tokio::signal::unix::Signal,
    term: tokio::signal::unix::Signal,
    hup: tokio::signal::unix::Signal,
}

impl Signals {
    fn new() -> Result<Self> {
        use tokio::signal::unix::{signal, SignalKind};
        Ok(Signals {
            int: signal(SignalKind::interrupt())?,
            term: signal(SignalKind::terminate())?,
            hup: signal(SignalKind::hangup())?,
        })
    }

    async fn recv(&mut self) {
        tokio::select! {
            _ = self.int.recv() => {}
            _ = self.term.recv() => {}
            _ = self.hup.recv() => {}
        }
    }
}

/// "[user@]host:path", where host may be an IPv6 address in brackets.
/// Returns the host as ssh takes it (brackets removed) and the path.
fn split_remote(spec: &str) -> (String, String) {
    let (user, rest) = match spec.split_once('@') {
        Some((user, rest)) if rest.starts_with('[') => (Some(user), rest),
        _ => (None, spec),
    };
    if let Some(bracketed) = rest.strip_prefix('[') {
        if let Some((addr, after)) = bracketed.split_once(']') {
            let host = match user {
                Some(u) => format!("{u}@{addr}"),
                None => addr.to_string(),
            };
            return (host, after.strip_prefix(':').unwrap_or("").to_string());
        }
    }
    match spec.split_once(':') {
        Some((host, path)) => (host.to_string(), path.to_string()),
        None => (spec.to_string(), String::new()),
    }
}

async fn unmount(mountpoint: &std::path::Path) {
    // Lazy unmount: works even when an operation is stuck waiting for the network.
    for helper in ["fusermount3", "fusermount"] {
        let status = tokio::process::Command::new(helper).arg("-u").arg("-z").arg(mountpoint).status().await;
        if matches!(status, Ok(s) if s.success()) {
            return;
        }
    }
    say!("moshfs: unmount failed; try: fusermount3 -u {}", mountpoint.display());
}

#[derive(Clone, Copy)]
pub struct RemoteIds {
    pub uid: u32,
    pub gid: u32,
}

/// The connection as the reconnect task last published it.
#[derive(Clone, Default)]
struct Link {
    conn: Option<quinn::Connection>,
    /// Which connection this is: counts up from 1.
    id: u64,
    /// The server no longer knows this session (it exited, or was replaced):
    /// reconnecting is pointless until the user mounts again.
    gone: bool,
}

/// Why connecting failed.
enum DialError {
    /// The server answered but refused the session (unknown token or
    /// protocol version): it's not our server any more.
    Rejected,
    Other(anyhow::Error),
}

pub struct Rpc {
    endpoint: quinn::Endpoint,
    pub addr: SocketAddr,
    token: Vec<u8>,
    /// The current connection, published by the reconnect task.
    link: watch::Sender<Link>,
    /// Asks the reconnect task to check the connection and replace it.
    reconnect: Notify,
    timeout: Option<Duration>,
    pub remote_ids: RemoteIds,
    /// The server's canonical path of the export.
    pub remote_root: Vec<u8>,
    seqs: Seqs,
    /// Where change notices go (see `on_notices`).
    notice_sink: Mutex<Option<NoticeSink>>,
    connections: AtomicU64,
    runtime: tokio::runtime::Handle,
    /// Testing aid (MOSHFS_TEST_LATENCY_MS): delay every request by this
    /// much, to see how moshfs behaves on a slow link.
    test_latency: Option<Duration>,
}

/// This machine's host name, for naming conflict copies.
pub fn host_name() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: gethostname writes at most buf.len() bytes.
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
        return "client".into();
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let name = String::from_utf8_lossy(&buf[..end]).into_owned();
    // Short name only: "laptop", not "laptop.example.com".
    name.split('.').next().unwrap_or("client").to_string()
}

/// Sequence numbers for state-changing requests, and which are still
/// awaiting a reply. Everything below the lowest outstanding number has been
/// answered, which is what `Call::ack_below` tells the server.
struct Seqs(std::sync::Mutex<(u64, BTreeSet<u64>)>);

impl Seqs {
    fn new() -> Self {
        Seqs(std::sync::Mutex::new((1, BTreeSet::new())))
    }

    fn begin(&self) -> u64 {
        let mut guard = self.0.lock().unwrap();
        let seq = guard.0;
        guard.0 += 1;
        guard.1.insert(seq);
        seq
    }

    fn end(&self, seq: u64) {
        self.0.lock().unwrap().1.remove(&seq);
    }

    fn ack_below(&self) -> u64 {
        let guard = self.0.lock().unwrap();
        guard.1.first().copied().unwrap_or(guard.0)
    }
}

/// Marks a sequence number finished however `call` returns.
struct Outstanding<'a>(&'a Seqs, u64);

impl Drop for Outstanding<'_> {
    fn drop(&mut self) {
        self.0.end(self.1);
    }
}

enum CallError {
    /// The connection failed; the request can be retried on a new one.
    Transport,
    /// The server sent something we can't understand; retrying won't help.
    Protocol(String),
}

impl Rpc {
    async fn connect(addr: SocketAddr, info: &ConnectInfo, timeout: Option<Duration>, wait: Duration) -> Result<Arc<Rpc>> {
        let socket = UdpSocket::bind(unspecified(&addr))?;
        if let Some(hint) = tls::size_socket_buffers(&socket) {
            say!("moshfs: note: {hint}");
        }
        let runtime = quinn::default_runtime().context("no async runtime")?;
        let mut endpoint = quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)?;
        endpoint.set_default_client_config(tls::client_config(info.fingerprint)?);
        let (conn, ok) = match tokio::time::timeout(wait, dial(&endpoint, addr, &info.token)).await {
            Err(_) => bail!("no answer from {addr} over UDP; is the port open in the firewall?"),
            Ok(Err(DialError::Rejected)) => bail!("the server at {addr} rejected the session"),
            Ok(Err(DialError::Other(e))) => return Err(e),
            Ok(Ok(dialed)) => dialed,
        };
        let rpc = Arc::new(Rpc {
            endpoint,
            addr,
            token: info.token.clone(),
            link: watch::channel(Link { conn: Some(conn), id: 1, gone: false }).0,
            reconnect: Notify::new(),
            timeout,
            remote_ids: RemoteIds { uid: ok.uid, gid: ok.gid },
            remote_root: ok.root,
            seqs: Seqs::new(),
            notice_sink: Mutex::new(None),
            connections: AtomicU64::new(1),
            runtime: tokio::runtime::Handle::current(),
            test_latency: std::env::var("MOSHFS_TEST_LATENCY_MS")
                .ok()
                .and_then(|v| v.parse().ok())
                .map(Duration::from_millis)
                // 0 means none: even a zero sleep waits for the next timer tick (1 ms).
                .filter(|d| !d.is_zero()),
        });
        tokio::spawn(rpc.clone().reconnect_task());
        Ok(rpc)
    }

    /// Send one request and wait for its response, reconnecting and
    /// retrying as needed. A state-changing request keeps one sequence number
    /// across all its attempts, so the server runs it exactly once.
    /// Returns the errno to report to the kernel on failure.
    pub async fn call(&self, request: Request) -> Result<Response, i32> {
        self.call_ordered(request, None).await
    }

    /// Like `call`, also saying which connection answered and how many
    /// notice batches the server had sent when it began (see `proto`).
    pub async fn call_seen(&self, request: Request) -> Result<(Response, Seen), i32> {
        self.call_full(request, None).await
    }

    /// Have change notices from the server passed to `sink`, from every
    /// connection from now on.
    pub fn on_notices(&self, sink: NoticeSink) {
        *self.notice_sink.lock().unwrap() = Some(sink.clone());
        let link = self.link.borrow().clone();
        if let Some(conn) = link.conn {
            self.runtime.spawn(read_notices(conn, link.id, sink));
        }
    }

    /// Like `call`, for a request from the upload queue: the server runs it
    /// only after every request with a lower `order`.
    pub async fn call_ordered(&self, request: Request, order: Option<u64>) -> Result<Response, i32> {
        self.call_full(request, order).await.map(|(response, _)| response)
    }

    /// `call_ordered` and `call_seen` in one.
    pub async fn call_ordered_seen(&self, request: Request, order: Option<u64>) -> Result<(Response, Seen), i32> {
        self.call_full(request, order).await
    }

    async fn call_full(&self, request: Request, order: Option<u64>) -> Result<(Response, Seen), i32> {
        let seq = request.is_mutation().then(|| self.seqs.begin());
        let _outstanding = seq.map(|seq| Outstanding(&self.seqs, seq));
        let mut call = Call { seq, order, ack_below: 0, request };
        // --timeout is for programs waiting on the network. A queued change
        // is background work, and giving up on one would leave a gap in the
        // server's order that every later change waits behind forever.
        let deadline = if order.is_some() { None } else { self.timeout.map(|t| Instant::now() + t) };
        loop {
            let (conn, id) = self.connection(deadline, order.is_some()).await?;
            call.ack_below = self.seqs.ack_below();
            let bytes = proto::to_wire(&call).expect("request exceeds MAX_MESSAGE");
            if std::env::var_os("MOSHFS_TEST_TRACE").is_some() {
                let name = format!("{:?}", call.request);
                let name: String = name.chars().take_while(|c| c.is_alphanumeric()).collect();
                let path = match &call.request {
                    Request::Stat { path } | Request::ReadDir { path, .. } | Request::ReadPath { path, .. } => {
                        String::from_utf8_lossy(path).into_owned()
                    }
                    _ => String::new(),
                };
                say!("moshfs: [trace] {:.3} {name} order={:?} {path}", crate::cache::now_ms() as f64 / 1000.0, call.order);
            }
            if let Some(latency) = self.test_latency {
                sleep(latency).await;
            }
            let attempt = call_once(&conn, &bytes);
            let result = match deadline {
                Some(d) => timeout_at(d, attempt).await.map_err(|_| libc::EIO)?,
                None => attempt.await,
            };
            match result {
                Ok(Reply { response: Response::Err(errno), .. }) => return Err(errno),
                Ok(Reply { response, seen, watched }) => return Ok((response, Seen { conn: id, seq: seen, watched })),
                Err(CallError::Protocol(msg)) => {
                    say!("moshfs: protocol error: {msg}");
                    return Err(libc::EIO);
                }
                Err(CallError::Transport) => {
                    // If the connection is dead, connection() will replace it.
                    // If only this stream failed, pause briefly before retrying.
                    if conn.close_reason().is_none() {
                        sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }

    /// Best effort, for unmount: tell the server to exit now rather than
    /// waiting for its idle timer.
    pub async fn shutdown(&self) {
        let conn = self.link.borrow().conn.clone();
        if let Some(conn) = conn.filter(|c| c.close_reason().is_none()) {
            let call = Call { seq: None, order: None, ack_below: self.seqs.ack_below(), request: Request::Shutdown };
            let bytes = proto::to_wire(&call).expect("request exceeds MAX_MESSAGE");
            let _ = timeout(Duration::from_secs(2), call_once(&conn, &bytes)).await;
            conn.close(0u32.into(), b"unmounted");
        }
        let _ = timeout(Duration::from_secs(1), self.endpoint.wait_idle()).await;
    }

    /// Whether a connection is up right now (as far as QUIC knows: a link
    /// that died silently is only noticed after the idle timeout).
    pub fn connected(&self) -> bool {
        self.link.borrow().conn.as_ref().is_some_and(|c| c.close_reason().is_none())
    }

    /// Move to a fresh local UDP socket (testing aid that mimics roaming).
    pub fn rebind(&self) -> std::io::Result<SocketAddr> {
        let socket = UdpSocket::bind(unspecified(&self.addr))?;
        tls::size_socket_buffers(&socket);
        let local = socket.local_addr()?;
        self.endpoint.rebind(socket)?;
        Ok(local)
    }

    /// The live connection, waiting (within `deadline`) for the reconnect
    /// task to make a new one if needed. If the session is gone, programs
    /// get ENOTCONN at once; queued changes (`ordered`) wait, since they are
    /// kept on disk for the next mount.
    async fn connection(&self, deadline: Option<Instant>, ordered: bool) -> Result<(quinn::Connection, u64), i32> {
        let mut rx = self.link.subscribe();
        loop {
            let link = rx.borrow_and_update().clone();
            if let Some(conn) = link.conn.filter(|c| c.close_reason().is_none()) {
                return Ok((conn, link.id));
            }
            if link.gone && !ordered {
                return Err(libc::ENOTCONN);
            }
            self.reconnect.notify_one();
            let changed = rx.changed();
            let result = match deadline {
                Some(d) => timeout_at(d, changed).await.map_err(|_| libc::EIO)?,
                None => changed.await,
            };
            result.map_err(|_| libc::EIO)?;
        }
    }

    /// Replaces a lost connection. Runs on its own, so the handshake isn't
    /// abandoned when a waiting request gives up, and only one runs at a time.
    async fn reconnect_task(self: Arc<Self>) {
        loop {
            self.reconnect.notified().await;
            let current = self.link.borrow().clone();
            let reason = match &current.conn {
                _ if current.gone => continue,
                Some(conn) => match conn.close_reason() {
                    None => continue, // still fine
                    Some(reason) => reason,
                },
                None => continue,
            };
            if matches!(&reason, quinn::ConnectionError::ApplicationClosed(c) if c.reason.as_ref() == b"server exiting") {
                self.session_gone("the server has exited");
                continue;
            }
            say!("moshfs: connection lost ({reason}); reconnecting...");
            let lost_at = Instant::now();
            let mut backoff = Duration::from_millis(250);
            let mut attempts = 0u32;
            loop {
                attempts += 1;
                match timeout(Duration::from_secs(5), dial(&self.endpoint, self.addr, &self.token)).await {
                    Ok(Ok((conn, _))) => {
                        say!(
                            "moshfs: reconnected after {:.1}s ({attempts} attempt{})",
                            lost_at.elapsed().as_secs_f64(),
                            if attempts == 1 { "" } else { "s" }
                        );
                        let id = self.connections.fetch_add(1, Ordering::SeqCst) + 1;
                        if let Some(sink) = self.notice_sink.lock().unwrap().clone() {
                            tokio::spawn(read_notices(conn.clone(), id, sink));
                        }
                        self.link.send_modify(|l| {
                            l.conn = Some(conn);
                            l.id = id;
                        });
                        break;
                    }
                    Ok(Err(DialError::Rejected)) => {
                        self.session_gone("the server no longer knows this session (it was restarted, or another one now uses its port)");
                        break;
                    }
                    Ok(Err(DialError::Other(e))) if attempts == 1 || attempts % 10 == 0 => {
                        say!("moshfs: still reconnecting ({e:#})")
                    }
                    Err(_) if attempts == 1 || attempts % 10 == 0 => {
                        say!("moshfs: still reconnecting (no answer from {})", self.addr)
                    }
                    _ => {}
                }
                if attempts == 25 {
                    say!(
                        "moshfs: no answer for {:.0}s. If the server has exited (after --server-idle-exit, or a \
                         reboot), unmount and mount again: queued changes are kept and will be uploaded then.",
                        lost_at.elapsed().as_secs_f64()
                    );
                }
                sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(5));
            }
        }
    }

    fn session_gone(&self, why: &str) {
        say!(
            "moshfs: {why}. Unmount and mount again; changes not yet uploaded are kept in \
             the cache and will be uploaded then."
        );
        self.link.send_modify(|l| l.gone = true);
    }
}

async fn dial(endpoint: &quinn::Endpoint, addr: SocketAddr, token: &[u8]) -> Result<(quinn::Connection, HelloOk), DialError> {
    let other = |e: anyhow::Error| DialError::Other(e);
    let conn = match endpoint.connect(addr, "moshfs").map_err(|e| other(e.into()))?.await {
        Ok(conn) => conn,
        // A different server answers there now (ours exited, and something
        // else took the port): our session is gone.
        Err(e) if e.to_string().contains(tls::FINGERPRINT_MISMATCH) => return Err(DialError::Rejected),
        Err(e) => return Err(other(e.into())),
    };
    let hello = Hello { version: proto::PROTOCOL_VERSION, token: token.to_vec(), client_name: host_name() };
    let exchange = async {
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&proto::encode(&hello)).await?;
        send.finish()?;
        proto::decode::<HelloOk>(&recv.read_to_end(4096).await?)
    };
    match exchange.await {
        Ok(ok) => Ok((conn, ok)),
        // The server closes with "unauthorized" for a token or protocol
        // version it doesn't know.
        Err(_) if matches!(conn.close_reason(),
            Some(quinn::ConnectionError::ApplicationClosed(c)) if c.reason.as_ref() == b"unauthorized") =>
        {
            Err(DialError::Rejected)
        }
        Err(e) => Err(other(e)),
    }
}

/// Which connection answered, and how many notice batches the server had
/// made when it began on the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    pub conn: u64,
    pub seq: u64,
    /// A directory the request made is watched.
    pub watched: bool,
}

/// What happens to a connection's change notices.
#[derive(Debug)]
pub enum NoticeEvent {
    /// Notices on connection `conn` begin: changes after batch `seq`.
    Started { conn: u64, seq: u64 },
    Batch { conn: u64, notices: Notices },
    /// No more from this connection; some may have been lost.
    Lost { conn: u64 },
}

pub type NoticeSink = Arc<dyn Fn(NoticeEvent) + Send + Sync>;

async fn read_notices(conn: quinn::Connection, id: u64, sink: NoticeSink) {
    let _ = async {
        let mut recv = conn.accept_uni().await.ok()?;
        let mut started = false;
        loop {
            let mut len = [0u8; 4];
            recv.read_exact(&mut len).await.ok()?;
            let len = u32::from_le_bytes(len) as usize;
            if len > proto::MAX_MESSAGE {
                return None;
            }
            let mut body = vec![0u8; len];
            recv.read_exact(&mut body).await.ok()?;
            let notices: Notices = proto::from_wire(&body).ok()?;
            if !started {
                started = true;
                sink(NoticeEvent::Started { conn: id, seq: notices.seq });
            } else {
                sink(NoticeEvent::Batch { conn: id, notices });
            }
        }
        #[allow(unreachable_code)]
        Some(())
    }
    .await;
    sink(NoticeEvent::Lost { conn: id });
}

async fn call_once(conn: &quinn::Connection, bytes: &[u8]) -> Result<Reply, CallError> {
    let t = |_| CallError::Transport;
    let (mut send, mut recv) = conn.open_bi().await.map_err(t)?;
    send.write_all(bytes).await.map_err(|_| CallError::Transport)?;
    send.finish().map_err(|_| CallError::Transport)?;
    let reply = recv.read_to_end(proto::MAX_MESSAGE).await.map_err(|e| match e {
        quinn::ReadToEndError::TooLong => CallError::Protocol("response too long".into()),
        quinn::ReadToEndError::Read(_) => CallError::Transport,
    })?;
    proto::from_wire(&reply).map_err(|e| CallError::Protocol(e.to_string()))
}

fn unspecified(addr: &SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    }
}

#[cfg(test)]
mod tests {
    use super::split_remote;

    #[test]
    fn remote_specs() {
        let pair = |h: &str, p: &str| (h.to_string(), p.to_string());
        assert_eq!(split_remote("host:dir/x"), pair("host", "dir/x"));
        assert_eq!(split_remote("me@host:"), pair("me@host", ""));
        assert_eq!(split_remote("host"), pair("host", ""));
        assert_eq!(split_remote("[::1]:dir"), pair("::1", "dir"));
        assert_eq!(split_remote("me@[fe80::1%eth0]:/srv"), pair("me@fe80::1%eth0", "/srv"));
        assert_eq!(split_remote("[::1]"), pair("::1", ""));
    }
}
