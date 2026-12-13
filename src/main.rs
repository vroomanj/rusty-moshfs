//! moshfs: mount a remote directory over a roaming-tolerant UDP (QUIC) session.
//!
//! Like mosh, the client uses SSH only to start `moshfs server` on the remote
//! host. The server prints a port, a certificate fingerprint and a secret
//! session token, detaches, and from then on everything goes over QUIC. The
//! session is identified by the token, not by the client's IP address, so the
//! mount survives Wi-Fi/cellular switches, NAT rebinding, suspend/resume, and
//! outages longer than the QUIC idle timeout (the client simply reconnects).

/// Like eprintln!, but a failed write (say, the terminal was closed) is
/// ignored instead of panicking: logging must never take the mount down.
macro_rules! say {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

/// Whether the test-only trace (MOSHFS_TEST_TRACE) is on: read once, as
/// it's checked on every request and lookup.
fn tracing() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("MOSHFS_TEST_TRACE").is_some())
}

mod cache;
mod cached;
mod client;
mod fs;
mod proto;
#[macro_use]
mod server;
mod sync;
mod tls;
mod trust;
mod watch;

use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

/// `moshfs [user@]host:[path] MOUNTPOINT` mounts (in the foreground;
/// Ctrl-C unmounts). `moshfs server` is the other end, started over SSH.
#[derive(Parser)]
#[command(
    name = "moshfs",
    version,
    about,
    override_usage = "moshfs [OPTIONS] <REMOTE> <MOUNTPOINT>\n       moshfs server [OPTIONS]",
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true
)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    #[command(flatten)]
    mount: Option<MountArgs>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server side. Normally started by the client over SSH.
    Server(ServerArgs),
}

#[derive(Args)]
pub struct MountArgs {
    /// Remote directory as [user@]host:[path] (path relative to the remote
    /// home directory), or a local directory when --local is given.
    pub remote: String,
    /// Local directory to mount on.
    pub mountpoint: PathBuf,
    /// SSH command used to start the server (split on whitespace),
    /// e.g. --ssh "ssh -p 2222".
    #[arg(long, default_value = "ssh")]
    pub ssh: String,
    /// Path or name of the moshfs binary on the remote host.
    #[arg(long, default_value = "moshfs")]
    pub remote_command: String,
    /// Mount read-only.
    #[arg(long)]
    pub read_only: bool,
    /// Don't cache: every operation goes to the server and waits for it.
    #[arg(long)]
    pub no_cache: bool,
    /// Where to keep the cache (default: $XDG_CACHE_HOME/moshfs or ~/.cache/moshfs).
    #[arg(long, value_name = "DIR")]
    pub cache_dir: Option<PathBuf>,
    /// Space for cached file contents, e.g. 500M or 4G. Changes not yet
    /// uploaded are kept even beyond this.
    #[arg(long, value_name = "SIZE", default_value = "1G", value_parser = parse_size)]
    pub cache_size: u64,
    /// Files bigger than this bypass the cache. Reads fetch only what they
    /// need either way; this bounds what the first write to a file not yet
    /// fully read downloads first. About a quarter of --cache-size is good.
    #[arg(long, value_name = "SIZE", default_value = "256M", value_parser = parse_size)]
    pub max_cached_file: u64,
    /// What to do when a file changed on the server while you had unsent
    /// changes to it: keep both versions (yours under a conflict name), or
    /// overwrite the server's.
    #[arg(long, value_enum, default_value_t = OnConflict::KeepBoth)]
    pub on_conflict: OnConflict,
    /// How many queued changes may be on their way to the server at once.
    /// More helps on slow links; at most 192.
    #[arg(long, value_name = "N", default_value_t = 128, value_parser = clap::value_parser!(u64).range(1..=192))]
    pub max_inflight: u64,
    /// While connected, trust cached attributes and listings for this long
    /// before checking with the server again.
    #[arg(long, value_name = "SECS", default_value_t = 3.0)]
    pub attr_timeout: f64,
    /// Start the server locally instead of over SSH (for testing).
    #[arg(long)]
    pub local: bool,
    /// Fail a file operation with EIO if it isn't done within this many
    /// seconds (because the connection is down, or the operation is just
    /// slow). Default: wait as long as it takes, like an NFS hard mount.
    /// Queued uploads are never abandoned.
    #[arg(long, value_name = "SECS")]
    pub timeout: Option<u64>,
    /// The server exits after this many seconds with no client connected.
    #[arg(long, value_name = "SECS", default_value_t = 86400)]
    pub server_idle_exit: u64,
    /// Log file for the server, on the server host.
    #[arg(long, value_name = "PATH")]
    pub server_log: Option<String>,
    /// Testing aid: move the client to a fresh UDP socket every SECS seconds,
    /// which looks to the server like the client roamed to a new address.
    #[arg(long, value_name = "SECS")]
    pub rebind_every: Option<u64>,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum OnConflict {
    KeepBoth,
    Overwrite,
}

/// "1G", "500M", "64k" or a plain number of bytes.
fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (digits, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = digits.parse().map_err(|_| format!("not a size: {s}"))?;
    let shift = match unit.to_ascii_uppercase().trim_end_matches(['B', 'I']) {
        "" => 0,
        "K" => 10,
        "M" => 20,
        "G" => 30,
        "T" => 40,
        _ => return Err(format!("unknown unit in {s}; use K, M, G or T")),
    };
    n.checked_mul(1 << shift).ok_or_else(|| format!("too big: {s}"))
}

#[derive(Args)]
pub struct ServerArgs {
    /// Directory to export (relative paths are relative to the current
    /// directory, which is the home directory under SSH).
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Exit after this many seconds with no client connected.
    #[arg(long, value_name = "SECS", default_value_t = 86400)]
    pub idle_exit: u64,
    /// Append log messages to this file (default: discard them).
    #[arg(long, value_name = "PATH")]
    pub log: Option<PathBuf>,
    /// Don't detach from the terminal.
    #[arg(long)]
    pub foreground: bool,
}

fn main() {
    // All TLS goes through OpenSSL; make that the process-wide default too.
    let _ = rustls_openssl::default_provider().install_default();

    let cli = Cli::parse();
    let result = match (cli.cmd, cli.mount) {
        (Some(Cmd::Server(args)), _) => server::run(args),
        (None, Some(args)) => client::mount(args),
        // (clap requires the mount arguments without a subcommand)
        (None, None) => unreachable!("no command"),
    };
    if let Err(e) = result {
        say!("moshfs: {e:#}");
        std::process::exit(1);
    }
}
