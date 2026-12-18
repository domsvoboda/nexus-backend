//! Host orchestration: trust anchors, FUSE mount, private control socket and lifetime.
//!
//! Lifecycle (one helper per launch):
//!
//! 1. validate the workspace, create `.dlc-assets`, mount a read-only FUSE filesystem;
//! 2. bind a private control socket inside the backend-provided directory;
//! 3. emit the single ready byte through the caller-supplied hook;
//! 4. accept projection requests, one connection per view;
//! 5. end a view when its stream reaches EOF: first deactivate the FUSE subtree, then
//!    remove the published writable view, and only then close the stream (the controller
//!    half-closes and waits up to a second for peer closure, so cleanup has completed by
//!    the time it sees the close);
//! 6. on parent EOF stop accepting new requests but keep live views until their own
//!    streams close, then unmount and remove what the host created.
//!
//! Every refusal (untrusted root, symlink, size drift, resource cap, ...) is answered with
//! the single fallback byte, which makes the controller copy the content instead.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use fuser::{BackgroundSession, Config, MountOption, Session, SessionACL};

use crate::diag;
use crate::error::{fatal_io, Error, Result};
use crate::fuse_fs::ProjectionFs;
use crate::pin::{self, PinnedFile};
use crate::protocol::{self, Limits, Request};
use crate::roots::AllowedRoots;
use crate::sys;
use crate::view::{self, MountPoint, Workspace};
use crate::watchdog::UnmountWatchdog;

/// Magic of the FUSE superblock (`FUSE_SUPER_MAGIC`).
const FUSE_SUPER_MAGIC: u64 = 0x6573_5546;

/// Upper bound for simultaneously mounted views in one helper.
const MAX_LIVE_VIEWS: usize = 128;
const MAX_PREPARATIONS: usize = 8;
/// Leave time for actual preparation within the SDK's five-second request window.
const MAX_PREPARATION_WAIT: Duration = Duration::from_secs(2);
/// Allow for listener, FUSE, trusted roots, transient opens, and queued connections.
const BASE_FD_HEADROOM: usize = 128;
/// Each published view keeps its control socket and a directory anchor open.
const FDS_PER_VIEW: usize = 2;

/// Callback invoked exactly once, after the FUSE filesystem and the control listener are
/// ready and before the first request is accepted.
///
/// The argument is the TCP port for the loopback transport, and `None` for the Unix socket
/// transport. The launcher integration writes the single ready byte `b'R'` (followed by the
/// two little-endian port bytes in loopback mode) to stdout here.
pub type ReadyHook = Box<dyn FnMut(Option<u16>) -> Result<()> + Send>;

/// Configuration of one helper process.
pub struct Options {
    /// Backend-controlled workspace directory (private, owned by the current user).
    pub workspace: PathBuf,
    /// Path of the control socket to create; must not exist yet.
    pub socket: PathBuf,
    /// Directories the controller may project from.
    pub allowed_dirs: Vec<PathBuf>,
    /// Treat EOF on stdin (the launcher's pipe) as "stop accepting new requests".
    pub parent_eof: bool,
    /// Called once after the filesystem and the listener are ready.
    pub ready: Option<ReadyHook>,
    /// Resource limits for one request.
    pub limits: Limits,
    /// Start the crash-safe unmount watchdog.
    pub watchdog: bool,
    /// When set, use the loopback TCP transport instead of the Unix socket and require this
    /// exact 64 lowercase-hex key before the request bytes are parsed.
    pub loopback_key: Option<[u8; protocol::LOOPBACK_KEY_LEN]>,
}

impl Options {
    /// Create options with the product defaults.
    pub fn new(
        workspace: impl Into<PathBuf>,
        socket: impl Into<PathBuf>,
        allowed_dirs: &[PathBuf],
    ) -> Self {
        Self {
            workspace: workspace.into(),
            socket: socket.into(),
            allowed_dirs: allowed_dirs.to_vec(),
            // The launcher always hands the helper a pipe on stdin whose EOF means the
            // launch is over; this is the documented lifetime channel.
            parent_eof: true,
            ready: None,
            limits: Limits::default(),
            watchdog: true,
            loopback_key: None,
        }
    }
}

/// Summary of one helper session.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// Complete requests received.
    pub requests: u64,
    /// Views that were established successfully.
    pub projected: u64,
    /// Requests answered with the fallback byte.
    pub fallbacks: u64,
    /// Whether the parent lifetime channel reached EOF.
    pub parent_eof_seen: bool,
}

/// Run one helper session until the parent lifetime ends.
pub fn run(options: Options) -> Result<Report> {
    let Options {
        workspace,
        socket,
        allowed_dirs,
        parent_eof,
        mut ready,
        mut limits,
        watchdog,
        loopback_key,
    } = options;

    // SAFETY: called before any thread is started; only affects files created afterwards.
    unsafe { libc::umask(0o077) };
    let (live_views, pinned_cap) = projection_capacity(limits.max_pinned_fds);
    limits.max_pinned_fds = pinned_cap;

    if let Some(key) = &loopback_key {
        if !protocol::is_valid_loopback_key(key) {
            return Err(Error::fatal(
                "the loopback key must be 64 lowercase hex ASCII bytes",
            ));
        }
    }

    // One shared descriptor budget for every pinned payload file of every live view.
    let fd_budget = crate::pin::FdBudget::new(limits.max_pinned_fds);

    let fusermount = resolve_fusermount()?;
    // The launcher runs this helper with a deliberately empty PATH, so fuser must be told
    // where the vetted mount helper is.
    // SAFETY: single-threaded here; the value is read by the FUSE mount helper later.
    unsafe { std::env::set_var(crate::watchdog::FUSERMOUNT_ENV, &fusermount) };

    let workspace = Arc::new(Workspace::open(&workspace)?);
    let mountpoint = MountPoint::prepare(&workspace)?;
    let mountpoint_path = mountpoint.path().to_path_buf();
    let filesystem = ProjectionFs::new();
    let mount = FuseMount::start(filesystem.clone(), mountpoint.path())?;

    // The guard owns the mount from this point on. Every later fallible step (watchdog,
    // control socket, allowed roots, ready hook) tears the mount down through it, so the
    // helper never continues with an unprotected mount.
    let mut cleanup = Cleanup {
        workspace: workspace.clone(),
        mount: Some(mount),
        mountpoint: Some(mountpoint),
        listener: None,
        watchdog: None,
        done: false,
    };

    let outcome = run_session(
        &mut cleanup,
        workspace.clone(),
        filesystem,
        &fusermount,
        &mountpoint_path,
        socket,
        allowed_dirs,
        limits,
        parent_eof,
        watchdog,
        loopback_key,
        fd_budget,
        live_views,
        ready.take(),
    );

    let shutdown = cleanup.shutdown();
    match (outcome, shutdown) {
        (Ok(report), Ok(())) => Ok(report),
        (Ok(report), Err(err)) => {
            diag::note(format!("cleanup was incomplete: {err}"));
            Ok(report)
        }
        (Err(err), _) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_session(
    cleanup: &mut Cleanup,
    workspace: Arc<Workspace>,
    filesystem: ProjectionFs,
    fusermount: &Path,
    mountpoint: &Path,
    socket: PathBuf,
    allowed_dirs: Vec<PathBuf>,
    limits: Limits,
    parent_eof: bool,
    watchdog: bool,
    loopback_key: Option<[u8; protocol::LOOPBACK_KEY_LEN]>,
    fd_budget: Arc<crate::pin::FdBudget>,
    live_views: usize,
    ready: Option<ReadyHook>,
) -> Result<Report> {
    // Fail closed: without the watchdog an abnormal helper death would leave a stale
    // mount behind, which the integration explicitly refuses. The caller can opt out only
    // deliberately (direct tests, or a supervisor that unmounts after the child exits).
    if watchdog {
        let spawned = UnmountWatchdog::spawn(fusermount, mountpoint)
            .map_err(|err| fatal_io("start the crash-safe unmount watchdog", err))?;
        cleanup.watchdog = Some(spawned);
    }
    cleanup.listener = Some(match loopback_key {
        Some(_) => {
            if socket != Path::new("-") {
                diag::debug(format!(
                    "loopback transport selected; the socket path {} is not used",
                    socket.display()
                ));
            }
            PrivateListener::bind_loopback()?
        }
        None => PrivateListener::bind_unix(&socket)?,
    });
    let roots = Arc::new(AllowedRoots::open(&allowed_dirs)?);
    serve(
        cleanup,
        workspace,
        filesystem,
        roots,
        limits,
        parent_eof,
        loopback_key,
        fd_budget,
        live_views,
        ready,
    )
}

/// Convenience wrapper around [`run`] with the product defaults and no ready hook.
pub fn run_simple(
    workspace: &Path,
    socket: &Path,
    allowed_dirs: &[PathBuf],
) -> Result<Report> {
    run(Options::new(workspace, socket, allowed_dirs))
}

fn serve(
    cleanup: &mut Cleanup,
    workspace: Arc<Workspace>,
    filesystem: ProjectionFs,
    roots: Arc<AllowedRoots>,
    limits: Limits,
    parent_eof: bool,
    loopback_key: Option<[u8; protocol::LOOPBACK_KEY_LEN]>,
    fd_budget: Arc<crate::pin::FdBudget>,
    live_views: usize,
    mut ready: Option<ReadyHook>,
) -> Result<Report> {
    let activity = Arc::new(Activity::new(live_views));
    let ctx = Arc::new(Ctx {
        workspace,
        filesystem,
        roots,
        limits,
        activity: activity.clone(),
        loopback_key,
        fd_budget,
        requests: AtomicU64::new(0),
        projected: AtomicU64::new(0),
        fallbacks: AtomicU64::new(0),
    });

    let ready_port = cleanup
        .listener
        .as_ref()
        .expect("listener is present")
        .ready_port();
    if let Some(hook) = ready.as_mut() {
        hook(ready_port)?;
    }

    let listener = cleanup.listener.as_ref().expect("listener is present");
    let listener_fd = listener.as_raw_fd();
    let mut accepting = true;
    let mut parent_eof_seen = false;

    while accepting {
        let mut fds = [
            libc::pollfd {
                fd: listener_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: libc::STDIN_FILENO,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let nfds: libc::nfds_t = if parent_eof { 2 } else { 1 };
        // SAFETY: `fds` has at least `nfds` initialised entries.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), nfds, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(fatal_io("wait for projection control traffic", err));
        }

        if fds[0].revents != 0 {
            while let Some(stream) = listener.accept_checked()? {
                accept_connection(&ctx, stream);
            }
        }

        if parent_eof && fds[1].revents != 0 {
            let mut buffer = [0u8; 64];
            // SAFETY: read from fd 0 into a valid buffer.
            let read = unsafe {
                libc::read(
                    libc::STDIN_FILENO,
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            };
            if read == 0 {
                diag::debug("parent lifetime channel reached EOF; no new requests accepted");
                accepting = false;
                parent_eof_seen = true;
            } else if read < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EINTR)
                    && err.raw_os_error() != Some(libc::EAGAIN)
                {
                    accepting = false;
                    parent_eof_seen = true;
                }
            }
        }
    }

    // Live views may continue while the parent is gone; the controller may still be
    // reading them. Wait until every accepted view and every in-flight handshake ends.
    while activity.busy() {
        activity.wait_change(Duration::from_millis(100));
    }

    Ok(Report {
        requests: ctx.requests.load(Ordering::Relaxed),
        projected: ctx.projected.load(Ordering::Relaxed),
        fallbacks: ctx.fallbacks.load(Ordering::Relaxed),
        parent_eof_seen,
    })
}

struct Ctx {
    workspace: Arc<Workspace>,
    filesystem: ProjectionFs,
    roots: Arc<AllowedRoots>,
    limits: Limits,
    activity: Arc<Activity>,
    loopback_key: Option<[u8; protocol::LOOPBACK_KEY_LEN]>,
    fd_budget: Arc<crate::pin::FdBudget>,
    requests: AtomicU64,
    projected: AtomicU64,
    fallbacks: AtomicU64,
}

fn accept_connection(ctx: &Arc<Ctx>, stream: ControlStream) {
    if !ctx.activity.try_begin_connection() {
        diag::note("refusing projection: too many control connections");
        let mut stream = stream;
        let _ = protocol_reply(&mut stream, false);
        return;
    }
    // The slot is moved into the worker closure: it ends the connection exactly once, both
    // when the worker finishes and when `spawn` fails and drops the closure on this thread.
    let slot = ConnectionSlot {
        activity: Arc::clone(&ctx.activity),
    };
    let ctx = ctx.clone();
    let spawned = std::thread::Builder::new()
        .name("dlc-view-connection".to_string())
        .spawn(move || {
            let _slot = slot;
            match handle_connection(stream, &ctx) {
                Ok(()) => {}
                Err(err) => diag::note(format!("projection session ended with an error: {err}")),
            }
        });
    if let Err(err) = spawned {
        diag::note(format!(
            "refusing projection: worker thread could not be started: {err}"
        ));
    }
}

/// RAII connection counter: ends the connection exactly once, whatever happens.
struct ConnectionSlot {
    activity: Arc<Activity>,
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.activity.end_connection();
    }
}

fn handle_connection(mut stream: ControlStream, ctx: &Ctx) -> Result<()> {
    set_read_timeout(stream.as_raw_fd(), Some(ctx.limits.handshake_timeout))?;
    let started = Instant::now();
    let deadline = started + ctx.limits.handshake_timeout;

    // Loopback transport: the key is consumed before any request byte reaches the parser.
    // A mismatch closes the connection without a reply, so it cannot be used as an oracle
    // beyond the constant-time comparison itself.
    if let Some(expected) = &ctx.loopback_key {
        if let Err(err) = protocol::read_loopback_key(&mut stream, expected, deadline) {
            diag::note(format!(
                "loopback control session rejected before the request: {err}"
            ));
            // Answer with the ordinary fallback byte so a controller with a stale key
            // degrades to a copy instead of hanging; nothing was parsed or published.
            let _ = protocol_reply(&mut stream, false);
            return Ok(());
        }
    }

    // Queue before parsing the potentially large request, but only after authentication.
    // The slot is released on any fallback or immediately after a view is published.
    let preparation_deadline = started + ctx.limits.handshake_timeout.min(MAX_PREPARATION_WAIT);
    let Some(preparation) = ctx.activity.begin_preparation(preparation_deadline) else {
        diag::note("refusing projection: timed out waiting for a preparation slot");
        let _ = protocol_reply(&mut stream, false);
        ctx.fallbacks.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    };
    let request = match protocol::read_request(&mut stream, &ctx.limits, deadline) {
        Ok(request) => request,
        Err(err) => {
            diag::note(format!("projection request refused: {err}"));
            let _ = protocol_reply(&mut stream, false);
            ctx.fallbacks.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
    };
    ctx.requests.fetch_add(1, Ordering::Relaxed);
    diag::debug(format!(
        "accepted request: rows={} nonce={}",
        request.rows.len(),
        request.nonce
    ));

    if !ctx.activity.try_begin_view() {
        diag::note("refusing projection: the live view limit has been reached");
        let _ = protocol_reply(&mut stream, false);
        ctx.fallbacks.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    let view_slot = ViewSlot {
        activity: &ctx.activity,
    };

    let pinned = match pin_request(&ctx.roots, &request, ctx.limits.max_pinned_fds, &ctx.fd_budget) {
        Ok(pinned) => pinned,
        Err(err) => {
            diag::note(format!("projection refused before mounting: {err}"));
            let _ = protocol_reply(&mut stream, false);
            ctx.fallbacks.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
    };

    let Some(nodes) = ctx.filesystem.add_view(&request.nonce, &pinned) else {
        diag::note("refusing projection: the nonce is already reserved by a live view");
        let _ = protocol_reply(&mut stream, false);
        ctx.fallbacks.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    };
    let published = match view::publish(&ctx.workspace, &request.nonce, &pinned) {
        Ok(published) => published,
        Err(err) => {
            ctx.filesystem.remove_view(&nodes);
            diag::note(format!("projection view could not be published: {err}"));
            let _ = protocol_reply(&mut stream, false);
            ctx.fallbacks.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
    };

    if let Err(err) = protocol_reply(&mut stream, true) {
        ctx.filesystem.remove_view(&nodes);
        let _ = published.remove(&ctx.workspace);
        return Err(err);
    }
    ctx.projected.fetch_add(1, Ordering::Relaxed);
    drop(preparation);
    // From here on the stream is a lifetime channel only: no further request is read.
    let _ = set_read_timeout(stream.as_raw_fd(), None);

    wait_for_view_end(&mut stream);

    // Ordering required by the controller: deactivate the FUSE nodes, remove the published
    // view, and only then let the peer observe the stream closing.
    ctx.filesystem.remove_view(&nodes);
    if let Err(err) = published.remove(&ctx.workspace) {
        diag::note(format!(
            "published view {} could not be removed: {err}",
            published.path.display()
        ));
    }
    drop(published);
    drop(pinned);
    drop(view_slot);
    drop(stream);
    diag::debug(format!(
        "projection view ended; {} pinned descriptors remain budgeted",
        ctx.fd_budget.in_use()
    ));
    Ok(())
}

/// Block until the controller closes its side of the lifetime channel.
fn wait_for_view_end(stream: &mut ControlStream) {
    let mut buffer = [0u8; 64];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => return,
            Ok(_) => continue,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        }
    }
}

fn pin_request(
    roots: &AllowedRoots,
    request: &Request,
    max_fds: usize,
    fd_budget: &Arc<crate::pin::FdBudget>,
) -> Result<Vec<(String, Arc<PinnedFile>)>> {
    let root = roots.resolve(&request.root)?;
    diag::debug(format!("source root resolved: {}", root.describe()));
    let unique: HashSet<&str> = request.rows.iter().map(|row| row.src.as_str()).collect();
    if unique.len() > max_fds {
        return Err(Error::fallback(format!(
            "request pins {} files, above the host cap of {max_fds}",
            unique.len()
        )));
    }

    let mut cache: HashMap<&str, Arc<PinnedFile>> = HashMap::with_capacity(unique.len());
    let mut assets: Vec<(String, Arc<PinnedFile>)> = Vec::with_capacity(request.rows.len());
    for row in &request.rows {
        let pinned = match cache.get(row.src.as_str()) {
            Some(existing) => {
                if existing.size != row.expected_size {
                    return Err(Error::fallback(format!(
                        "source `{}` is declared with conflicting sizes",
                        row.src
                    )));
                }
                existing.clone()
            }
            None => {
                let pinned = Arc::new(pin::pin_source(
                    root.fd.as_raw_fd(),
                    &row.src,
                    row.expected_size,
                    fd_budget,
                )?);
                cache.insert(row.src.as_str(), pinned.clone());
                pinned
            }
        };
        assets.push((row.dst.clone(), pinned));
    }
    Ok(assets)
}

fn protocol_reply(stream: &mut ControlStream, ok: bool) -> Result<()> {
    use std::io::Write;

    let bytes = protocol::reply_bytes(ok);
    match stream.write_all(&bytes) {
        Ok(()) => Ok(()),
        Err(err) => Err(Error::fallback(format!(
            "control socket reply could not be delivered: {err}"
        ))),
    }
}

fn set_read_timeout(fd: RawFd, timeout: Option<Duration>) -> Result<()> {
    let tv = match timeout {
        Some(value) => libc::timeval {
            tv_sec: value.as_secs().min(i64::MAX as u64) as libc::time_t,
            tv_usec: value.subsec_micros() as libc::suseconds_t,
        },
        None => libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
    };
    // SAFETY: `tv` is a valid timeval for the given socket.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(fatal_io("configure control socket timeout", io::Error::last_os_error()))
    }
}

fn peer_uid(fd: RawFd) -> io::Result<u32> {
    let mut cred = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` is a valid output buffer of the declared size.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            cred.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `getsockopt` succeeded and initialised the structure.
    Ok(unsafe { cred.assume_init() }.uid)
}

fn raise_nofile_limit(want: usize) {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid output buffer.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return;
    }
    let target = (want as u64).min(limit.rlim_max).max(limit.rlim_cur);
    if target <= limit.rlim_cur {
        return;
    }
    let mut raised = limit;
    raised.rlim_cur = target;
    // SAFETY: raising the soft limit up to the hard limit is always permitted.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } != 0 {
        diag::debug("the process file descriptor limit could not be raised");
    }
}

fn projection_capacity(configured: usize) -> (usize, usize) {
    raise_nofile_limit(configured.saturating_add(BASE_FD_HEADROOM + FDS_PER_VIEW * MAX_LIVE_VIEWS));
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid output buffer.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return (MAX_PREPARATIONS, configured);
    }
    capacity_for_nofile(limit.rlim_cur as usize, configured)
}

fn capacity_for_nofile(nofile: usize, configured: usize) -> (usize, usize) {
    let available = nofile.saturating_sub(BASE_FD_HEADROOM);
    // On constrained hosts, leave at least half the available descriptors for
    // payload rather than spending the whole budget on view management.
    let live_views = (available / (2 * FDS_PER_VIEW)).clamp(1, MAX_LIVE_VIEWS);
    let pinned_cap = configured
        .min(available.saturating_sub(FDS_PER_VIEW * live_views))
        .max(1);
    (live_views, pinned_cap)
}

fn resolve_fusermount() -> Result<PathBuf> {
    if let Some(value) = std::env::var_os(crate::watchdog::FUSERMOUNT_ENV) {
        let path = PathBuf::from(value);
        return validate_fusermount(path);
    }
    for candidate in [
        "/usr/bin/fusermount3",
        "/bin/fusermount3",
        "/usr/bin/fusermount",
        "/bin/fusermount",
    ] {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Ok(path);
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            for name in ["fusermount3", "fusermount"] {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    }
    Err(Error::fatal(
        "fusermount3 was not found; the launcher must pass a vetted absolute path in FUSERMOUNT_PATH",
    ))
}

fn validate_fusermount(path: PathBuf) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(Error::fatal(format!(
            "FUSERMOUNT_PATH must be absolute, got {}",
            path.display()
        )));
    }
    let text = path
        .to_str()
        .ok_or_else(|| Error::fatal("FUSERMOUNT_PATH is not valid UTF-8"))?;
    let c_path = CString::new(text).map_err(|_| Error::fatal("FUSERMOUNT_PATH contains NUL"))?;
    // SAFETY: valid C string.
    if unsafe { libc::access(c_path.as_ptr(), libc::X_OK) } != 0 {
        return Err(Error::fatal(format!(
            "FUSERMOUNT_PATH is not an executable file: {}",
            path.display()
        )));
    }
    let metadata = std::fs::metadata(&path)
        .map_err(|err| fatal_io("stat FUSERMOUNT_PATH", err))?;
    if !metadata.is_file() {
        return Err(Error::fatal(format!(
            "FUSERMOUNT_PATH is not a regular file: {}",
            path.display()
        )));
    }
    Ok(path)
}

/// Separate accounting for temporary work and the lifetime of published views.
struct Activity {
    max_live_views: usize,
    state: Mutex<Counts>,
    changed: Condvar,
    preparation_available: Condvar,
}

#[derive(Default, Clone, Copy)]
struct Counts {
    connections: usize,
    views: usize,
    preparations: usize,
}

impl Activity {
    fn new(max_live_views: usize) -> Self {
        Self {
            max_live_views,
            state: Mutex::new(Counts::default()),
            changed: Condvar::new(),
            preparation_available: Condvar::new(),
        }
    }

    fn try_begin_connection(&self) -> bool {
        let mut state = self.state.lock().expect("activity lock");
        // Allow a bounded amount of extra traffic even if all live slots are occupied.
        if state.connections >= self.max_live_views + MAX_PREPARATIONS {
            return false;
        }
        state.connections += 1;
        drop(state);
        self.changed.notify_all();
        true
    }

    fn end_connection(&self) {
        let mut state = self.state.lock().expect("activity lock");
        state.connections = state.connections.saturating_sub(1);
        drop(state);
        self.changed.notify_all();
    }

    fn try_begin_view(&self) -> bool {
        let mut state = self.state.lock().expect("activity lock");
        if state.views >= self.max_live_views {
            return false;
        }
        state.views += 1;
        drop(state);
        self.changed.notify_all();
        true
    }

    fn end_view(&self) {
        let mut state = self.state.lock().expect("activity lock");
        state.views = state.views.saturating_sub(1);
        drop(state);
        self.changed.notify_all();
    }

    fn begin_preparation(&self, deadline: Instant) -> Option<PreparationSlot<'_>> {
        let mut state = self.state.lock().expect("activity lock");
        loop {
            let remaining = deadline.checked_duration_since(Instant::now())?;
            if state.preparations < MAX_PREPARATIONS {
                state.preparations += 1;
                return Some(PreparationSlot(self));
            }
            (state, _) = self
                .preparation_available
                .wait_timeout(state, remaining)
                .expect("activity wait");
        }
    }

    fn busy(&self) -> bool {
        let state = self.state.lock().expect("activity lock");
        state.connections != 0 || state.views != 0
    }

    fn wait_change(&self, timeout: Duration) {
        let state = self.state.lock().expect("activity lock");
        let _ = self
            .changed
            .wait_timeout(state, timeout)
            .expect("activity wait");
    }
}

struct PreparationSlot<'a>(&'a Activity);

impl Drop for PreparationSlot<'_> {
    fn drop(&mut self) {
        self.0.state.lock().expect("activity lock").preparations -= 1;
        self.0.preparation_available.notify_one();
    }
}

/// RAII view count (decrements even when the request path bails out).
struct ViewSlot<'a> {
    activity: &'a Activity,
}

impl Drop for ViewSlot<'_> {
    fn drop(&mut self) {
        self.activity.end_view();
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::*;

    #[test]
    fn descriptor_headroom_scales_without_raising_the_payload_budget() {
        assert_eq!(capacity_for_nofile(4480, 4096), (128, 4096));
        assert_eq!(capacity_for_nofile(1024, 4096), (128, 640));
        assert_eq!(capacity_for_nofile(256, 4096), (32, 64));
        assert_eq!(capacity_for_nofile(64, 4096), (1, 1));
        assert_eq!(capacity_for_nofile(4480, 12), (128, 12));
    }

    #[test]
    fn preparations_reuse_slots_while_128_views_stay_live() {
        let activity = Activity::new(MAX_LIVE_VIEWS);
        let mut views = Vec::new();
        for _ in 0..128 {
            assert!(activity.try_begin_connection());
            let preparation = activity.begin_preparation(Instant::now() + Duration::from_secs(1)).unwrap();
            assert!(activity.try_begin_view());
            views.push(ViewSlot { activity: &activity });
            drop(preparation);
        }
        assert!(!activity.try_begin_view());
        for _ in 0..8 {
            assert!(activity.try_begin_connection());
        }
        assert!(!activity.try_begin_connection());
        views.pop();
        activity.end_connection();
        assert!(activity.try_begin_connection());
        assert!(activity.try_begin_view());
    }

    #[test]
    fn ninth_preparation_waits_and_can_time_out() {
        let activity = Activity::new(MAX_LIVE_VIEWS);
        let mut slots: Vec<_> = (0..8)
            .map(|_| activity.begin_preparation(Instant::now() + Duration::from_secs(1)).unwrap())
            .collect();
        assert!(activity.begin_preparation(Instant::now() + Duration::from_millis(10)).is_none());
        std::thread::scope(|scope| {
            let (send, receive) = std::sync::mpsc::channel();
            let activity = &activity;
            scope.spawn(move || {
                let slot = activity.begin_preparation(Instant::now() + Duration::from_secs(2));
                send.send(slot.is_some()).unwrap();
            });
            assert!(matches!(receive.recv_timeout(Duration::from_millis(20)), Err(std::sync::mpsc::RecvTimeoutError::Timeout)));
            slots.pop();
            assert!(receive.recv_timeout(Duration::from_secs(1)).unwrap());
        });
    }
}

/// Rate-limited diagnostic for descriptor pressure; the helper keeps running.
fn note_fd_pressure() {
    use std::sync::atomic::AtomicU64;
    static LAST_NOTE_MS: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0);
    let previous = LAST_NOTE_MS.load(Ordering::Relaxed);
    if now.saturating_sub(previous) >= 1000
        && LAST_NOTE_MS
            .compare_exchange(previous, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        diag::note("file descriptors are momentarily exhausted; retrying the control accept");
    }
}

/// One accepted control connection, independent of the transport.
///
/// Both variants implement `Read`/`Write` and expose the raw descriptor, so the request
/// parser, the reply, the lifetime wait and the whole cleanup path are shared instead of
/// being duplicated per transport.
enum ControlStream {
    Unix(UnixStream),
    Loopback(TcpStream),
}

impl ControlStream {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            Self::Unix(stream) => stream.as_raw_fd(),
            Self::Loopback(stream) => stream.as_raw_fd(),
        }
    }
}

impl Read for ControlStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.read(buf),
            Self::Loopback(stream) => stream.read(buf),
        }
    }
}

impl std::io::Write for ControlStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.write(buf),
            Self::Loopback(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Unix(stream) => stream.flush(),
            Self::Loopback(stream) => stream.flush(),
        }
    }
}

/// Private control listener.
///
/// The Unix socket is the native transport used by the existing tests. The loopback TCP
/// transport exists because the released Wine runtimes reject
/// `WSASocketW(AF_UNIX)` from PE code with `WSAEAFNOSUPPORT`; it binds `127.0.0.1:0` only
/// and requires the 64-byte key before the request, so no unauthenticated request reaches
/// the parser.
struct PrivateListener {
    kind: ListenerKind,
    euid: u32,
}

enum ListenerKind {
    Unix {
        listener: UnixListener,
        path: PathBuf,
        dev: u64,
        ino: u64,
    },
    Loopback {
        listener: TcpListener,
        port: u16,
    },
}

impl PrivateListener {
    fn bind_loopback() -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|err| fatal_io("bind the loopback projection listener", err))?;
        let port = listener
            .local_addr()
            .map_err(|err| fatal_io("read the loopback projection port", err))?
            .port();
        if port == 0 {
            return Err(Error::fatal(
                "the loopback projection listener reported no port",
            ));
        }
        listener
            .set_nonblocking(true)
            .map_err(|err| fatal_io("configure the loopback projection listener", err))?;
        // SAFETY: `geteuid` is always safe.
        let euid = unsafe { libc::geteuid() };
        Ok(Self {
            kind: ListenerKind::Loopback { listener, port },
            euid,
        })
    }

    fn bind_unix(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            return Err(Error::fatal("control socket path is not absolute"));
        }
        let parent = path
            .parent()
            .ok_or_else(|| Error::fatal("control socket has no parent directory"))?;
        let parent_meta = std::fs::metadata(parent)
            .map_err(|err| fatal_io("stat control socket directory", err))?;
        if !parent_meta.is_dir() {
            return Err(Error::fatal("control socket parent is not a directory"));
        }
        // SAFETY: `geteuid` is always safe.
        let euid = unsafe { libc::geteuid() };
        if parent_meta.uid() != euid {
            return Err(Error::fatal(
                "control socket directory is not owned by the current user",
            ));
        }
        if parent_meta.mode() & 0o022 != 0 {
            return Err(Error::fatal(
                "control socket directory is writable by another user or group",
            ));
        }
        if path.symlink_metadata().is_ok() {
            return Err(Error::fatal(format!(
                "control socket path already exists: {}",
                path.display()
            )));
        }
        let listener = UnixListener::bind(path)
            .map_err(|err| fatal_io(format!("bind control socket {}", path.display()), err))?;
        // The umask already restricts the socket; set the mode explicitly as well.
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = metadata.permissions();
            permissions.set_mode(0o600);
            let _ = std::fs::set_permissions(path, permissions);
        }
        let metadata = std::fs::symlink_metadata(path)
            .map_err(|err| fatal_io("stat control socket", err))?;
        if !sys::mode_is_sock(metadata.mode()) {
            return Err(Error::fatal("control socket was not created as a socket"));
        }
        let (dev, ino) = (metadata.dev(), metadata.ino());
        listener
            .set_nonblocking(true)
            .map_err(|err| fatal_io("configure control socket", err))?;
        Ok(Self {
            kind: ListenerKind::Unix {
                listener,
                path: path.to_path_buf(),
                dev,
                ino,
            },
            euid,
        })
    }

    fn as_raw_fd(&self) -> RawFd {
        match &self.kind {
            ListenerKind::Unix { listener, .. } => listener.as_raw_fd(),
            ListenerKind::Loopback { listener, .. } => listener.as_raw_fd(),
        }
    }

    /// TCP port for the ready hook; `None` for the Unix socket transport.
    fn ready_port(&self) -> Option<u16> {
        match &self.kind {
            ListenerKind::Unix { .. } => None,
            ListenerKind::Loopback { port, .. } => Some(*port),
        }
    }

    /// Accept one connection, enforcing the transport's authentication rule.
    fn accept_checked(&self) -> Result<Option<ControlStream>> {
        match &self.kind {
            ListenerKind::Unix { listener, .. } => match listener.accept() {
                Ok((stream, _address)) => {
                    let uid = match peer_uid(stream.as_raw_fd()) {
                        Ok(uid) => uid,
                        Err(err) => {
                            diag::note(format!(
                                "control connection credentials unavailable: {err}"
                            ));
                            return Ok(None);
                        }
                    };
                    if uid != self.euid {
                        diag::note("control connection from another user was rejected");
                        return Ok(None);
                    }
                    if let Err(err) = stream.set_nonblocking(false) {
                        diag::note(format!(
                            "control connection could not be configured: {err}"
                        ));
                        return Ok(None);
                    }
                    Ok(Some(ControlStream::Unix(stream)))
                }
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::Interrupted =>
                {
                    Ok(None)
                }
                Err(err) if err.raw_os_error() == Some(libc::EMFILE)
                    || err.raw_os_error() == Some(libc::ENFILE) =>
                {
                    // The file table is momentarily exhausted (a large pin or another
                    // process); keep every live view alive and retry later instead of
                    // taking the whole helper down.
                    note_fd_pressure();
                    std::thread::sleep(Duration::from_millis(200));
                    Ok(None)
                }
                Err(err) => Err(fatal_io("accept control connection", err)),
            },
            ListenerKind::Loopback { listener, .. } => match listener.accept() {
                Ok((stream, address)) => {
                    if !address.ip().is_loopback() {
                        diag::note("non-loopback control connection was rejected");
                        return Ok(None);
                    }
                    if let Err(err) = stream.set_nodelay(true) {
                        diag::debug(format!("loopback control connection nodelay: {err}"));
                    }
                    if let Err(err) = stream.set_nonblocking(false) {
                        diag::note(format!(
                            "control connection could not be configured: {err}"
                        ));
                        return Ok(None);
                    }
                    Ok(Some(ControlStream::Loopback(stream)))
                }
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::Interrupted =>
                {
                    Ok(None)
                }
                Err(err) if err.raw_os_error() == Some(libc::EMFILE)
                    || err.raw_os_error() == Some(libc::ENFILE) =>
                {
                    note_fd_pressure();
                    std::thread::sleep(Duration::from_millis(200));
                    Ok(None)
                }
                Err(err) => Err(fatal_io("accept loopback control connection", err)),
            },
        }
    }

    fn remove(&mut self) -> Result<()> {
        let ListenerKind::Unix {
            path, dev, ino, ..
        } = &self.kind
        else {
            // A loopback socket has no filesystem artifact.
            return Ok(());
        };
        let metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(fatal_io("stat control socket before removal", err)),
        };
        if (metadata.dev(), metadata.ino()) != (*dev, *ino) {
            diag::note("control socket was replaced; leaving it alone");
            return Ok(());
        }
        std::fs::remove_file(path).map_err(|err| fatal_io("remove control socket", err))
    }
}

struct FuseMount {
    session: Option<BackgroundSession>,
    mountpoint: PathBuf,
}

impl FuseMount {
    fn start(filesystem: ProjectionFs, mountpoint: &Path) -> Result<Self> {
        let mut config = Config::default();
        config.mount_options = vec![
            MountOption::RO,
            MountOption::NoDev,
            MountOption::NoSuid,
            MountOption::DefaultPermissions,
            MountOption::FSName("xodus-dlc-projection".to_string()),
        ];
        config.acl = SessionACL::Owner;
        let session = Session::new(filesystem, mountpoint, &config)
            .map_err(|err| fatal_io("mount the read-only projection filesystem", err))?;
        let background = session
            .spawn()
            .map_err(|err| fatal_io("start the projection filesystem", err))?;
        let mount = Self {
            session: Some(background),
            mountpoint: mountpoint.to_path_buf(),
        };
        mount.verify()?;
        Ok(mount)
    }

    fn verify(&self) -> Result<()> {
        let text = self
            .mountpoint
            .to_str()
            .ok_or_else(|| Error::fatal("mount point path is not valid UTF-8"))?;
        let c_path = CString::new(text).map_err(|_| Error::fatal("mount point contains NUL"))?;
        let stats = sys::statfs(&c_path).map_err(|err| fatal_io("statfs mount point", err))?;
        if (stats.f_type as u64) & 0xffff_ffff != FUSE_SUPER_MAGIC {
            return Err(Error::fatal(
                "the projection mount point is not a FUSE filesystem",
            ));
        }
        Ok(())
    }

    /// Unmount and give the filesystem thread a bounded chance to finish.
    ///
    /// The unmount itself is requested first and is not skipped. Joining can block while
    /// the game still holds projected files open (a lazily detached mount keeps its
    /// superblock until the last descriptor closes), so the wait is bounded: the launch is
    /// over, no new access can reach the projection any more, and the process exit aborts
    /// the connection for the remaining descriptors. Waiting longer would make the helper
    /// hang at exactly the moment the launcher is tearing the session down.
    fn shutdown(&mut self) -> Result<()> {
        let Some(session) = self.session.take() else {
            return Ok(());
        };
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("dlc-view-unmount".to_string())
            .spawn(move || {
                let _ = sender.send(session.umount_and_join());
            })
            .map_err(|err| fatal_io("start the projection unmount", err))?;
        match receiver.recv_timeout(Duration::from_millis(750)) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(fatal_io("unmount the projection filesystem", err)),
            Err(_timeout) => {
                diag::note(
                    "open descriptors still reference projected files; the mount was                      detached and the remaining descriptors are served until this                      process exits",
                );
                Ok(())
            }
        }
    }
}

impl Drop for FuseMount {
    fn drop(&mut self) {
        // Error paths that never reach `Cleanup` must still unmount.
        let _ = self.shutdown();
    }
}

/// Owns everything the helper must take down again.
struct Cleanup {
    workspace: Arc<Workspace>,
    mount: Option<FuseMount>,
    mountpoint: Option<MountPoint>,
    listener: Option<PrivateListener>,
    watchdog: Option<UnmountWatchdog>,
    done: bool,
}

impl Cleanup {
    fn shutdown(&mut self) -> Result<()> {
        if self.done {
            return Ok(());
        }
        self.done = true;
        let mut failure: Option<Error> = None;

        if let Some(mut mount) = self.mount.take() {
            if let Err(err) = mount.shutdown() {
                diag::note(format!("projection filesystem could not be unmounted: {err}"));
                failure.get_or_insert(err);
            }
        }
        // The mount is gone; the crash watchdog has nothing left to do.
        self.watchdog.take();
        if let Some(mountpoint) = self.mountpoint.take() {
            if let Err(err) = mountpoint.remove(&self.workspace) {
                diag::note(format!("projection mount point could not be removed: {err}"));
                failure.get_or_insert(err);
            }
        }
        if let Some(mut listener) = self.listener.take() {
            let _ = listener.remove();
        }
        match failure {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
