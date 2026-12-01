//! Optional per-launch read-only DLC backing filesystem. Writable session
//! directories remain ordinary host directories. An unsupported host keeps the
//! previous licensed private-copy path; the broker never grants a Store right.
use std::io;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, ChildStdin, Command};

pub(crate) const PORT_ENV: &str = "XODUS_DLC_VIEW_PORT";
pub(crate) const KEY_ENV: &str = "XODUS_DLC_VIEW_KEY";
const HOST_KEY_ENV: &str = "NEXUS_DLC_PROJECTION_KEY";
const HOST_ARG: &str = "__dlc-view-host";

pub(crate) struct DlcViewHost {
    // Dropping stdin requests that the helper stop accepting new requests.
    // It may still own streams inherited by Wine descendants and must drain them.
    control: Option<ChildStdin>,
    _endpoint: TempDir,
    port: u16,
    key: String,
    child: Child,
}

fn launch_roots() -> Vec<PathBuf> {
    let Some(value) = std::env::var_os("XODUS_CONTENT_ROOTS") else { return Vec::new() };
    let Some(value) = value.to_str().filter(|s| s.len() <= 32768) else { return Vec::new() };
    value.split(';').take(64).filter_map(|root| {
        let unix = root.strip_prefix("Z:").or_else(|| root.strip_prefix("z:"))?.replace('\\', "/");
        let path = PathBuf::from(unix);
        if !path.is_absolute() || !path.is_dir() { return None }
        let canonical = std::fs::canonicalize(&path).ok()?;
        (canonical == path && canonical.parent().is_some()).then_some(canonical)
    }).collect()
}

impl DlcViewHost {
    pub(crate) async fn start(workspace: &Path, inherit_lock: impl FnOnce(&mut std::process::Command) -> io::Result<()>) -> io::Result<Option<Self>> {
        let roots = launch_roots();
        if roots.is_empty() || !Path::new("/dev/fuse").exists() { return Ok(None) }
        // The launcher deliberately provides no PATH. Select only a system
        // helper and don't propagate credential/token environment to the child.
        let Some(fusermount) = ["/usr/bin/fusermount3", "/bin/fusermount3", "/usr/bin/fusermount", "/bin/fusermount"]
            .into_iter().find(|p| Path::new(p).is_file()) else { return Ok(None) };
        use std::io::Read;
        let mut random = [0u8; 32];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
        let key: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let endpoint = tempfile::Builder::new().prefix("nx-dlc-").tempdir_in("/tmp")?;
        let socket = endpoint.path().join("s");
        let mut command = Command::new(std::env::current_exe()?);
        command.args([std::ffi::OsStr::new(HOST_ARG), workspace.as_os_str(), socket.as_os_str()])
            .args(roots)
            .env_clear().env("PATH", "/usr/bin:/bin").env("FUSERMOUNT_PATH", fusermount)
            .env(HOST_KEY_ENV, &key)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit());
        inherit_lock(command.as_std_mut())?;
        let mut child = command.spawn()?;
        drop(command);
        let mut ready = [0u8; 3];
        let mut stdout = child.stdout.take().ok_or_else(|| io::Error::other("DLC helper stdout unavailable"))?;
        let initialized = matches!(tokio::time::timeout(Duration::from_secs(2), stdout.read_exact(&mut ready)).await, Ok(Ok(_)));
        let port = u16::from_le_bytes([ready[1], ready[2]]);
        if !initialized || ready[0] != b'R' || port == 0 {
            let _ = child.start_kill();
            let _ = child.wait().await;
            return Err(io::Error::other("DLC projection helper unavailable"));
        }
        let control = child.stdin.take().ok_or_else(|| io::Error::other("DLC helper stdin unavailable"))?;
        Ok(Some(Self { control: Some(control), _endpoint: endpoint, port, key, child }))
    }

    pub(crate) fn apply(&self, command: &mut Command) {
        command.env(PORT_ENV, self.port.to_string()).env(KEY_ENV, &self.key);
    }

    pub(crate) async fn stop(mut self) {
        drop(self.control.take());
        // If a descendant still has a mount handle, let the helper keep the
        // workspace lease and drain naturally. Never forcibly unmount it.
        let _ = tokio::time::timeout(Duration::from_millis(250), self.child.wait()).await;
    }
}

pub(crate) fn dispatch() -> Option<ExitCode> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new(HOST_ARG)) { return None; }
    let workspace = args.next().map(PathBuf::from);
    let socket = args.next().map(PathBuf::from);
    let roots: Vec<PathBuf> = args.take(65).map(PathBuf::from).collect();
    let (Some(workspace), Some(socket)) = (workspace, socket) else { return Some(ExitCode::FAILURE) };
    if roots.is_empty() || roots.len() > 64 { return Some(ExitCode::FAILURE); }
    let Some(key) = std::env::var(HOST_KEY_ENV).ok().and_then(|s| <[u8; 64]>::try_from(s.into_bytes()).ok())
        else { return Some(ExitCode::FAILURE) };
    if !key.iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)) { return Some(ExitCode::FAILURE); }
    let mut options = xodus_dlc_projection_host::Options::new(workspace, socket, &roots);
    options.loopback_key = Some(key);
    options.ready = Some(Box::new(|port| {
        use std::io::Write;
        let port = port.ok_or_else(|| xodus_dlc_projection_host::Error::fatal("DLC helper TCP listener missing"))?;
        let mut stdout = io::stdout().lock();
        stdout.write_all(b"R").and_then(|()| stdout.write_all(&port.to_le_bytes())).and_then(|()| stdout.flush())
            .map_err(|error| xodus_dlc_projection_host::Error::fatal(error.to_string()))
    }));
    Some(match xodus_dlc_projection_host::run(options) {
        Ok(_) => ExitCode::SUCCESS,
        Err(err) => { eprintln!("DLC projection helper: {err}"); ExitCode::FAILURE }
    })
}
