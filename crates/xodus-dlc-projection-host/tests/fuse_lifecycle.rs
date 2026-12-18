//! Focused end-to-end tests against a real FUSE mount.
//!
//! These tests spawn the helper binary exactly the way the launcher integration will use
//! it: a child process with a private workspace, a control socket and a piped stdin that
//! represents the launcher lifetime. They are skipped (with a message) when the host has
//! no `/dev/fuse` or no `fusermount3`, for example in a restricted CI sandbox.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const NONCE: &str = "0123456789abcdef0123456789abcdef";

/// 64 lowercase hex bytes, the loopback authentication key used by the TCP tests.
const LOOPBACK_KEY: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn fuse_available() -> bool {
    if !Path::new("/dev/fuse").exists() {
        return false;
    }
    let candidates = [
        "/usr/bin/fusermount3",
        "/bin/fusermount3",
        "/usr/bin/fusermount",
        "/bin/fusermount",
    ];
    candidates
        .iter()
        .any(|candidate| Path::new(candidate).is_file())
}

fn fatal_if_unavailable(test: &str) -> bool {
    if fuse_available() {
        return true;
    }
    eprintln!("skipping {test}: no /dev/fuse or fusermount3 on this host");
    false
}

struct Fixture {
    base: PathBuf,
    workspace: PathBuf,
    socket: PathBuf,
    allowed: PathBuf,
    root: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "nxdlc-fuse-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let workspace = base.join("workspace");
        let allowed = base.join("game");
        let root = allowed.join("DLC");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        set_mode(&workspace, 0o700);
        set_mode(&allowed, 0o700);

        let socket = workspace.join("dlc-view.sock");
        Self {
            base,
            workspace,
            socket,
            allowed,
            root,
        }
    }

    fn views(&self) -> Vec<PathBuf> {
        std::fs::read_dir(&self.workspace)
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok())
                    .map(|entry| entry.path())
                    .filter(|path| {
                        path.file_name()
                            .and_then(OsStr::to_str)
                            .is_some_and(|name| name.starts_with("XodusDlcMount-"))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Best effort: the helper is already stopped, so the FUSE mount is gone and the
        // whole scratch tree can be removed. Failures would only mean a stale mount.
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

struct Helper {
    child: Child,
    socket: PathBuf,
    workspace: PathBuf,
}

impl Helper {
    fn start(fixture: &Fixture) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_xodus-dlc-mount"))
            .arg(&fixture.workspace)
            .arg(&fixture.socket)
            .arg(&fixture.allowed)
            .arg("--ready-byte")
            .arg("--handshake-timeout-ms")
            .arg("5000")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("helper binary starts");

        let mut stdout = child.stdout.take().expect("piped stdout");
        let mut ready = [0u8; 1];
        if let Err(err) = stdout.read_exact(&mut ready) {
            let mut stderr = String::new();
            if let Some(mut pipe) = child.stderr.take() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            let _ = child.kill();
            let _ = child.wait();
            panic!("helper never signalled readiness ({err}); stderr:\n{stderr}");
        }
        assert_eq!(ready[0], b'R', "helper must signal readiness with b'R'");
        Self {
            child,
            socket: fixture.socket.clone(),
            workspace: fixture.workspace.clone(),
        }
    }

    fn start_tcp(fixture: &Fixture, key: &str) -> (Self, u16) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_xodus-dlc-mount"))
            .arg(&fixture.workspace)
            .arg("-")
            .arg(&fixture.allowed)
            .arg("--ready-byte")
            .arg("--handshake-timeout-ms")
            .arg("5000")
            .env("NEXUS_DLC_PROJECTION_KEY", key)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("helper binary starts");

        let mut stdout = child.stdout.take().expect("piped stdout");
        let mut ready = [0u8; 3];
        if let Err(err) = stdout.read_exact(&mut ready) {
            let mut stderr = String::new();
            if let Some(mut pipe) = child.stderr.take() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            let _ = child.kill();
            let _ = child.wait();
            panic!("helper never signalled readiness ({err}); stderr:\n{stderr}");
        }
        assert_eq!(ready[0], b'R', "loopback readiness must start with b'R'");
        let port = u16::from_le_bytes([ready[1], ready[2]]);
        assert_ne!(port, 0, "loopback readiness must carry the port");
        (
            Self {
                child,
                socket: fixture.socket.clone(),
                workspace: fixture.workspace.clone(),
            },
            port,
        )
    }

    fn connect(&self) -> UnixStream {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match UnixStream::connect(&self.socket) {
                Ok(stream) => return stream,
                Err(err) if Instant::now() < deadline => {
                    let _ = err;
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(err) => panic!("control socket is not reachable: {err}"),
            }
        }
    }

    fn wait_for_exit(mut self) -> std::process::ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait().expect("wait for helper") {
                return status;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let status = self.child.wait().expect("reap helper");
                panic!("helper did not exit in time (status {status})");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // The crash watchdog unmounts asynchronously; give it a moment so the scratch
        // directory can actually be removed by the fixture.
        let mountpoint = self.workspace.join(".dlc-assets");
        let _ = wait_until(|| !mounted_in_proc(&mountpoint), Duration::from_secs(3));
    }
}

fn encode(root: &str, nonce: &str, rows: &[(&str, &str, u64)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"NXDLC01\n");
    out.extend_from_slice(&(rows.len() as u32).to_le_bytes());
    out.extend_from_slice(&(root.len() as u16).to_le_bytes());
    out.extend_from_slice(root.as_bytes());
    out.extend_from_slice(nonce.as_bytes());
    for (src, dst, size) in rows {
        out.extend_from_slice(&(src.len() as u16).to_le_bytes());
        out.extend_from_slice(&(dst.len() as u16).to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(src.as_bytes());
        out.extend_from_slice(dst.as_bytes());
    }
    out
}

fn wait_until(mut condition: impl FnMut() -> bool, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    condition()
}

fn mounted_in_proc(path: &Path) -> bool {
    let text = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    let needle = path.to_string_lossy().to_string();
    text.lines().any(|line| {
        line.split_whitespace()
            .nth(1)
            .is_some_and(|mountpoint| mountpoint == needle)
    })
}

#[test]
fn real_fuse_projection_lifecycle() {
    if !fatal_if_unavailable("real_fuse_projection_lifecycle") {
        return;
    }
    let fixture = Fixture::new("lifecycle");
    std::fs::create_dir_all(fixture.root.join("a")).unwrap();
    std::fs::write(fixture.root.join("a/b.pak"), b"nested payload").unwrap();
    std::fs::write(fixture.root.join("c.pak"), b"top level payload").unwrap();
    let original = std::fs::metadata(fixture.root.join("a/b.pak")).unwrap();

    let mut helper = Helper::start(&fixture);
    let mountpoint = fixture.workspace.join(".dlc-assets");
    assert!(
        mounted_in_proc(&mountpoint),
        "the read-only projection filesystem must be mounted at {}",
        mountpoint.display()
    );

    let mut stream = helper.connect();
    let request = encode(
        fixture.root.to_str().unwrap(),
        NONCE,
        &[
            ("a/b.pak", "a/b.pak", 14),
            ("c.pak", "x/y/c.pak", 17),
        ],
    );
    stream.write_all(&request).unwrap();

    let mut reply = [0u8; 1];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 0, "expected the OK reply byte");

    let view = fixture.workspace.join(format!("XodusDlcMount-{NONCE}"));
    assert!(view.is_dir(), "the writable view must be published");

    let nested = view.join("a/b.pak");
    assert_eq!(std::fs::read(&nested).unwrap(), b"nested payload");
    assert_eq!(std::fs::read(view.join("x/y/c.pak")).unwrap(), b"top level payload");

    // The link target is the read-only FUSE file, never the installed payload.
    let target = std::fs::read_link(&nested).unwrap();
    assert_eq!(
        target,
        PathBuf::from(format!("../../.dlc-assets/{NONCE}/a/b.pak"))
    );
    let served = std::fs::metadata(&nested).unwrap();
    assert!(
        (served.dev(), served.ino()) != (original.dev(), original.ino()),
        "the projection must not expose the original inode"
    );
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(served.permissions().mode() & 0o777, 0o444);

    // The view is writable for new, independent files (session-only, never the payload).
    std::fs::write(view.join("a/session-only.sav"), b"save data").unwrap();
    assert_eq!(
        std::fs::read(view.join("a/session-only.sav")).unwrap(),
        b"save data"
    );

    // Writing through the projected file is refused.
    let write = std::fs::OpenOptions::new().write(true).open(&nested);
    assert!(write.is_err(), "the FUSE file must be read-only");

    // An already open descriptor keeps working after the view is deactivated.
    let mut pinned_reader = std::fs::File::open(&nested).unwrap();
    let mut first = [0u8; 6];
    pinned_reader.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"nested");

    // Ending the controller stream must remove the view and deactivate the FUSE nodes.
    let started = Instant::now();
    drop(stream);
    assert!(
        wait_until(|| !view.exists(), Duration::from_secs(3)),
        "the published view must disappear after the controller closes its stream"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "view teardown must stay well inside the controller's one second wait"
    );

    let deactivated = std::fs::File::open(mountpoint.join(NONCE).join("a/b.pak"));
    assert!(
        deactivated.is_err(),
        "fresh opens of a deactivated FUSE node must fail"
    );

    let mut after = [0u8; 6];
    use std::io::Seek;
    pinned_reader
        .seek(std::io::SeekFrom::Start(0))
        .and_then(|_| pinned_reader.read_exact(&mut after))
        .expect("an already open descriptor may still read");
    assert_eq!(&after, b"nested");
    drop(pinned_reader);

    // The payload was never touched.
    let current = std::fs::metadata(fixture.root.join("a/b.pak")).unwrap();
    assert_eq!(
        (current.dev(), current.ino(), current.len(), current.mtime()),
        (
            original.dev(),
            original.ino(),
            original.len(),
            original.mtime()
        )
    );
    assert_eq!(std::fs::read(fixture.root.join("a/b.pak")).unwrap(), b"nested payload");

    // The launcher closes the child's stdin to end the helper.
    drop(helper.child.stdin.take());
    let status = helper.wait_for_exit();
    assert!(status.success(), "helper must exit cleanly, got {status}");
    assert!(
        !mounted_in_proc(&mountpoint),
        "the projection filesystem must be unmounted"
    );
    assert!(!mountpoint.exists(), "the mount point directory must be removed");
    assert!(!fixture.socket.exists(), "the control socket must be removed");
    assert!(!fixture.root.join("a/session-only.sav").exists());
}

#[test]
fn real_fuse_keeps_128_views_live_and_reuses_a_closed_slot() {
    if !fatal_if_unavailable("real_fuse_keeps_128_views_live_and_reuses_a_closed_slot") {
        return;
    }
    let fixture = Fixture::new("capacity");
    let source = fixture.root.join("pack.bin");
    std::fs::write(&source, b"dlc").unwrap();
    let (mut helper, port) = Helper::start_tcp(&fixture, LOOPBACK_KEY);
    let open = |index: usize, expected: u8| {
        let mut stream = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        stream.write_all(LOOPBACK_KEY.as_bytes()).unwrap();
        let request = encode(
            fixture.root.to_str().unwrap(),
            &format!("{index:032x}"),
            &[("pack.bin", "pack.bin", 3)],
        );
        stream.write_all(&request).unwrap();
        let mut reply = [255];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [expected], "projection {index}");
        stream
    };

    let mut streams: Vec<_> = (0..128).map(|index| open(index, 0)).collect();
    assert_eq!(fixture.views().len(), 128);
    drop(open(128, 1));
    for path in fixture.views() {
        assert!(path.join("pack.bin").is_symlink());
        assert_eq!(std::fs::read(path.join("pack.bin")).unwrap(), b"dlc");
    }

    let mut closed = streams.pop().unwrap();
    closed.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(closed.read(&mut [0]).unwrap(), 0);
    streams.push(open(128, 0));
    assert_eq!(fixture.views().len(), 128);

    // Close views one at a time, as the SDK does when it waits for retirement.
    for mut stream in streams {
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    }
    drop(helper.child.stdin.take());
    assert!(helper.wait_for_exit().success());
    assert!(fixture.views().is_empty());
    assert!(!fixture.workspace.join(".dlc-assets").exists());
    assert_eq!(std::fs::read(source).unwrap(), b"dlc");
}

#[test]
fn symlinked_source_falls_back_to_a_copy() {
    if !fatal_if_unavailable("symlinked_source_falls_back_to_a_copy") {
        return;
    }
    let fixture = Fixture::new("symlink");
    std::fs::write(fixture.root.join("real.pak"), b"real").unwrap();
    std::os::unix::fs::symlink(
        fixture.root.join("real.pak"),
        fixture.root.join("link.pak"),
    )
    .unwrap();

    let helper = Helper::start(&fixture);
    let mut stream = helper.connect();
    let request = encode(
        fixture.root.to_str().unwrap(),
        NONCE,
        &[("link.pak", "link.pak", 4)],
    );
    stream.write_all(&request).unwrap();
    let mut reply = [0u8; 1];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 1, "a symlinked source must fall back to a copy");
    assert!(
        fixture.views().is_empty(),
        "no view may be published for a refused request"
    );
}

#[test]
fn untrusted_source_root_falls_back_to_a_copy() {
    if !fatal_if_unavailable("untrusted_source_root_falls_back_to_a_copy") {
        return;
    }
    let fixture = Fixture::new("untrusted");
    let other = fixture.base.join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("x.pak"), b"x").unwrap();

    let helper = Helper::start(&fixture);
    let mut stream = helper.connect();
    let request = encode(other.to_str().unwrap(), NONCE, &[("x.pak", "x.pak", 1)]);
    stream.write_all(&request).unwrap();
    let mut reply = [0u8; 1];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 1, "a root outside the allowed directories must fall back");
    assert!(fixture.views().is_empty());
}

#[test]
fn oversized_request_falls_back_to_a_copy() {
    if !fatal_if_unavailable("oversized_request_falls_back_to_a_copy") {
        return;
    }
    let fixture = Fixture::new("caps");
    std::fs::write(fixture.root.join("a.pak"), b"a").unwrap();

    let helper = Helper::start(&fixture);
    let mut stream = helper.connect();
    let request = encode(
        fixture.root.to_str().unwrap(),
        NONCE,
        &[("a.pak", "a.pak", 1)],
    );
    // Row count above the local cap of 4096.
    let mut shifted = request.clone();
    shifted[8..12].copy_from_slice(&5000u32.to_le_bytes());
    stream.write_all(&shifted).unwrap();
    let mut reply = [0u8; 1];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 1, "an oversized request must fall back");
    assert!(fixture.views().is_empty());
}

#[test]
fn replayed_nonce_is_refused_and_leaves_the_live_view_intact() {
    if !fatal_if_unavailable("replayed_nonce_is_refused_and_leaves_the_live_view_intact") {
        return;
    }
    let fixture = Fixture::new("replay");
    std::fs::write(fixture.root.join("a.pak"), b"first").unwrap();
    std::fs::write(fixture.root.join("b.pak"), b"second").unwrap();

    let mut helper = Helper::start(&fixture);
    let mut first = helper.connect();
    first
        .write_all(&encode(
            fixture.root.to_str().unwrap(),
            NONCE,
            &[("a.pak", "a.pak", 5)],
        ))
        .unwrap();
    let mut reply = [0u8; 1];
    first.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 0);

    let view = fixture.workspace.join(format!("XodusDlcMount-{NONCE}"));
    let link_before = std::fs::read_link(view.join("a.pak")).unwrap();
    assert_eq!(std::fs::read(view.join("a.pak")).unwrap(), b"first");

    // A replayed nonce must be refused without touching the live lease.
    let mut replay = helper.connect();
    replay
        .write_all(&encode(
            fixture.root.to_str().unwrap(),
            NONCE,
            &[("b.pak", "a.pak", 6), ("b.pak", "z/b.pak", 6)],
        ))
        .unwrap();
    let mut replay_reply = [0u8; 1];
    replay.read_exact(&mut replay_reply).unwrap();
    assert_eq!(replay_reply[0], 1, "a replayed nonce must fall back to a copy");
    drop(replay);

    // The accepted lease still maps to exactly the same file.
    assert_eq!(
        std::fs::read_link(view.join("a.pak")).unwrap(),
        link_before,
        "the live binding must not be replaced"
    );
    assert_eq!(std::fs::read(view.join("a.pak")).unwrap(), b"first");
    assert!(
        std::fs::File::open(view.join("a.pak")).is_ok(),
        "the live view must still be openable after a replayed request"
    );
    assert!(
        std::fs::File::open(view.join("z/b.pak")).is_err(),
        "the refused request must not publish anything"
    );

    drop(first);
    assert!(
        wait_until(|| !view.exists(), Duration::from_secs(3)),
        "the original view must still be removable after the replay attempt"
    );
    drop(helper.child.stdin.take());
    let status = helper.wait_for_exit();
    assert!(status.success(), "helper must exit cleanly, got {status}");
}

#[test]
fn loopback_tcp_transport_projects_and_tears_down() {
    if !fatal_if_unavailable("loopback_tcp_transport_projects_and_tears_down") {
        return;
    }
    let fixture = Fixture::new("tcp");
    std::fs::write(fixture.root.join("a.pak"), b"tcp payload").unwrap();

    let (mut helper, port) = Helper::start_tcp(&fixture, LOOPBACK_KEY);
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect the loopback port");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(LOOPBACK_KEY.as_bytes()).unwrap();
    stream
        .write_all(&encode(
            fixture.root.to_str().unwrap(),
            NONCE,
            &[("a.pak", "a.pak", 11)],
        ))
        .unwrap();

    let mut reply = [0u8; 1];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 0, "an authenticated loopback request must succeed");

    let view = fixture.workspace.join(format!("XodusDlcMount-{NONCE}"));
    assert_eq!(std::fs::read(view.join("a.pak")).unwrap(), b"tcp payload");
    assert_eq!(
        std::fs::read_link(view.join("a.pak")).unwrap(),
        PathBuf::from(format!("../.dlc-assets/{NONCE}/a.pak"))
    );

    drop(stream);
    assert!(
        wait_until(|| !view.exists(), Duration::from_secs(3)),
        "the loopback view must disappear after the controller closes its stream"
    );
    drop(helper.child.stdin.take());
    let status = helper.wait_for_exit();
    assert!(status.success(), "helper must exit cleanly, got {status}");
}

#[test]
fn loopback_wrong_key_is_closed_before_the_parser() {
    if !fatal_if_unavailable("loopback_wrong_key_is_closed_before_the_parser") {
        return;
    }
    let fixture = Fixture::new("tcpkey");
    std::fs::write(fixture.root.join("a.pak"), b"secret").unwrap();

    let (mut helper, port) = Helper::start_tcp(&fixture, LOOPBACK_KEY);

    let mut wrong = TcpStream::connect(("127.0.0.1", port)).expect("connect the loopback port");
    wrong
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    wrong.write_all("f".repeat(64).as_bytes()).unwrap();
    // Even a syntactically valid request must not be parsed without the key.
    wrong
        .write_all(&encode(
            fixture.root.to_str().unwrap(),
            NONCE,
            &[("a.pak", "a.pak", 6)],
        ))
        .unwrap();
    let mut byte = [0u8; 1];
    wrong
        .read_exact(&mut byte)
        .expect("a wrong key is answered with the fallback byte");
    assert_eq!(byte[0], 1, "a wrong key must fall back, never project");
    assert!(
        fixture.views().is_empty(),
        "a wrong key must not publish a view"
    );
    // The request bytes that followed the wrong key were never parsed.
    assert!(!fixture.workspace.join(".dlc-assets").join(NONCE).exists());

    // The helper is still alive and accepts an authenticated request afterwards.
    let mut correct = TcpStream::connect(("127.0.0.1", port)).expect("connect again");
    correct
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    correct.write_all(LOOPBACK_KEY.as_bytes()).unwrap();
    correct
        .write_all(&encode(
            fixture.root.to_str().unwrap(),
            NONCE,
            &[("a.pak", "a.pak", 6)],
        ))
        .unwrap();
    let mut reply = [0u8; 1];
    correct.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 0);
    let view = fixture.workspace.join(format!("XodusDlcMount-{NONCE}"));
    assert_eq!(std::fs::read(view.join("a.pak")).unwrap(), b"secret");

    drop(correct);
    drop(helper.child.stdin.take());
    let status = helper.wait_for_exit();
    assert!(status.success(), "helper must exit cleanly, got {status}");
}

#[test]
fn stale_mount_is_unmounted_when_the_helper_is_killed() {
    if !fatal_if_unavailable("stale_mount_is_unmounted_when_the_helper_is_killed") {
        return;
    }
    let fixture = Fixture::new("sigkill");
    std::fs::write(fixture.root.join("a.pak"), b"a").unwrap();

    let mut helper = Helper::start(&fixture);
    let mountpoint = fixture.workspace.join(".dlc-assets");
    assert!(mounted_in_proc(&mountpoint));

    // The crash watchdog must remove the mount even when the helper cannot clean up.
    helper.kill();
    assert!(
        wait_until(|| !mounted_in_proc(&mountpoint), Duration::from_secs(5)),
        "the crash watchdog must unmount after the helper dies"
    );
}
