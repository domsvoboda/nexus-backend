//! Standalone helper entry point used by the focused tests and by direct operator runs.
//!
//! The product integration does not use this binary: the launcher backend dispatches
//! `current_exe __dlc-view-host` before authentication and calls
//! [`xodus_dlc_projection_host::run`] itself, wiring its own ready byte and lifetime pipe.
//! This binary exists so the host can be exercised end to end without the launcher.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use xodus_dlc_projection_host::{run, Limits, Options};

const USAGE: &str = "\
usage: xodus-dlc-mount <workspace> <socket> <allowed-dir>...

options:
  --ready-byte                 write the single ready byte `R` to stdout once the FUSE
                               filesystem and the control socket are ready
  --parent-eof                 stop accepting requests when stdin reaches EOF (default)
  --no-parent-eof              keep accepting until the process is stopped
  --no-watchdog                do not start the crash-safe unmount watchdog
  --handshake-timeout-ms <ms>  request read timeout (default 10000)
  --max-rows <n>               per-request row cap (default 4096, protocol max 65536)
  --max-pinned <n>             pinned descriptor cap (default 4096)
";

fn main() -> ExitCode {
    match run_cli() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xodus-dlc-mount: {err}");
            ExitCode::from(2)
        }
    }
}

fn run_cli() -> Result<(), String> {
    let mut args = std::env::args_os().skip(1);
    let mut positional: Vec<PathBuf> = Vec::new();
    let mut ready_byte = false;
    let mut parent_eof = true;
    let mut watchdog = true;
    let mut limits = Limits::default();

    while let Some(arg) = args.next() {
        let text = arg.to_string_lossy().to_string();
        match text.as_str() {
            "--ready-byte" => ready_byte = true,
            "--parent-eof" => parent_eof = true,
            "--no-parent-eof" => parent_eof = false,
            "--no-watchdog" => watchdog = false,
            "--help" | "-h" => {
                print!("{USAGE}");
                return Ok(());
            }
            "--handshake-timeout-ms" => {
                let value = next_value(&mut args, "--handshake-timeout-ms")?;
                let millis: u64 = value
                    .parse()
                    .map_err(|_| "--handshake-timeout-ms expects a number".to_string())?;
                limits.handshake_timeout = std::time::Duration::from_millis(millis.max(1));
            }
            "--max-rows" => {
                let value = next_value(&mut args, "--max-rows")?;
                let rows: usize = value
                    .parse()
                    .map_err(|_| "--max-rows expects a number".to_string())?;
                limits.max_rows = rows.clamp(1, 65536);
            }
            "--max-pinned" => {
                let value = next_value(&mut args, "--max-pinned")?;
                let pinned: usize = value
                    .parse()
                    .map_err(|_| "--max-pinned expects a number".to_string())?;
                limits.max_pinned_fds = pinned.clamp(1, 65535);
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option {other}\n{USAGE}"));
            }
            _ => positional.push(PathBuf::from(arg)),
        }
    }

    if positional.len() < 3 {
        return Err(format!("expected workspace, socket and at least one allowed directory\n{USAGE}"));
    }
    let socket = positional.remove(1);
    let workspace = positional.remove(0);
    let allowed_dirs = positional;

    let mut options = Options::new(workspace, socket, &allowed_dirs);

    // The loopback key is a secret: it is read from the environment, never from argv, so it
    // cannot leak through the process list.
    if let Some(value) = std::env::var_os("NEXUS_DLC_PROJECTION_KEY") {
        let text = value.to_string_lossy().to_string();
        let bytes = text.as_bytes();
        if bytes.len() != xodus_dlc_projection_host::LOOPBACK_KEY_LEN {
            return Err(format!(
                "NEXUS_DLC_PROJECTION_KEY must be exactly {} lowercase hex bytes",
                xodus_dlc_projection_host::LOOPBACK_KEY_LEN
            ));
        }
        let mut key = [0u8; xodus_dlc_projection_host::LOOPBACK_KEY_LEN];
        key.copy_from_slice(bytes);
        if !xodus_dlc_projection_host::is_valid_loopback_key(&key) {
            return Err("NEXUS_DLC_PROJECTION_KEY must be lowercase hex".to_string());
        }
        options.loopback_key = Some(key);
        eprintln!("xodus-dlc-mount: using the loopback control transport");
    }

    options.parent_eof = parent_eof;
    options.limits = limits;
    options.watchdog = watchdog;
    if ready_byte {
        options.ready = Some(Box::new(|port: Option<u16>| {
            let mut stdout = std::io::stdout();
            let written = match port {
                // Loopback transport: the port is part of the readiness record.
                Some(port) => stdout.write_all(&[b'R', (port & 0xff) as u8, (port >> 8) as u8]),
                // Unix socket transport: a single ready byte, as before.
                None => stdout.write_all(b"R"),
            };
            written.and_then(|()| stdout.flush()).map_err(|err| {
                xodus_dlc_projection_host::Error::fatal(format!(
                    "the ready byte could not be written: {err}"
                ))
            })
        }));
    }

    run(options).map(|_report| ()).map_err(|err| err.to_string())
}

fn next_value(
    args: &mut impl Iterator<Item = std::ffi::OsString>,
    option: &str,
) -> Result<String, String> {
    args.next()
        .map(|value| value.to_string_lossy().to_string())
        .ok_or_else(|| format!("{option} expects a value"))
}
