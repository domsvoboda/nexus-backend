//! Standalone read-only FUSE projection host for licensed Nexus DLC content.
//!
//! The launcher backend starts this code in its own hidden helper mode
//! (`current_exe __dlc-view-host`) before authentication. The helper owns nothing but the
//! projection itself:
//!
//! * it mounts one read-only FUSE filesystem at `<workspace>/.dlc-assets`;
//! * it publishes a private writable directory `<workspace>/XodusDlcMount-<nonce>`
//!   containing POSIX symlinks to the FUSE files for exactly the assets the controller
//!   validated (licence, layout and size) — never to the installed payload;
//! * it ends the view when the controller closes the control stream, and ends the process
//!   when the launcher's stdin pipe reaches EOF.
//!
//! Nothing here copies, reflinks or otherwise depends on the filesystem's clone support,
//! and the installed payload is opened read-only with `openat2(RESOLVE_BENEATH |
//! RESOLVE_NO_SYMLINKS)` and never modified.
//!
//! ```no_run
//! use std::path::PathBuf;
//!
//! let workspace = PathBuf::from("/run/user/1000/nexus/launch-1");
//! let socket = workspace.join("dlc-view.sock");
//! let allowed = vec![PathBuf::from("/games/Example")];
//!
//! let report = xodus_dlc_projection_host::run_simple(&workspace, &socket, &allowed)?;
//! # Ok::<(), xodus_dlc_projection_host::Error>(())
//! ```

mod diag;
mod error;
mod fuse_fs;
mod host;
mod pathrules;
mod pin;
mod protocol;
mod roots;
mod sys;
mod tree;
mod view;
mod watchdog;

pub use error::{Error, Kind};
pub use host::{run, run_simple, Options, ReadyHook, Report};
pub use pathrules::{validate_relative, validate_root, MAX_COMPONENT_BYTES, MAX_PATH_BYTES};
pub use protocol::{
    is_valid_loopback_key, Limits, Request, Row, LOOPBACK_KEY_LEN, MAGIC, MAX_ROWS_PROTOCOL,
    NONCE_LEN, REPLY_FALLBACK, REPLY_OK,
};
pub use tree::{ASSETS_MOUNT_NAME, VIEW_PREFIX};

/// Mount point of the read-only FUSE filesystem, relative to the workspace.
pub const ASSETS_MOUNT_DIR: &str = ASSETS_MOUNT_NAME;

/// Environment variable that must hold the vetted absolute `fusermount3` path.
pub const FUSERMOUNT_PATH_ENV: &str = watchdog::FUSERMOUNT_ENV;
