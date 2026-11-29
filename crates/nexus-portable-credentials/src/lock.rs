//! Cross-process mutation lock.
//!
//! Mirrors the shape the SDK relies on: `mutation_lock()` hands back a guard that
//! the caller holds across read/merge/write/verification, and a concrete
//! persistent backend overrides the SDK's process-local default. Here the lock is
//! an OS advisory exclusive lock (`flock`) on `<profile>/store.lock`, so it is
//! effective across processes as well as threads.
//!
//! Deadlock discipline: `get`/`set`/`remove` never acquire this lock themselves,
//! so a caller that already holds a guard can call them freely (no re-entrant
//! acquisition). Never hold this guard across network work.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use crate::error::{Error, ErrorKind, Result};
use crate::fsx::{Dir, LOCK_FILE};

/// Held while mutating the store. Dropping it releases the OS lock.
pub struct MutationGuard {
    _file: File,
}

impl std::fmt::Debug for MutationGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MutationGuard")
    }
}

/// Take the cross-process exclusive lock, waiting at most `wait`.
pub(crate) fn lock(dir: &Dir, wait: Duration) -> Result<MutationGuard> {
    // Try exclusive create first (never follows a symlink). If the lock file
    // already exists, open it with the same ownership/mode/link checks.
    let file = match dir.create_exclusive_file(LOCK_FILE) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::UnsafeLayout => {
            // EEXIST (or an unsafe object). Distinguish: a valid existing lock
            // file is opened; anything else is refused as UnsafeLayout.
            match dir.open_existing_file(LOCK_FILE)? {
                Some(f) => f,
                None => return Err(Error::new(ErrorKind::UnsafeLayout)),
            }
        }
        Err(e) => return Err(e),
    };
    acquire(file, wait, libc::LOCK_EX)
}

/// Coordinate with ordinary writers using their existing inode, never create it.
pub(crate) fn observe(dir: &Dir, wait: Duration) -> Result<MutationGuard> {
    let file = dir.open_existing_file(LOCK_FILE)?.ok_or(Error::new(ErrorKind::UnsafeLayout))?;
    acquire(file, wait, libc::LOCK_SH)
}

fn acquire(file: File, wait: Duration, kind: libc::c_int) -> Result<MutationGuard> {
    let deadline = Instant::now() + wait;
    loop {
        // SAFETY: `file` owns this descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), kind | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(MutationGuard { _file: file });
        }
        let code = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if code == libc::EINTR {
            continue;
        }
        if code != libc::EWOULDBLOCK && code != libc::EAGAIN {
            return Err(Error::with_os(ErrorKind::LockUnavailable, code));
        }
        if Instant::now() >= deadline {
            return Err(Error::new(ErrorKind::LockUnavailable));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
