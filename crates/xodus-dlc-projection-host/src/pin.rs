//! Opening and pinning the installed payload.
//!
//! Every source path is opened exactly once, relative to the resolved root directory, and
//! the resulting read-only descriptor is pinned for the lifetime of the view. The FUSE
//! layer serves reads straight from that descriptor with `pread`; the file is never
//! reopened read-write, never copied, never reflinked and never modified.
//!
//! Containment is enforced by `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` combined
//! with `O_NOFOLLOW`. There is no iterative fallback on purpose: an `openat` walk cannot
//! provide the same guarantee, so a kernel without `openat2` (Linux < 5.6) refuses the
//! projection and the controller copies the content instead. A symlink anywhere in the
//! source path refuses the whole request rather than exposing another file.
//!
//! The open is non-blocking and the descriptor is rejected unless it is a regular file, so
//! a FIFO or device planted in a trusted root cannot stall the worker.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

use crate::error::{Error, Result};
use crate::sys;

/// `RESOLVE_NO_XDEV`; kept for documentation of the resolve vocabulary.
#[allow(dead_code)]
pub(crate) const RESOLVE_NO_XDEV: u64 = 0x01;
/// `RESOLVE_NO_MAGICLINKS` (refuses `/proc/self/fd` style magic links).
pub(crate) const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
/// `RESOLVE_NO_SYMLINKS`.
pub(crate) const RESOLVE_NO_SYMLINKS: u64 = 0x04;
/// `RESOLVE_BENEATH`.
pub(crate) const RESOLVE_BENEATH: u64 = 0x08;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// `openat2` with an explicit `open_how`.
pub(crate) fn openat2(
    dirfd: RawFd,
    path: &CStr,
    flags: i32,
    resolve: u64,
) -> io::Result<OwnedFd> {
    let how = OpenHow {
        flags: (flags as u32) as u64,
        mode: 0,
        resolve,
    };
    // SAFETY: `path` is a valid C string, `how` is a valid `open_how` of the stated size.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dirfd,
            path.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if rc >= 0 {
        // SAFETY: `openat2` returned a fresh descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(rc as RawFd) })
    } else {
        Err(io::Error::last_os_error())
    }
}

fn c_string(rel: &str) -> Result<CString> {
    CString::new(rel)
        .map_err(|_| Error::fallback("path contains an interior NUL byte"))
}

/// Open an immediate child directory of a trusted root.
///
/// `openat2` is required: without it the containment guarantees below cannot be provided,
/// so the projection is refused instead of guessing (the controller then copies the
/// content, as it did before this host existed).
pub(crate) fn open_beneath_dir(dirfd: RawFd, name: &str) -> io::Result<OwnedFd> {
    let c_name = CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    match openat2(dirfd, &c_name, flags, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) {
        Ok(fd) => Ok(fd),
        Err(err) if err.raw_os_error() == Some(libc::ENOSYS) => Err(openat2_unavailable()),
        Err(err) => Err(err),
    }
}

/// Open a relative source path beneath `root_fd`, refusing symlinks and escapes.
///
/// The open is `O_NONBLOCK` on purpose: a FIFO or device planted in the trusted root must
/// not block the worker (a blocking `O_RDONLY` open of a FIFO waits for a writer forever).
/// The descriptor is rejected right after `fstat` unless it is a regular file, so the flag
/// has no effect on the payload reads that follow (`pread` on a regular file ignores it).
pub(crate) fn open_beneath_file(root_fd: RawFd, rel: &str) -> Result<OwnedFd> {
    let c_rel = c_string(rel)?;
    let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    match openat2(
        root_fd,
        &c_rel,
        flags,
        RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    ) {
        Ok(fd) => Ok(fd),
        Err(err) if err.raw_os_error() == Some(libc::ENOSYS) => {
            Err(Error::fallback(openat2_unavailable().to_string()))
        }
        Err(err) => Err(Error::fallback(format!(
            "source path could not be opened safely: {err}"
        ))),
    }
}

fn openat2_unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "openat2 is not available on this kernel; licensed DLC projection is refused",
    )
}

/// Whole-helper descriptor budget for pinned payload files.
///
/// The per-request row cap alone would let several live views exhaust the process file
/// table (each view may pin up to the request cap). The budget is therefore shared: a
/// permit is taken for every pinned source file and is released only when the last
/// reference to that pinned file disappears, which is exactly when the FUSE subtree and
/// every open handle that still reads it are gone.
#[derive(Debug)]
pub(crate) struct FdBudget {
    limit: usize,
    used: AtomicUsize,
}

impl FdBudget {
    /// Create a budget of `limit` pinned descriptors.
    pub(crate) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit: limit.max(1),
            used: AtomicUsize::new(0),
        })
    }

    /// Reserve one descriptor slot, or `None` when the budget is exhausted.
    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<FdPermit> {
        let mut current = self.used.load(Ordering::Relaxed);
        loop {
            if current >= self.limit {
                return None;
            }
            match self.used.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(FdPermit { budget: self.clone() }),
                Err(actual) => current = actual,
            }
        }
    }

    /// Number of reserved slots (diagnostics and tests).
    pub(crate) fn in_use(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }
}

/// A reserved descriptor slot that is released on drop.
#[derive(Debug)]
pub(crate) struct FdPermit {
    budget: Arc<FdBudget>,
}

impl Drop for FdPermit {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A source file pinned for the lifetime of a view.
#[derive(Debug)]
pub(crate) struct PinnedFile {
    /// Read-only descriptor of the installed payload; never reopened for writing.
    pub(crate) file: File,
    /// Size verified against the layout plan at pin time.
    pub(crate) size: u64,
    /// Modification time reported to the FUSE layer.
    pub(crate) mtime: SystemTime,
    /// Descriptor budget slot, released together with this file.
    #[allow(dead_code)]
    pub(crate) permit: FdPermit,
}

impl PinnedFile {
    fn from_fd(fd: OwnedFd, expected: u64, permit: FdPermit) -> Result<Self> {
        let st = sys::fstat(fd.as_raw_fd())
            .map_err(|err| Error::with_io(crate::error::Kind::Fallback, "stat source", err))?;
        if !sys::mode_is_reg(st.st_mode) {
            return Err(Error::fallback(
                "source path is not a regular file (symlinks and special files are refused)",
            ));
        }
        if st.st_nlink == 0 {
            return Err(Error::fallback("source file is no longer linked"));
        }
        let size = st.st_size as u64;
        if size != expected {
            return Err(Error::fallback(format!(
                "source file size changed since the layout plan ({size} != {expected})"
            )));
        }
        let mtime = SystemTime::UNIX_EPOCH
            + std::time::Duration::new(st.st_mtime.max(0) as u64, st.st_mtime_nsec.max(0) as u32);
        Ok(Self {
            file: File::from(fd),
            size,
            mtime,
            permit,
        })
    }
}

#[cfg(test)]
impl PinnedFile {
    /// Test-only constructor: builds a pinned file without a real source root.
    pub(crate) fn for_test(file: File, size: u64, mtime: SystemTime) -> Self {
        let budget = FdBudget::new(1);
        let permit = budget.try_acquire().expect("a fresh budget has one slot");
        Self {
            file,
            size,
            mtime,
            permit,
        }
    }
}

/// Open and pin one source file, verifying it against the layout plan.
///
/// A request that would exceed the shared descriptor budget is refused with a fallback
/// instead of risking the file table of the helper (and with it every live view).
pub(crate) fn pin_source(
    root_fd: RawFd,
    src: &str,
    expected: u64,
    budget: &Arc<FdBudget>,
) -> Result<PinnedFile> {
    let permit = budget.try_acquire().ok_or_else(|| {
        Error::fallback("the projection descriptor budget is exhausted")
    })?;
    let fd = open_beneath_file(root_fd, src)?;
    PinnedFile::from_fd(fd, expected, permit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "nxdlc-pin-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    fn budget() -> Arc<FdBudget> {
        FdBudget::new(64)
    }

    fn open_dir(path: &std::path::Path) -> OwnedFd {
        let c = CString::new(path.to_str().unwrap()).unwrap();
        sys::openat(
            libc::AT_FDCWD,
            &c,
            libc::O_RDONLY | libc::O_DIRECTORY,
            0o644,
        )
        .unwrap()
    }

    #[test]
    fn pins_a_regular_source_with_the_expected_size() {
        let dir = temp_dir("ok");
        std::fs::create_dir(dir.join("a")).unwrap();
        std::fs::write(dir.join("a/b.pak"), b"hello").unwrap();
        let fd = open_dir(&dir);
        let pinned = pin_source(fd.as_raw_fd(), "a/b.pak", 5, &budget()).expect("pinned");
        assert_eq!(pinned.size, 5);

        let mut buf = [0u8; 5];
        let n = sys::pread_full(&pinned.file, &mut buf, 0).unwrap();
        assert_eq!(&buf[..n], b"hello");

        // A size mismatch is a fallback, never a silent projection.
        let mismatch = pin_source(fd.as_raw_fd(), "a/b.pak", 6, &budget()).unwrap_err();
        assert!(mismatch.is_fallback());
    }

    #[test]
    fn refuses_symlinked_sources() {
        let dir = temp_dir("symlink");
        std::fs::write(dir.join("real.pak"), b"real").unwrap();
        symlink(dir.join("real.pak"), dir.join("link.pak")).unwrap();
        std::fs::create_dir(dir.join("sub")).unwrap();
        symlink(&dir, dir.join("sub/up")).unwrap();

        let fd = open_dir(&dir);
        assert!(pin_source(fd.as_raw_fd(), "link.pak", 4, &budget()).is_err());
        assert!(pin_source(fd.as_raw_fd(), "sub/up/real.pak", 4, &budget()).is_err());
    }

    #[test]
    fn refuses_escapes_and_directories() {
        let dir = temp_dir("escape");
        std::fs::create_dir(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/a.pak"), b"a").unwrap();
        let fd = open_dir(&dir);
        assert!(pin_source(fd.as_raw_fd(), "../a.pak", 1, &budget()).is_err());
        assert!(pin_source(fd.as_raw_fd(), "/etc/passwd", 1, &budget()).is_err());
        assert!(pin_source(fd.as_raw_fd(), "sub", 0, &budget()).is_err());
        assert!(pin_source(fd.as_raw_fd(), "sub/a.pak", 1, &budget()).is_ok());
    }

    #[test]
    fn refuses_a_fifo_without_blocking() {
        let dir = temp_dir("fifo");
        let fifo = dir.join("pipe");
        let c_path = CString::new(fifo.to_str().unwrap()).unwrap();
        // A FIFO in a trusted root must be refused, never opened with a blocking read.
        // SAFETY: `c_path` is a valid NUL-terminated path.
        let created = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) } == 0;
        if !created {
            eprintln!("skipping refuses_a_fifo_without_blocking: mkfifo failed");
            return;
        }
        let fd = open_dir(&dir);
        let err = pin_source(fd.as_raw_fd(), "pipe", 0, &budget()).expect_err("FIFO must be refused");
        assert!(err.is_fallback());
    }

    #[test]
    fn descriptor_budget_is_shared_and_released_with_the_pinned_file() {
        let dir = temp_dir("budget");
        std::fs::write(dir.join("a.pak"), b"a").unwrap();
        std::fs::write(dir.join("b.pak"), b"b").unwrap();
        let fd = open_dir(&dir);
        let budget = FdBudget::new(1);
        let first = pin_source(fd.as_raw_fd(), "a.pak", 1, &budget).expect("first pin");
        assert_eq!(budget.in_use(), 1);
        assert!(
            pin_source(fd.as_raw_fd(), "b.pak", 1, &budget).is_err(),
            "the second pin must be refused while the budget is exhausted"
        );
        drop(first);
        assert_eq!(budget.in_use(), 0);
        assert!(pin_source(fd.as_raw_fd(), "b.pak", 1, &budget).is_ok());
    }

    #[test]
    fn open_beneath_dir_refuses_symlinked_directories() {
        let dir = temp_dir("dirsymlink");
        std::fs::create_dir(dir.join("real")).unwrap();
        symlink(dir.join("real"), dir.join("link")).unwrap();
        let fd = open_dir(&dir);
        assert!(open_beneath_dir(fd.as_raw_fd(), "real").is_ok());
        assert!(open_beneath_dir(fd.as_raw_fd(), "link").is_err());
    }
}
