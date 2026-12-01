//! Thin, auditable wrappers around the few POSIX calls that must be used with exact
//! semantics (`*at` variants, `openat2`, `pread`, ...).
//!
//! Keeping them here makes the trust-sensitive parts of the host easy to review: every
//! path the host touches is either opened relative to a directory descriptor the host
//! already holds, or is an absolute path the host controls itself.

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// `stat` of an open descriptor.
pub(crate) fn fstat(fd: RawFd) -> io::Result<libc::stat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `st` points to a valid, writable `libc::stat`.
    let rc = unsafe { libc::fstat(fd, st.as_mut_ptr()) };
    if rc == 0 {
        // SAFETY: `fstat` succeeded and initialised the structure.
        Ok(unsafe { st.assume_init() })
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `fstatat` with the caller-provided symlink policy.
pub(crate) fn fstatat(dirfd: RawFd, name: &CStr, flags: i32) -> io::Result<libc::stat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `name` is a valid C string and `st` a valid output buffer.
    let rc = unsafe { libc::fstatat(dirfd, name.as_ptr(), st.as_mut_ptr(), flags) };
    if rc == 0 {
        // SAFETY: `fstatat` succeeded and initialised the structure.
        Ok(unsafe { st.assume_init() })
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `openat` returning an owned descriptor.
pub(crate) fn openat(dirfd: RawFd, name: &CStr, flags: i32, mode: u32) -> io::Result<OwnedFd> {
    // SAFETY: `name` is a valid C string; the returned descriptor owns itself.
    let rc = unsafe { libc::openat(dirfd, name.as_ptr(), flags | libc::O_CLOEXEC, mode) };
    if rc >= 0 {
        // SAFETY: `openat` returned a fresh descriptor, ownership is transferred.
        Ok(unsafe { OwnedFd::from_raw_fd(rc) })
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `mkdirat`.
pub(crate) fn mkdirat(dirfd: RawFd, name: &CStr, mode: u32) -> io::Result<()> {
    // SAFETY: `name` is a valid C string.
    let rc = unsafe { libc::mkdirat(dirfd, name.as_ptr(), mode as libc::mode_t) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `symlinkat`. Never follows `target`; the link itself is created.
pub(crate) fn symlinkat(target: &CStr, dirfd: RawFd, name: &CStr) -> io::Result<()> {
    // SAFETY: both arguments are valid C strings.
    let rc = unsafe { libc::symlinkat(target.as_ptr(), dirfd, name.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `unlinkat` with explicit flags (`AT_REMOVEDIR` or 0).
pub(crate) fn unlinkat(dirfd: RawFd, name: &CStr, flags: i32) -> io::Result<()> {
    // SAFETY: `name` is a valid C string.
    let rc = unsafe { libc::unlinkat(dirfd, name.as_ptr(), flags) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Duplicate a descriptor, keeping it private across `exec`.
pub(crate) fn dup_fd(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `fd` is a live descriptor owned by the caller.
    let rc = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if rc >= 0 {
        // SAFETY: fresh descriptor, ownership transferred.
        Ok(unsafe { OwnedFd::from_raw_fd(rc) })
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `statfs` for the given path.
pub(crate) fn statfs(path: &CStr) -> io::Result<libc::statfs> {
    let mut st = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `path` is a valid C string; `st` is a valid output buffer.
    let rc = unsafe { libc::statfs(path.as_ptr(), st.as_mut_ptr()) };
    if rc == 0 {
        // SAFETY: `statfs` succeeded and initialised the structure.
        Ok(unsafe { st.assume_init() })
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `pread` a whole buffer, retrying interruptions and stopping at EOF.
pub(crate) fn pread_full(
    file: &std::fs::File,
    buf: &mut [u8],
    offset: u64,
) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let want = buf.len() - filled;
        let pos = offset.saturating_add(filled as u64);
        if pos > i64::MAX as u64 {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        // SAFETY: the descriptor is owned by `file`, the buffer is valid for `want` bytes.
        let rc = unsafe {
            libc::pread(
                file.as_raw_fd(),
                buf[filled..].as_mut_ptr().cast(),
                want,
                pos as libc::off_t,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            break;
        }
        filled += rc as usize;
    }
    Ok(filled)
}

/// Whether a `stat` mode describes a directory.
pub(crate) fn mode_is_dir(mode: libc::mode_t) -> bool {
    mode & libc::S_IFMT == libc::S_IFDIR
}

/// Whether a `stat` mode describes a regular file.
pub(crate) fn mode_is_reg(mode: libc::mode_t) -> bool {
    mode & libc::S_IFMT == libc::S_IFREG
}

/// Whether a `stat` mode describes a socket.
pub(crate) fn mode_is_sock(mode: libc::mode_t) -> bool {
    mode & libc::S_IFMT == libc::S_IFSOCK
}

/// `(device, inode)` identity pair of a `stat`.
pub(crate) fn dev_ino(st: &libc::stat) -> (u64, u64) {
    (st.st_dev as u64, st.st_ino as u64)
}

/// Read directory entries of an open directory descriptor (excluding `.` and `..`).
pub(crate) fn read_dir_entries(dirfd: RawFd) -> io::Result<Vec<(std::ffi::OsString, libc::stat)>> {
    // `fdopendir` takes ownership of a duplicate, so the caller keeps its descriptor.
    let dup = dup_fd(dirfd)?;
    // SAFETY: `dup` is a valid directory descriptor whose ownership moves into the DIR*.
    let dir = unsafe { libc::fdopendir(dup.as_raw_fd()) };
    let dir = if dir.is_null() {
        return Err(io::Error::last_os_error());
    } else {
        // Ownership of `dup` is now inside `dir`; `closedir` closes it.
        std::mem::forget(dup);
        dir
    };
    // Small RAII shim so early returns still close the stream.
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a live DIR* obtained from `fdopendir`.
            unsafe { libc::closedir(self.0) };
        }
    }
    let _guard = DirGuard(dir);

    let mut out = Vec::new();
    loop {
        // SAFETY: `dir` is a live DIR*; readdir returns a pointer we copy immediately.
        let ent = unsafe { libc::readdir(dir) };
        if ent.is_null() {
            break;
        }
        // SAFETY: `ent` is a valid entry for the duration of this iteration.
        let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        let st = match fstatat(dirfd, name, libc::AT_SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(err) => return Err(err),
        };
        use std::os::unix::ffi::OsStrExt;
        out.push((std::ffi::OsStr::from_bytes(bytes).to_os_string(), st));
    }
    Ok(out)
}
