//! Bounded filesystem safety and atomic commit for the portable credential store.
//!
//! All directory/file access goes through `*at` syscalls rooted at an
//! `O_DIRECTORY` handle, so a path can never escape the owned root even if a
//! component is swapped for a symlink concurrently. Every open uses
//! `O_NOFOLLOW`; every existing object must be a regular file/dir, owned by the
//! effective UID, with no group/other permission bits and (for files) a link
//! count of 1.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::error::{Error, ErrorKind, Result};

pub(crate) const DIR_MODE: u32 = 0o700;
pub(crate) const FILE_MODE: u32 = 0o600;
pub(crate) const KEY_FILE: &str = "identity.key";
pub(crate) const LOCK_FILE: &str = "store.lock";
pub(crate) const CIPHER_DIR: &str = "ciphertext";
const RECORD_PREFIX: &str = "rec-";
/// Hard cap on records per profile, checked before the listing grows.
const MAX_RECORDS: usize = 100_000;

fn cstr(name: &str) -> Result<CString> {
    CString::new(name).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn check_meta(meta: &std::fs::Metadata, want_file: bool) -> Result<()> {
    if meta.uid() != euid() || meta.mode() & 0o077 != 0 {
        return Err(Error::new(ErrorKind::UnsafeLayout));
    }
    if want_file {
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(Error::new(ErrorKind::UnsafeLayout));
        }
    } else if !meta.is_dir() {
        return Err(Error::new(ErrorKind::UnsafeLayout));
    }
    Ok(())
}

fn path_cstr(path: &Path) -> Result<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes()).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// An owned, validated directory handle used as the root for relative operations.
pub(crate) struct Dir {
    file: File,
}

impl Dir {
    /// Open an existing directory by absolute path.
    ///
    /// Scope of the guarantee: the FINAL component is opened with `O_NOFOLLOW`
    /// and checked (owned by us, no group/other bits). Intermediate components are
    /// resolved by the kernel and may contain symlinks — `O_NOFOLLOW` does not
    /// cover them. The caller must therefore pass a trusted, stable profile path
    /// (the normal same-UID case this crate accepts); no all-ancestor protection
    /// is claimed. Once opened, every child operation is anchored to this FD with
    /// `*at` calls plus `O_NOFOLLOW`, and cannot escape it.
    pub(crate) fn open_existing(path: &Path) -> Result<Self> {
        let p = path_cstr(path)?;
        let raw = unsafe {
            libc::open(
                p.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            let code = errno();
            let kind = match code {
                libc::ENOENT => ErrorKind::Unavailable,
                libc::ELOOP | libc::ENOTDIR => ErrorKind::UnsafeLayout,
                _ => ErrorKind::Io,
            };
            return Err(Error::with_os(kind, code));
        }
        // SAFETY: `raw` is a fresh, valid, owned descriptor.
        let file = unsafe { File::from_raw_fd(raw) };
        check_meta(&file.metadata().map_err(Error::from_io)?, false)?;
        Ok(Self { file })
    }

    /// Duplicate the directory descriptor so short reads can happen outside the
    /// store's in-process mutex.
    pub(crate) fn try_clone(&self) -> Result<Dir> {
        let fd = unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return Err(Error::with_os(ErrorKind::Io, errno()));
        }
        // SAFETY: `fd` is a fresh descriptor we now own.
        Ok(Dir { file: unsafe { File::from_raw_fd(fd) } })
    }

    /// Create `name` (0700) inside this directory, or accept a validated one.
    pub(crate) fn child_dir(&self, name: &str) -> Result<Dir> {
        let n = cstr(name)?;
        let rc = unsafe { libc::mkdirat(self.file.as_raw_fd(), n.as_ptr(), DIR_MODE) };
        if rc != 0 {
            let code = errno();
            if code != libc::EEXIST {
                return Err(Error::with_os(ErrorKind::Io, code));
            }
        }
        self.open_child_dir(name)
    }

    /// Read paths must not attempt mkdir, even for an existing directory.
    pub(crate) fn open_child_dir(&self, name: &str) -> Result<Dir> {
        let n = cstr(name)?;
        let raw = unsafe {
            libc::openat(
                self.file.as_raw_fd(),
                n.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            let code = errno();
            let kind = if matches!(code, libc::ELOOP | libc::ENOTDIR | libc::EACCES) {
                ErrorKind::UnsafeLayout
            } else {
                ErrorKind::Io
            };
            return Err(Error::with_os(kind, code));
        }
        // SAFETY: fresh valid descriptor.
        let file = unsafe { File::from_raw_fd(raw) };
        check_meta(&file.metadata().map_err(Error::from_io)?, false)?;
        Ok(Dir { file })
    }

    /// Open an existing regular file for reading. `Ok(None)` when absent.
    pub(crate) fn open_existing_file(&self, name: &str) -> Result<Option<File>> {
        let n = cstr(name)?;
        // O_NONBLOCK is essential: without it, O_RDONLY on a FIFO blocks until a
        // writer appears, i.e. before any type check could reject it. With it, a
        // FIFO open returns immediately and the fstat below rejects the object.
        let raw = unsafe {
            libc::openat(
                self.file.as_raw_fd(),
                n.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if raw < 0 {
            let code = errno();
            return match code {
                libc::ENOENT => Ok(None),
                libc::ELOOP | libc::EISDIR | libc::ENOTDIR => {
                    Err(Error::with_os(ErrorKind::UnsafeLayout, code))
                }
                // A FIFO with no writer may surface as ENXIO on some systems.
                libc::ENXIO => Err(Error::new(ErrorKind::UnsafeLayout)),
                _ => Err(Error::with_os(ErrorKind::Io, code)),
            };
        }
        // SAFETY: raw is a fresh, valid, owned descriptor.
        let file = unsafe { File::from_raw_fd(raw) };
        check_meta(&file.metadata().map_err(Error::from_io)?, true)?;
        // Regular file accepted: clear O_NONBLOCK for ordinary read semantics.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(Error::with_os(ErrorKind::Io, errno()));
        }
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
            return Err(Error::with_os(ErrorKind::Io, errno()));
        }
        Ok(Some(file))
    }

    /// Create a brand-new file exclusively (0600). `O_EXCL` never follows an
    /// existing symlink, so this cannot be redirected to a victim path.
    pub(crate) fn create_exclusive_file(&self, name: &str) -> Result<File> {
        let n = cstr(name)?;
        let raw = unsafe {
            libc::openat(
                self.file.as_raw_fd(),
                n.as_ptr(),
                libc::O_WRONLY
                    | libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC,
                FILE_MODE as libc::c_uint,
            )
        };
        if raw < 0 {
            let code = errno();
            let kind = match code {
                libc::EEXIST | libc::EACCES | libc::ELOOP => ErrorKind::UnsafeLayout,
                _ => ErrorKind::Io,
            };
            return Err(Error::with_os(kind, code));
        }
        // SAFETY: fresh valid descriptor.
        let file = unsafe { File::from_raw_fd(raw) };
        if unsafe { libc::fchmod(file.as_raw_fd(), FILE_MODE as libc::mode_t) } != 0 {
            let code = errno();
            return Err(Error::with_os(ErrorKind::Io, code));
        }
        Ok(file)
    }

    /// True if `name` exists as a directory (never follows a symlink). Uses an
    /// O_DIRECTORY probe so a regular file or symlink at that name is reported
    /// as unsafe rather than "absent".
    pub(crate) fn dir_exists(&self, name: &str) -> Result<bool> {
        let n = cstr(name)?;
        let raw = unsafe {
            libc::openat(
                self.file.as_raw_fd(),
                n.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw >= 0 {
            // SAFETY: fresh, valid, owned descriptor.
            let f = unsafe { File::from_raw_fd(raw) };
            check_meta(&f.metadata().map_err(Error::from_io)?, false)?;
            return Ok(true);
        }
        match errno() {
            libc::ENOENT => Ok(false),
            libc::ELOOP | libc::ENOTDIR => Err(Error::new(ErrorKind::UnsafeLayout)),
            code => Err(Error::with_os(ErrorKind::Io, code)),
        }
    }

    /// True if `name` exists as a safe regular file (never follows symlinks).
    pub(crate) fn file_exists(&self, name: &str) -> Result<bool> {
        Ok(self.open_existing_file(name)?.is_some())
    }

    /// Read a whole regular file, refusing to allocate more than `limit` bytes.
    pub(crate) fn read_bounded(&self, name: &str, limit: u64) -> Result<Option<Vec<u8>>> {
        use std::io::Read;
        let Some(mut file) = self.open_existing_file(name)? else {
            return Ok(None);
        };
        let size = file.metadata().map_err(Error::from_io)?.len();
        if size > limit {
            return Err(Error::new(ErrorKind::CorruptRecord));
        }
        let mut buf = Vec::with_capacity(size as usize);
        (&mut file)
            .take(limit + 1)
            .read_to_end(&mut buf)
            .map_err(Error::from_io)?;
        if buf.len() as u64 > limit {
            return Err(Error::new(ErrorKind::CorruptRecord));
        }
        Ok(Some(buf))
    }

    /// Count record files (names beginning with `rec-`) without reading them.
    pub(crate) fn list_entries(&self) -> Result<Vec<String>> {
        // Open an INDEPENDENT file description for the scan.
        //
        // dup()/F_DUPFD_CLOEXEC would share this descriptor's open file
        // description, and therefore its directory offset: a repeated scan of the
        // same `Dir` handle would then resume at the old offset and could wrongly
        // report an empty directory. Re-opening "." relative to this directory
        // descriptor creates a separate OFD, so the scan always starts at the
        // beginning.
        let scan_fd = unsafe {
            libc::openat(
                self.file.as_raw_fd(),
                c".".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if scan_fd < 0 {
            return Err(Error::with_os(ErrorKind::Io, errno()));
        }
        // SAFETY: scan_fd is a fresh, independent, owned descriptor.
        let owned = unsafe { File::from_raw_fd(scan_fd) };
        let stream = unsafe { libc::fdopendir(owned.as_raw_fd()) };
        if stream.is_null() {
            // fdopendir failed: `owned` still owns the fd and closes it here.
            let code = errno();
            drop(owned);
            return Err(Error::with_os(ErrorKind::Io, code));
        }
        // fdopendir SUCCEEDED, so it now owns the descriptor and `closedir`
        // below releases it. Forget the `File` so it does not close it twice.
        std::mem::forget(owned);

        let mut out = Vec::new();
        let mut failed = None;
        loop {
            // Distinguish "end of stream" from "read error": readdir returning
            // NULL is ambiguous, so reset errno first and inspect it on NULL.
            unsafe { *libc::__errno_location() = 0 };
            let entry = unsafe { libc::readdir(stream) };
            if entry.is_null() {
                let code = errno();
                if code != 0 {
                    // A scan failure must never look like an empty store: that
                    // would turn a missing-key decision into a false "no data".
                    failed = Some(code);
                }
                break;
            }
            // SAFETY: valid dirent for the lifetime of this iteration.
            let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
            let name = String::from_utf8_lossy(name.to_bytes()).into_owned();
            if name.starts_with(RECORD_PREFIX) {
                out.push(name);
            }
            if out.len() > MAX_RECORDS {
                failed = Some(libc::EOVERFLOW);
                break;
            }
        }
        unsafe { libc::closedir(stream) };
        match failed {
            Some(code) => Err(Error::with_os(ErrorKind::Io, code)),
            None => Ok(out),
        }
    }

    /// Atomically replace `name` with `bytes` (same-dir unique temp, fsync,
    /// rename, fsync dir). Refuses an existing symlink/non-regular target.
    pub(crate) fn write_atomic(&self, name: &str, bytes: &[u8]) -> Result<()> {
        self.refuse_unsafe_target(name)?;
        self.atomic_commit(name, bytes)
    }

    /// Atomically publish `name` intended to be new.
    ///
    /// NOT an independent no-replace primitive: `rename(2)` silently replaces an
    /// existing target, and there is no portable atomic no-clobber rename here.
    /// Callers must serialize this call with the cross-process mutation guard
    /// after checking existence (that is what key provisioning does). Kept
    /// separate from `write_atomic` only so the intent is explicit at call sites.
    pub(crate) fn publish_intended_new(&self, name: &str, bytes: &[u8]) -> Result<()> {
        self.refuse_unsafe_target(name)?;
        self.atomic_commit(name, bytes)
    }

    fn atomic_commit(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let temp = format!(".tmp-{}-{}", std::process::id(), crate::format::rand_hex8()?);
        let mut file = self.create_exclusive_file(&temp)?;
        if let Err(e) = write_and_sync(&mut file, bytes) {
            drop(file);
            let _ = self.unlink(&temp);
            return Err(e);
        }
        drop(file);
        let n = cstr(name)?;
        let t = cstr(&temp)?;
        if unsafe { libc::renameat(self.file.as_raw_fd(), t.as_ptr(), self.file.as_raw_fd(), n.as_ptr()) } != 0
        {
            // Rename failed: the previous target (if any) is unchanged.
            let code = errno();
            let _ = self.unlink(&temp);
            return Err(Error::with_os(ErrorKind::CommitFailed, code));
        }
        // The rename has HAPPENED. A later failure must not be reported as
        // "target untouched"; just propagate it as a post-commit failure.
        if let Err(e) = self.sync_dir() {
            return Err(Error::with_os(
                ErrorKind::CommitFailed,
                e.os_code().unwrap_or(0),
            ));
        }
        Ok(())
    }

    /// Refuse to overwrite anything that exists but is not a safe regular file
    /// (symlink, fifo, directory, foreign-owned, group-readable, multi-link).
    fn refuse_unsafe_target(&self, name: &str) -> Result<()> {
        if self.open_existing_file(name)?.is_some() {
            return Ok(());
        }
        let n = cstr(name)?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::fstatat(self.file.as_raw_fd(), n.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
        if rc == 0 {
            // Something is there that our safety-filtered open rejected.
            return Err(Error::new(ErrorKind::UnsafeLayout));
        }
        let code = errno();
        if code == libc::ENOENT {
            Ok(())
        } else {
            Err(Error::with_os(ErrorKind::Io, code))
        }
    }

    fn unlink(&self, name: &str) -> Result<()> {
        let n = cstr(name)?;
        if unsafe { libc::unlinkat(self.file.as_raw_fd(), n.as_ptr(), 0) } != 0 {
            let code = errno();
            if code != libc::ENOENT {
                return Err(Error::with_os(ErrorKind::Io, code));
            }
        }
        Ok(())
    }

    /// Remove `name` only if it is a safe regular file. Returns whether removed.
    pub(crate) fn remove_regular(&self, name: &str) -> Result<bool> {
        if self.open_existing_file(name)?.is_none() {
            // Absent is success; an unsafe object is NOT removed and is reported.
            self.refuse_unsafe_target(name)?;
            return Ok(false);
        }
        self.unlink(name)?;
        self.sync_dir()?;
        Ok(true)
    }

    /// Sync directory metadata after a rename/unlink.
    ///
    /// EINVAL/ENOTSUP means the filesystem cannot fsync a directory here. That is
    /// tolerated so ordinary operation works, but it means the previous namespace
    /// change is NOT proven crash-durable — callers must not infer full durability
    /// from a successful return.
    fn sync_dir(&self) -> Result<()> {
        if unsafe { libc::fsync(self.file.as_raw_fd()) } != 0 {
            let code = errno();
            if matches!(code, libc::EINVAL | libc::ENOTSUP) {
                return Ok(());
            }
            return Err(Error::with_os(ErrorKind::CommitFailed, code));
        }
        Ok(())
    }
}

/// Create `path` as a directory with mode 0700 (empty or already existing).
///
/// The final component is created with the requested mode atomically; as with
/// every path-based operation here, intermediate components are kernel-resolved
/// and the caller must supply a trusted stable path.
pub(crate) fn create_dir_0700(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mut b = std::fs::DirBuilder::new();
    b.mode(DIR_MODE);
    match b.create(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(Error::from_io(e)),
    }
}

fn write_and_sync(file: &mut File, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    file.write_all(bytes).map_err(Error::from_io)?;
    file.flush().map_err(Error::from_io)?;
    file.sync_all()
        .map_err(|e| Error::with_os(ErrorKind::CommitFailed, e.raw_os_error().unwrap_or(0)))
}
