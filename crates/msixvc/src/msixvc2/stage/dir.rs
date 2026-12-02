//! Directory-fd confined staging tree.
//!
//! Every operation is an `*at` call on an already-open directory descriptor, so
//! no path is resolved from the ambient root after `create`.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{
    Dir, FileType, FlockOperation, Mode, OFlags, RenameFlags, Uid, flock, fstat, fsync, mkdirat,
    openat, renameat_with,
};

/// Leaf/component names allowed inside the stage: ASCII, no separators.
fn simple(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Bits that make an entry writable by group or others.
const SHARED_WRITE: Mode = Mode::from_raw_mode(0o022);
const NONOWNER: Mode = Mode::from_raw_mode(0o077);

/// Open an existing entry as a directory without following a link.
const DIR_OPTS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// New private directory/file: owner-only, umask may only narrow it.
const PRIVATE_DIR: Mode = Mode::RUSR.union(Mode::WUSR).union(Mode::XUSR);
const PRIVATE_FILE: Mode = Mode::RUSR.union(Mode::WUSR);

/// Fixed unpublished receipt name, relative to the marker's containing dir.
const PENDING: &str = ".nexus-marker-pending";

fn deny() -> io::Error {
    io::Error::from(io::ErrorKind::PermissionDenied)
}

fn invalid() -> io::Error {
    io::Error::from(io::ErrorKind::InvalidInput)
}

/// Require a real directory on `dev`, owned by `uid` with the given permission bound.
fn check_dir(fd: BorrowedFd<'_>, dev: u64, uid: Uid, forbidden: Mode) -> io::Result<()> {
    let st = fstat(fd).map_err(io::Error::from)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_dev != dev
        || st.st_uid != uid.as_raw()
        || Mode::from_raw_mode(st.st_mode).intersects(forbidden)
    {
        return Err(deny());
    }
    Ok(())
}

/// Reject absolute, empty, `.` and `..` components as defense in depth.
fn validate(rel: &str) -> io::Result<Vec<&str>> {
    if rel.starts_with('/') {
        return Err(invalid());
    }
    let names: Vec<&str> = rel.split('/').collect();
    if names.iter().any(|c| {
        c.is_empty()
            || matches!(*c, "." | "..")
            || c.len() > 255
            || !c
                .bytes()
                .all(|b| (0x20..=0x7e).contains(&b) && !b"\\:<>\"|?*".contains(&b))
    }) {
        return Err(invalid());
    }
    Ok(names)
}

/// An exclusively created, owner-private staging directory.
pub(super) struct StageDir {
    fd: OwnedFd,
    dev: u64,
    uid: Uid,
}

impl StageDir {
    /// Create `leaf` beneath the supplied existing staging parent descriptor.
    pub(super) fn create(parent: &File, leaf: &str) -> io::Result<Self> {
        if !simple(leaf) {
            return Err(invalid());
        }
        let pfd = parent.as_fd();
        let pst = fstat(pfd).map_err(io::Error::from)?;
        let uid = rustix::process::geteuid();
        check_dir(pfd, pst.st_dev, uid, SHARED_WRITE)?;
        // Exclusive by construction: an existing entry makes mkdirat fail with
        // EEXIST; nothing is adopted, replaced or cleaned up.
        mkdirat(pfd, leaf, PRIVATE_DIR).map_err(io::Error::from)?;
        let fd = openat(pfd, leaf, DIR_OPTS, Mode::empty()).map_err(io::Error::from)?;
        check_dir(fd.as_fd(), pst.st_dev, uid, NONOWNER)?;
        Ok(Self {
            fd,
            dev: pst.st_dev,
            uid,
        })
    }

    /// Claim the already pinned empty directory reserved by the launcher.
    /// A failed claim never adopts an old checkpoint or another contender.
    pub(super) fn claim_reserved(reservation: &File) -> io::Result<Self> {
        let fd = openat(reservation, ".", DIR_OPTS, Mode::empty())?;
        let info = fstat(&fd)?;
        let uid = rustix::process::geteuid();
        check_dir(fd.as_fd(), info.st_dev, uid, NONOWNER)?;
        flock(&fd, FlockOperation::NonBlockingLockExclusive)?;
        for entry in Dir::read_from(&fd)? {
            if !matches!(entry?.file_name().to_bytes(), b"." | b"..") {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
        }
        mkdirat(&fd, super::STAGE_METADATA, PRIVATE_DIR)?;
        fsync(&fd)?;
        Ok(Self {
            fd,
            dev: info.st_dev,
            uid,
        })
    }

    /// Descend `normalized_relative_path`, creating missing private
    /// directories, and create a new regular file at the last component.
    pub(super) fn new_file(&self, normalized_relative_path: &str) -> io::Result<File> {
        let names = validate(normalized_relative_path)?;
        let (leaf, dirs) = names.split_last().expect("validated non-empty");
        let owned = self.descend(dirs)?;
        let base: &OwnedFd = owned.as_ref().unwrap_or(&self.fd);
        let flags = OFlags::WRONLY
            .union(OFlags::CREATE)
            .union(OFlags::EXCL)
            .union(OFlags::NOFOLLOW)
            .union(OFlags::CLOEXEC);
        let fd = openat(base, *leaf, flags, PRIVATE_FILE).map_err(io::Error::from)?;
        let st = fstat(&fd).map_err(io::Error::from)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
            || st.st_dev != self.dev
            || st.st_uid != self.uid.as_raw()
            || st.st_nlink != 1
            || Mode::from_raw_mode(st.st_mode).intersects(NONOWNER)
        {
            return Err(deny());
        }
        // Make the new entry durable in its containing directory.
        fsync(base).map_err(io::Error::from)?;
        Ok(File::from(fd))
    }

    /// Atomically publish `relative_path` holding `digest` as its receipt.
    ///
    /// The receipt is written and flushed under a fixed temporary name in the
    /// verified containing directory, then renamed into place without
    /// replacement, so an interruption can never leave a published-but-partial
    /// marker. The only residue is the temporary name, which is never adopted.
    pub(super) fn publish(&self, relative_path: &str, digest: &str) -> io::Result<()> {
        if !simple(digest) {
            return Err(invalid());
        }
        let names = validate(relative_path)?;
        let (leaf, dirs) = names.split_last().expect("validated non-empty");
        let owned = self.descend(dirs)?;
        let base: BorrowedFd<'_> = owned.as_ref().unwrap_or(&self.fd).as_fd();
        let flags = OFlags::WRONLY
            .union(OFlags::CREATE)
            .union(OFlags::EXCL)
            .union(OFlags::NOFOLLOW)
            .union(OFlags::CLOEXEC);
        let tmp = openat(base, PENDING, flags, PRIVATE_FILE).map_err(io::Error::from)?;
        let mut file = File::from(tmp);
        file.write_all(digest.as_bytes()).map_err(io::Error::from)?;
        file.sync_all().map_err(io::Error::from)?;
        renameat_with(base, PENDING, base, *leaf, RenameFlags::NOREPLACE)
            .map_err(io::Error::from)?;
        fsync(base).map_err(io::Error::from)
    }

    /// Walk existing, verified private directories below `self`.
    fn descend(&self, dirs: &[&str]) -> io::Result<Option<OwnedFd>> {
        let mut cur: Option<OwnedFd> = None;
        for name in dirs {
            let base: &OwnedFd = cur.as_ref().unwrap_or(&self.fd);
            match mkdirat(base, *name, PRIVATE_DIR) {
                Ok(()) => {}
                Err(e) if e == rustix::io::Errno::EXIST => {}
                Err(e) => return Err(e.into()),
            }
            let next = openat(base, *name, DIR_OPTS, Mode::empty()).map_err(io::Error::from)?;
            check_dir(next.as_fd(), self.dev, self.uid, NONOWNER)?;
            fsync(base).map_err(io::Error::from)?;
            cur = Some(next);
        }
        Ok(cur)
    }

    /// Flush the staged directory itself; the staging parent's durability is
    /// the caller's barrier.
    pub(super) fn finish(&self) -> io::Result<()> {
        fsync(&self.fd).map_err(io::Error::from)
    }
}
