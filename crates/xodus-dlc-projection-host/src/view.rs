//! The two directories the host owns inside the backend-controlled workspace.
//!
//! * `.dlc-assets` — mount point of the read-only FUSE filesystem.
//! * `XodusDlcMount-<nonce>` — ordinary private writable view directory holding POSIX
//!   symlinks to the read-only FUSE files (plus anything the game itself writes there for
//!   the duration of the session). It never contains a link to the installed payload.
//!
//! Both are created and removed through directory descriptors the host already holds, and
//! removal re-checks the recorded `(device, inode)` identity first. A replaced, renamed or
//! unmounted directory is never deleted, and symlinks inside the view are unlinked, never
//! traversed, so a hostile entry cannot redirect cleanup outside the view.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::diag;
use crate::error::{fallback_io, fatal_io, Error, Result};
use crate::pin::PinnedFile;
use crate::sys;
use crate::tree::{ASSETS_MOUNT_NAME, VIEW_PREFIX};

/// Validate that a path name is a plain relative name usable in `*at` calls.
fn name_cstring(name: &str) -> Result<CString> {
    if name.is_empty() || name.contains('/') || name.contains('\0') {
        return Err(Error::fallback("internal directory name is invalid"));
    }
    CString::new(name).map_err(|_| Error::fallback("internal directory name contains NUL"))
}

/// The backend-controlled workspace directory.
#[derive(Debug)]
pub(crate) struct Workspace {
    path: PathBuf,
    fd: OwnedFd,
    /// Recorded only for diagnostics: the workspace identity must never change.
    #[allow(dead_code)]
    dev: u64,
    #[allow(dead_code)]
    ino: u64,
}

impl Workspace {
    /// Open and validate the workspace directory.
    pub(crate) fn open(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            return Err(Error::fatal(format!(
                "workspace path is not absolute: {}",
                path.display()
            )));
        }
        let text = path
            .to_str()
            .ok_or_else(|| Error::fatal("workspace path is not valid UTF-8"))?;
        let c_path = CString::new(text).map_err(|_| Error::fatal("workspace path contains NUL"))?;
        let fd = sys::openat(
            libc::AT_FDCWD,
            &c_path,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
        )
        .map_err(|err| fatal_io(format!("open workspace {}", path.display()), err))?;
        let st = sys::fstat(fd.as_raw_fd())
            .map_err(|err| fatal_io("stat workspace", err))?;
        if !sys::mode_is_dir(st.st_mode) {
            return Err(Error::fatal("workspace is not a directory"));
        }
        // SAFETY: `geteuid` is always safe.
        let euid = unsafe { libc::geteuid() };
        if st.st_uid != euid {
            return Err(Error::fatal(
                "workspace is not owned by the current user",
            ));
        }
        if st.st_mode as u32 & 0o022 != 0 {
            return Err(Error::fatal(
                "workspace is writable by another user or group",
            ));
        }
        let (dev, ino) = sys::dev_ino(&st);
        Ok(Self {
            path: path.to_path_buf(),
            fd,
            dev,
            ino,
        })
    }

    /// Workspace path.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Raw descriptor of the workspace directory.
    pub(crate) fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    fn open_child(&self, name: &str) -> io::Result<OwnedFd> {
        let c_name = CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        sys::openat(
            self.fd.as_raw_fd(),
            &c_name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
        )
    }

    fn create_and_open(&self, name: &str, mode: u32) -> Result<(OwnedFd, (u64, u64))> {
        let c_name = name_cstring(name)?;
        sys::mkdirat(self.fd.as_raw_fd(), &c_name, mode)
            .map_err(|err| fallback_io(format!("create workspace entry {name}"), err))?;
        let fd = self.open_child(name).map_err(|err| {
            fallback_io(format!("open created workspace entry {name}"), err)
        })?;
        let st = sys::fstat(fd.as_raw_fd()).map_err(|err| fallback_io("stat created entry", err))?;
        Ok((fd, sys::dev_ino(&st)))
    }
}

/// Mount point of the read-only FUSE filesystem.
#[derive(Debug)]
pub(crate) struct MountPoint {
    path: PathBuf,
    /// Held for the lifetime of the mount so the mount point directory stays pinned.
    #[allow(dead_code)]
    fd: OwnedFd,
    dev: u64,
    ino: u64,
}

impl MountPoint {
    /// Create (or reuse an existing empty) `.dlc-assets` directory.
    pub(crate) fn prepare(workspace: &Workspace) -> Result<Self> {
        let name = ASSETS_MOUNT_NAME;
        let c_name = name_cstring(name)?;
        let fd = match sys::mkdirat(workspace.fd.as_raw_fd(), &c_name, 0o700) {
            Ok(()) => workspace
                .open_child(name)
                .map_err(|err| fatal_io("open created FUSE mount point", err))?,
            Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {
                let fd = workspace
                    .open_child(name)
                    .map_err(|err| fatal_io("open existing FUSE mount point", err))?;
                let entries = sys::read_dir_entries(fd.as_raw_fd())
                    .map_err(|err| fatal_io("read FUSE mount point", err))?;
                if !entries.is_empty() {
                    return Err(Error::fatal(format!(
                        "existing {name} directory is not empty; refusing to reuse it"
                    )));
                }
                fd
            }
            Err(err) => return Err(fatal_io("create FUSE mount point", err)),
        };
        let st = sys::fstat(fd.as_raw_fd()).map_err(|err| fatal_io("stat mount point", err))?;
        let (dev, ino) = sys::dev_ino(&st);
        Ok(Self {
            path: workspace.path().join(name),
            fd,
            dev,
            ino,
        })
    }

    /// Mount point path.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Remove the directory again, but only when it is still the one we created.
    pub(crate) fn remove(&self, workspace: &Workspace) -> Result<()> {
        let c_name = name_cstring(ASSETS_MOUNT_NAME)?;
        let st = match sys::fstatat(workspace.fd(), &c_name, libc::AT_SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
            Err(err) => return Err(fatal_io("stat FUSE mount point before removal", err)),
        };
        if sys::dev_ino(&st) != (self.dev, self.ino) {
            diag::note("FUSE mount point was replaced; leaving it alone");
            return Ok(());
        }
        if !sys::mode_is_dir(st.st_mode) {
            diag::note("FUSE mount point is no longer a directory; leaving it alone");
            return Ok(());
        }
        match sys::unlinkat(workspace.fd(), &c_name, libc::AT_REMOVEDIR) {
            Ok(()) => Ok(()),
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            Err(err) => Err(fatal_io("remove FUSE mount point", err)),
        }
    }
}

/// A published writable view directory.
#[derive(Debug)]
pub(crate) struct PublishedView {
    /// Directory name inside the workspace (`XodusDlcMount-<nonce>`).
    pub(crate) name: String,
    /// Absolute path of the view.
    pub(crate) path: PathBuf,
    // Pin the original inode even if the game unlinks the directory. Otherwise
    // a replacement can immediately reuse its device/inode identity.
    anchor: OwnedFd,
    dev: u64,
    ino: u64,
}

/// Create the view directory and one relative symlink per destination.
pub(crate) fn publish(
    workspace: &Workspace,
    nonce: &str,
    assets: &[(String, Arc<PinnedFile>)],
) -> Result<PublishedView> {
    let name = format!("{VIEW_PREFIX}{nonce}");
    let (anchor, (dev, ino)) = workspace.create_and_open(&name, 0o700)?;
    let view = PublishedView {
        path: workspace.path().join(&name),
        name,
        anchor,
        dev,
        ino,
    };

    for (dst, _pinned) in assets {
        if let Err(err) = publish_one(view.anchor.as_raw_fd(), dst, nonce) {
            // The anchor protects the directory identity during rollback too.
            let _ = view.remove(workspace);
            return Err(fallback_io(format!("publish view entry `{dst}`"), err));
        }
    }
    Ok(view)
}

fn publish_one(view_fd: RawFd, dst: &str, nonce: &str) -> io::Result<()> {
    let target = crate::pathrules::link_target(dst, nonce);
    let c_target = CString::new(target).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;

    let components: Vec<&str> = dst.split('/').collect();
    let mut current = sys::dup_fd(view_fd)?;
    for component in &components[..components.len() - 1] {
        let c_component =
            CString::new(*component).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let next = match sys::mkdirat(current.as_raw_fd(), &c_component, 0o755) {
            Ok(()) => sys::openat(
                current.as_raw_fd(),
                &c_component,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                0,
            )?,
            Err(err) if err.raw_os_error() == Some(libc::EEXIST) => sys::openat(
                current.as_raw_fd(),
                &c_component,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                0,
            )?,
            Err(err) => return Err(err),
        };
        current = next;
    }

    let leaf = components[components.len() - 1];
    let c_leaf = CString::new(leaf).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    sys::symlinkat(&c_target, current.as_raw_fd(), &c_leaf)
}

impl PublishedView {
    /// Remove the view directory.
    ///
    /// The removal is identity checked against the directory the host created and never
    /// follows a symlink, including symlinks the game created inside the view.
    pub(crate) fn remove(&self, workspace: &Workspace) -> Result<()> {
        let c_name = name_cstring(&self.name)?;
        let view_fd = match workspace.open_child(&self.name) {
            Ok(fd) => fd,
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
            Err(err) => {
                diag::note(format!(
                    "published view {} could not be opened for removal: {err}",
                    self.path.display()
                ));
                return Ok(());
            }
        };
        let st = sys::fstat(view_fd.as_raw_fd()).map_err(|err| fallback_io("stat view", err))?;
        if sys::dev_ino(&st) != (self.dev, self.ino) {
            diag::note(format!(
                "published view {} was replaced; not removing it",
                self.path.display()
            ));
            return Ok(());
        }

        let view_dev = self.dev;
        remove_children(view_fd.as_raw_fd(), view_dev, &self.path)?;

        // Remove the directory itself, after confirming the name still refers to it.
        let st_now = match sys::fstatat(
            workspace.fd.as_raw_fd(),
            &c_name,
            libc::AT_SYMLINK_NOFOLLOW,
        ) {
            Ok(st) => st,
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
            Err(err) => return Err(fallback_io("stat view before removal", err)),
        };
        if sys::dev_ino(&st_now) != (self.dev, self.ino) {
            diag::note(format!(
                "published view {} was replaced; not removing it",
                self.path.display()
            ));
            return Ok(());
        }
        let mut attempts = 0;
        loop {
            match sys::unlinkat(workspace.fd.as_raw_fd(), &c_name, libc::AT_REMOVEDIR) {
                Ok(()) => return Ok(()),
                Err(err) if err.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
                Err(err) if err.raw_os_error() == Some(libc::ENOTEMPTY) && attempts < 2 => {
                    // A concurrent writer may still be finishing; retry briefly.
                    attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    let _ = remove_children(view_fd.as_raw_fd(), view_dev, &self.path);
                }
                Err(err) => {
                    diag::note(format!(
                        "published view {} could not be removed: {err}",
                        self.path.display()
                    ));
                    return Ok(());
                }
            }
        }
    }
}

/// Remove every entry of an open directory without following symlinks or crossing into a
/// different device (which would mean the game mounted something inside the view).
fn remove_children(dir_fd: RawFd, view_dev: u64, view_path: &Path) -> Result<()> {
    let entries = match sys::read_dir_entries(dir_fd) {
        Ok(entries) => entries,
        Err(err) => {
            diag::note(format!(
                "published view {} could not be listed: {err}",
                view_path.display()
            ));
            return Ok(());
        }
    };
    for (name, st) in entries {
        let c_name = match CString::new(name.clone().into_vec()) {
            Ok(name) => name,
            Err(_) => continue,
        };
        if sys::mode_is_dir(st.st_mode) {
            let child = match sys::openat(
                dir_fd,
                &c_name,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                0,
            ) {
                Ok(fd) => fd,
                Err(_) => continue,
            };
            let child_st = match sys::fstat(child.as_raw_fd()) {
                Ok(st) => st,
                Err(_) => continue,
            };
            if sys::dev_ino(&child_st) != sys::dev_ino(&st) {
                // Replaced between listing and opening: leave it alone.
                continue;
            }
            if child_st.st_dev as u64 != view_dev {
                diag::note("skipping a mount point created inside the published view");
                continue;
            }
            let _ = remove_children(child.as_raw_fd(), view_dev, view_path);
            let after = match sys::fstatat(dir_fd, &c_name, libc::AT_SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                Err(_) => continue,
            };
            if sys::dev_ino(&after) != sys::dev_ino(&child_st) {
                continue;
            }
            let _ = sys::unlinkat(dir_fd, &c_name, libc::AT_REMOVEDIR);
        } else {
            let _ = sys::unlinkat(dir_fd, &c_name, 0);
        }
    }
    Ok(())
}

use std::os::unix::ffi::OsStringExt;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    fn temp_workspace(tag: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!(
            "nxdlc-view-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        // The host requires a private workspace.
        let mut perms = std::fs::metadata(&base).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o700);
        std::fs::set_permissions(&base, perms).unwrap();
        (base.clone(), base.join("ctl.sock"))
    }

    fn pinned(contents: &[u8], tag: &str) -> Arc<PinnedFile> {
        let path = std::env::temp_dir().join(format!(
            "nxdlc-view-src-{tag}-{}-{}.bin",
            std::process::id(),
            contents.len()
        ));
        std::fs::write(&path, contents).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        Arc::new(PinnedFile::for_test(
            file,
            contents.len() as u64,
            SystemTime::UNIX_EPOCH,
        ))
    }

    #[test]
    fn publishes_and_removes_a_view() {
        let (workspace_path, _) = temp_workspace("roundtrip");
        let workspace = Workspace::open(&workspace_path).unwrap();
        let mount = MountPoint::prepare(&workspace).unwrap();
        assert_eq!(mount.path(), workspace_path.join(ASSETS_MOUNT_NAME));

        let assets = vec![
            ("a/b/c.pak".to_string(), pinned(b"abc", "a")),
            ("d.pak".to_string(), pinned(b"d", "b")),
        ];
        let view = publish(&workspace, "0123456789abcdef0123456789abcdef", &assets).unwrap();
        assert!(workspace_path
            .join("XodusDlcMount-0123456789abcdef0123456789abcdef")
            .is_dir());

        let link = std::fs::read_link(view.path.join("a/b/c.pak")).unwrap();
        assert_eq!(
            link,
            PathBuf::from("../../../.dlc-assets/0123456789abcdef0123456789abcdef/a/b/c.pak")
        );

        view.remove(&workspace).unwrap();
        assert!(!view.path.exists());
        let _ = mount;
    }

    #[test]
    fn removal_refuses_a_replaced_directory() {
        let (workspace_path, _) = temp_workspace("replaced");
        let workspace = Workspace::open(&workspace_path).unwrap();
        let assets = vec![("a.pak".to_string(), pinned(b"a", "c"))];
        let view = publish(&workspace, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", &assets).unwrap();

        // Replace the view directory with an unrelated directory of the same name.
        std::fs::remove_dir_all(&view.path).unwrap();
        std::fs::create_dir(&view.path).unwrap();
        std::fs::write(view.path.join("keep.txt"), b"keep me").unwrap();

        let original = sys::fstat(view.anchor.as_raw_fd()).unwrap();
        assert_eq!(original.st_nlink, 0, "anchor must retain the unlinked inode");
        let replacement = workspace.open_child(&view.name).unwrap();
        let replacement = sys::fstat(replacement.as_raw_fd()).unwrap();
        assert_ne!(sys::dev_ino(&original), sys::dev_ino(&replacement));
        view.remove(&workspace).unwrap();
        assert_eq!(std::fs::read(view.path.join("keep.txt")).unwrap(), b"keep me");
    }

    #[test]
    fn removal_unlinks_symlinks_without_following_them() {
        let (workspace_path, _) = temp_workspace("symlink");
        let workspace = Workspace::open(&workspace_path).unwrap();
        let assets = vec![("a.pak".to_string(), pinned(b"a", "d"))];
        let view = publish(&workspace, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", &assets).unwrap();

        // A symlinked directory pointing outside the view must be removed, not traversed.
        let outside = workspace_path.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("important.txt"), b"do not delete").unwrap();
        std::os::unix::fs::symlink(&outside, view.path.join("escape")).unwrap();

        view.remove(&workspace).unwrap();
        assert!(!view.path.exists());
        assert!(outside.join("important.txt").exists());
    }

    #[test]
    fn refuses_non_private_workspace() {
        use std::os::unix::fs::PermissionsExt;
        let (workspace_path, _) = temp_workspace("shared");
        let mut perms = std::fs::metadata(&workspace_path).unwrap().permissions();
        perms.set_mode(0o777);
        std::fs::set_permissions(&workspace_path, perms).unwrap();
        assert!(Workspace::open(&workspace_path).is_err());
    }

    #[test]
    fn refuses_to_reuse_a_non_empty_mount_point() {
        let (workspace_path, _) = temp_workspace("dirty");
        std::fs::create_dir(workspace_path.join(ASSETS_MOUNT_NAME)).unwrap();
        std::fs::write(workspace_path.join(ASSETS_MOUNT_NAME).join("old"), b"x").unwrap();
        let workspace = Workspace::open(&workspace_path).unwrap();
        assert!(MountPoint::prepare(&workspace).is_err());
    }

    #[test]
    fn publish_fails_for_an_existing_view_name() {
        let (workspace_path, _) = temp_workspace("dup");
        let workspace = Workspace::open(&workspace_path).unwrap();
        let nonce = "cccccccccccccccccccccccccccccccc";
        std::fs::create_dir(workspace_path.join(format!("XodusDlcMount-{nonce}"))).unwrap();
        let assets = vec![("a.pak".to_string(), pinned(b"a", "e"))];
        assert!(publish(&workspace, nonce, &assets).is_err());
    }
}
