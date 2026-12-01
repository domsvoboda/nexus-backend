//! Crash-safe unmount.
//!
//! The agreed integration should use FUSE auto-unmount. fuser's `AutoUnmount` requires
//! `allow_other`/`allow_root`, and unprivileged `fusermount3` rejects those unless
//! `/etc/fuse.conf` contains `user_allow_other`; on a stock host the helper must therefore
//! not depend on it. This module provides the same property locally:
//!
//! * the helper forks one watchdog child before starting the FUSE service thread;
//! * the child keeps only a private pipe read end and blocks in `read(2)`;
//! * when the helper exits for any reason (including `SIGKILL`), the kernel delivers EOF
//!   and the child `exec`s the vetted absolute `fusermount3 -u -z -- <mountpoint>`;
//! * a graceful shutdown closes the pipe after unmounting; the watchdog then finds nothing
//!   left to unmount and exits.
//!
//! Between `fork` and `exec` the child only calls async-signal-safe functions
//! (`dup2`, `close_range`, `read`, `execve`, `_exit`), which is what makes the pattern
//! safe in a process that already has threads.

use std::ffi::CString;
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::Path;

/// Environment variable used by fuser to locate the mount helper.
pub(crate) const FUSERMOUNT_ENV: &str = "FUSERMOUNT_PATH";

/// Watchdog that unmounts when the helper disappears.
#[derive(Debug)]
pub(crate) struct UnmountWatchdog {
    write_fd: Option<OwnedFd>,
    child: libc::pid_t,
}

impl UnmountWatchdog {
    /// Start the watchdog for `mountpoint` using the vetted `fusermount` binary.
    pub(crate) fn spawn(fusermount: &Path, mountpoint: &Path) -> io::Result<Self> {
        use std::os::unix::ffi::OsStrExt;

        let fusermount_c = CString::new(fusermount.as_os_str().as_bytes())
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let mountpoint_c = CString::new(mountpoint.as_os_str().as_bytes())
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let arg_unmount = CString::new("-u").expect("static");
        let arg_lazy = CString::new("-z").expect("static");
        let arg_separator = CString::new("--").expect("static");

        // All pointers are built before `fork`, so the child only has to `exec`.
        let argv: [*const libc::c_char; 6] = [
            fusermount_c.as_ptr(),
            arg_unmount.as_ptr(),
            arg_lazy.as_ptr(),
            arg_separator.as_ptr(),
            mountpoint_c.as_ptr(),
            std::ptr::null(),
        ];
        let envp: [*const libc::c_char; 1] = [std::ptr::null()];

        let (read_fd, write_fd) = pipe_cloexec()?;
        // The watchdog runs after the helper is gone; its output is not useful and would
        // otherwise pollute the launcher log with an expected "not found in /etc/mtab"
        // message when the graceful path already unmounted the filesystem.
        let dev_null = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")?;

        // SAFETY: `fork` duplicates the process; the child branch never touches Rust
        // state other than the pre-built C strings, which are plain heap buffers.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(io::Error::last_os_error());
        }
        if pid == 0 {
            // Child: wait for EOF, then exec fusermount. Nothing here may allocate or
            // lock, because other threads existed in the parent at fork time.
            unsafe {
                if read_fd.as_raw_fd() != 3 {
                    libc::dup2(read_fd.as_raw_fd(), 3);
                }
                if dev_null.as_raw_fd() != 1 {
                    libc::dup2(dev_null.as_raw_fd(), 1);
                }
                if dev_null.as_raw_fd() != 2 {
                    libc::dup2(dev_null.as_raw_fd(), 2);
                }
                // Drop every other inherited descriptor (including /dev/fuse); the child
                // must not keep the FUSE connection alive after the helper dies.
                if libc::syscall(libc::SYS_close_range, 4u32, u32::MAX, 0u32) < 0 {
                    for fd in 4..1024 {
                        libc::close(fd);
                    }
                }
                let mut buf = [0u8; 64];
                loop {
                    let rc = libc::read(3, buf.as_mut_ptr().cast(), buf.len());
                    if rc > 0 {
                        continue;
                    }
                    if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
                    {
                        continue;
                    }
                    break;
                }
                libc::close(3);
                libc::execve(fusermount_c.as_ptr(), argv.as_ptr(), envp.as_ptr());
                libc::_exit(127);
            }
        }

        drop(read_fd);
        Ok(Self {
            write_fd: Some(write_fd),
            child: pid,
        })
    }
}

impl Drop for UnmountWatchdog {
    fn drop(&mut self) {
        // Closing the pipe delivers EOF to the watchdog, which unmounts and exits.
        self.write_fd.take();
        let mut status = 0;
        for _ in 0..300 {
            // SAFETY: `waitpid` on our own child.
            let rc = unsafe { libc::waitpid(self.child, &mut status, libc::WNOHANG) };
            if rc == self.child {
                return;
            }
            if rc < 0 {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // SAFETY: the watchdog did not finish in time; kill and reap it.
        unsafe {
            libc::kill(self.child, libc::SIGKILL);
            libc::waitpid(self.child, &mut status, 0);
        }
    }
}

fn pipe_cloexec() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a valid two-element array.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe2` returned two fresh descriptors; ownership is transferred.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

use std::os::fd::AsRawFd;

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn watchdog_unmounts_a_stale_mount_point() {
        // The test only proves the process mechanics: the watchdog must run the given
        // helper with the exact arguments once the pipe closes. A tiny shell script
        // records its argv instead of touching a real mount.
        let dir = std::env::temp_dir().join(format!(
            "nxdlc-watchdog-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let record: PathBuf = dir.join("argv.txt");
        let script: PathBuf = dir.join("fake-fusermount.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n",
                record.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mountpoint = dir.join("mnt");
        {
            let _watchdog = UnmountWatchdog::spawn(&script, &mountpoint).expect("watchdog");
        }

        // The script runs shortly after the drop above; allow a moment for the exec.
        let mut recorded = String::new();
        for _ in 0..100 {
            if let Ok(text) = std::fs::read_to_string(&record) {
                recorded = text;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let args: Vec<&str> = recorded.lines().collect();
        assert_eq!(args, ["-u", "-z", "--", mountpoint.to_str().unwrap()]);
    }
}
