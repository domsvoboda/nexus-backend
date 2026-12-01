//! Trusted source roots.
//!
//! The controller may project content only from directories it declares up front. The
//! request then supplies the *exact* source root to use, which must be
//!
//! * one of the declared allowed directories itself, or
//! * an immediate child of a declared allowed directory.
//!
//! Matching is tried lexically first (the normal case) and then by canonical path, so a
//! platform whose workspace is reached through a symlinked prefix still matches. The
//! final directory is then opened *relative to the allowed directory descriptor* with
//! `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`, so a path that only looked like an
//! allowed root cannot be substituted with a symlink.
//!
//! Allowed directories that cannot be opened at startup (not installed, removed media,
//! ...) are skipped with a diagnostic instead of failing the host; a request that needs
//! one simply falls back to a copy.

use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Component, Path, PathBuf};

use crate::diag;
use crate::error::{Error, Result};
use crate::pin::open_beneath_dir;

/// One declared allowed directory, kept open for the lifetime of the helper.
#[derive(Debug)]
struct AllowedDir {
    /// Position in the configured list, used only for diagnostics.
    index: usize,
    /// Path as configured by the controller.
    configured: PathBuf,
    /// Canonical form, used only for identity matching.
    canonical: PathBuf,
    /// Open directory descriptor: the trust anchor for every projection.
    fd: OwnedFd,
}

impl AllowedDir {
    fn open_rel(&self, child: Option<&OsStr>) -> Result<ResolvedRoot> {
        match child {
            None => Ok(ResolvedRoot {
                fd: crate::sys::dup_fd(self.fd.as_raw_fd()).map_err(|err| {
                    Error::with_io(
                        crate::error::Kind::Fallback,
                        "duplicate the allowed root descriptor",
                        err,
                    )
                })?,
                canonical: self.canonical.clone(),
                allowed_index: self.index,
                child: false,
            }),
            Some(name) => {
                let name = name.to_str().ok_or_else(|| {
                    Error::fallback("source root child name is not valid UTF-8")
                })?;
                let fd = open_beneath_dir(self.fd.as_raw_fd(), name).map_err(|err| {
                    Error::fallback(format!(
                        "source root could not be opened under its allowed parent: {err}"
                    ))
                })?;
                Ok(ResolvedRoot {
                    fd,
                    canonical: self.canonical.join(name),
                    allowed_index: self.index,
                    child: true,
                })
            }
        }
    }
}

/// Set of declared allowed directories.
#[derive(Debug)]
pub(crate) struct AllowedRoots {
    dirs: Vec<AllowedDir>,
}

impl AllowedRoots {
    /// Open every available allowed directory.
    ///
    /// At least one directory must be usable; individual unavailable directories are
    /// skipped because the controller also declares roots that lazily appear.
    pub(crate) fn open(paths: &[PathBuf]) -> Result<Self> {
        let mut dirs = Vec::new();
        for (index, path) in paths.iter().enumerate() {
            if !path.is_absolute() {
                return Err(Error::fatal(format!(
                    "allowed directory is not absolute: {}",
                    path.display()
                )));
            }
            match open_directory(path) {
                Ok(fd) => {
                    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
                    dirs.push(AllowedDir {
                        index,
                        configured: path.clone(),
                        canonical,
                        fd,
                    });
                }
                Err(err) => {
                    diag::note(format!(
                        "allowed directory {} is unavailable and will not be trusted: {err}",
                        path.display()
                    ));
                }
            }
        }
        if dirs.is_empty() {
            return Err(Error::fatal(
                "no allowed directory could be opened for licensed DLC projection",
            ));
        }
        Ok(Self { dirs })
    }

    /// Number of usable allowed directories (diagnostics and tests).
    #[allow(dead_code)]
    pub(crate) fn len(&self) -> usize {
        self.dirs.len()
    }

    /// Resolve the request root against the trusted allowed directories.
    pub(crate) fn resolve(&self, root: &str) -> Result<ResolvedRoot> {
        let root_path = Path::new(root);
        if !root_path.is_absolute() {
            return Err(Error::fallback("source root is not absolute"));
        }

        for dir in &self.dirs {
            match relative_within(root_path, &dir.configured) {
                Match::Same => return dir.open_rel(None),
                Match::Child(name) => return dir.open_rel(Some(&name)),
                Match::No => {}
            }
        }

        // Canonical fallback: tolerate a workspace that is reached through a different
        // textual prefix while still requiring the same physical directory.
        if let Ok(canonical) = std::fs::canonicalize(root_path) {
            for dir in &self.dirs {
                if canonical == dir.canonical {
                    return dir.open_rel(None);
                }
                if canonical.parent() == Some(dir.canonical.as_path()) {
                    if let Some(name) = canonical.file_name() {
                        return dir.open_rel(Some(name));
                    }
                }
            }
        }

        Err(Error::fallback(format!(
            "source root `{root}` is outside the declared allowed directories"
        )))
    }
}

/// A root directory the request is allowed to read from.
#[derive(Debug)]
pub(crate) struct ResolvedRoot {
    /// Open directory descriptor used as the trust anchor for all source opens.
    pub(crate) fd: OwnedFd,
    /// Canonical path (diagnostics only).
    pub(crate) canonical: PathBuf,
    /// Index of the allowed directory this root belongs to.
    pub(crate) allowed_index: usize,
    /// Whether the root is an immediate child of the allowed directory.
    pub(crate) child: bool,
}

impl ResolvedRoot {
    /// Human readable description used for diagnostics only.
    pub(crate) fn describe(&self) -> String {
        format!(
            "{} (allowed root #{}, immediate child: {})",
            self.canonical.display(),
            self.allowed_index,
            self.child
        )
    }
}

enum Match {
    Same,
    Child(OsString),
    No,
}

/// Lexical relation of `root` to `base`, both absolute.
fn relative_within(root: &Path, base: &Path) -> Match {
    let root_components = normal_components(root);
    let base_components = normal_components(base);
    if root_components.len() < base_components.len() {
        return Match::No;
    }
    if root_components[..base_components.len()] != base_components[..] {
        return Match::No;
    }
    match root_components.len() - base_components.len() {
        0 => Match::Same,
        1 => match root_components.last().expect("non-empty") {
            Component::Normal(name) => Match::Child(name.to_os_string()),
            _ => Match::No,
        },
        _ => Match::No,
    }
}

fn normal_components(path: &Path) -> Vec<Component<'_>> {
    path.components()
        .filter(|component| !matches!(component, Component::CurDir))
        .collect()
}

/// Open an absolute directory path without following a symlink in the final component.
fn open_directory(path: &Path) -> io::Result<OwnedFd> {
    // Configured allowed directories are trusted; symlinks in their own path are followed
    // once here, and the resulting descriptor (not its text) is the trust anchor.
    let text = path
        .to_str()
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
    let c_path = CString::new(text).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    crate::sys::openat(
        libc::AT_FDCWD,
        &c_path,
        libc::O_RDONLY | libc::O_DIRECTORY,
        0,
    )
}

/// Raw descriptor helper used by tests.
#[allow(dead_code)]
pub(crate) fn root_fd(root: &ResolvedRoot) -> RawFd {
    root.fd.as_raw_fd()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn temp_dir(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "nxdlc-roots-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn matches_same_root_and_immediate_child_only() {
        let base = PathBuf::from("/games/DLC");
        assert!(matches!(relative_within(&base, &base), Match::Same));
        assert!(matches!(
            relative_within(Path::new("/games/DLC/Content"), &base),
            Match::Child(_)
        ));
        assert!(matches!(
            relative_within(Path::new("/games/DLC/Content/Package"), &base),
            Match::No
        ));
        assert!(matches!(
            relative_within(Path::new("/games/Other"), &base),
            Match::No
        ));
        assert!(matches!(
            relative_within(Path::new("/games"), &base),
            Match::No
        ));
        // `/games/DLC/../Other` is not normalised and must not match as a child.
        assert!(matches!(
            relative_within(Path::new("/games/DLC/../Other"), &base),
            Match::No
        ));
    }

    #[test]
    fn resolves_the_root_itself_and_an_immediate_child() {
        let dir = temp_dir("resolve");
        let root = dir.join("DLC");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("payload.pak"), b"payload").unwrap();

        let roots = AllowedRoots::open(&[root.clone()]).expect("allowed root");
        let same = roots.resolve(root.to_str().unwrap()).expect("same root");
        assert!(crate::sys::fstat(crate::roots::root_fd(&same)).is_ok());

        let roots = AllowedRoots::open(&[dir.clone()]).expect("allowed root");
        let child = roots
            .resolve(root.to_str().unwrap())
            .expect("immediate child");
        assert!(child.child);
        assert!(crate::sys::fstat(crate::roots::root_fd(&child)).is_ok());

        // Deeper than an immediate child is refused.
        let deeper = dir.join("DLC/Package");
        std::fs::create_dir(&deeper).unwrap();
        assert!(roots.resolve(deeper.to_str().unwrap()).is_err());

        // A completely unrelated directory is refused.
        let other = temp_dir("other");
        assert!(roots.resolve(other.to_str().unwrap()).is_err());
    }

    #[test]
    fn refuses_a_symlinked_child_root() {
        let dir = temp_dir("symlink");
        let real = dir.join("real");
        std::fs::create_dir(&real).unwrap();
        let link = dir.join("link");
        symlink(&real, &link).unwrap();

        let roots = AllowedRoots::open(&[dir.clone()]).expect("allowed root");
        assert!(roots.resolve(real.to_str().unwrap()).is_ok());
        assert!(
            roots.resolve(link.to_str().unwrap()).is_err(),
            "a symlinked source root must not be accepted"
        );
    }

    #[test]
    fn skips_missing_allowed_directories() {
        let dir = temp_dir("missing");
        let present = dir.join("present");
        std::fs::create_dir(&present).unwrap();
        let missing = dir.join("missing");
        let roots = AllowedRoots::open(&[missing, present.clone()]).expect("one usable root");
        assert_eq!(roots.len(), 1);
        assert!(roots.resolve(present.to_str().unwrap()).is_ok());
    }
}
