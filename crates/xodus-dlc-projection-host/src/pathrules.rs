//! Validation of the path vocabulary used by the wire protocol.
//!
//! The controller sends one *relative source path* (inside the trusted source root) and
//! one *relative destination path* (inside the published view) per asset. Both are
//! validated here before anything is opened, pinned or created:
//!
//! * relative, slash separated, normalised (no `.`/`..`, no empty component),
//! * no NUL, no `\`, no `:`, no C0/DEL control characters, no Windows-reserved
//!   `*?"<>|` — such a name cannot appear in a Windows package layout, so seeing it
//!   means the plan is not what the SDK validated,
//! * bounded length (whole path and each component),
//! * no duplicate destination, no destination that is simultaneously a file and a
//!   directory prefix of another destination.

use crate::error::{Error, Result};
use crate::protocol::Row;

/// Maximum accepted length of a root or of a relative path, in bytes (`PATH_MAX - 1`).
pub const MAX_PATH_BYTES: usize = 4095;

/// Maximum accepted length of a single path component, in bytes (`NAME_MAX`).
pub const MAX_COMPONENT_BYTES: usize = 255;

/// Characters that may never appear in a protocol path component.
fn component_char_allowed(ch: char) -> bool {
    if ch.is_control() || ch == '\0' {
        return false;
    }
    !matches!(ch, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
}

fn check_component(component: &str) -> Result<()> {
    if component.is_empty() {
        return Err(Error::fallback("path contains an empty component"));
    }
    if component == "." || component == ".." {
        return Err(Error::fallback(format!(
            "path contains a `{component}` component"
        )));
    }
    if component.len() > MAX_COMPONENT_BYTES {
        return Err(Error::fallback("path component is too long"));
    }
    if let Some(ch) = component.chars().find(|ch| !component_char_allowed(*ch)) {
        return Err(Error::fallback(format!(
            "path component contains the rejected character {ch:?}"
        )));
    }
    Ok(())
}

/// Validate a relative, normalised, slash-separated path.
pub fn validate_relative(label: &str, path: &str) -> Result<()> {
    if path.is_empty() {
        return Err(Error::fallback(format!("{label} path is empty")));
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(Error::fallback(format!("{label} path is too long")));
    }
    if path.starts_with('/') {
        return Err(Error::fallback(format!("{label} path is absolute")));
    }
    if path.ends_with('/') {
        return Err(Error::fallback(format!(
            "{label} path ends with a separator"
        )));
    }
    for component in path.split('/') {
        check_component(component)?;
    }
    Ok(())
}

/// Validate the absolute source root carried by the request.
///
/// The root itself only has to be a well-formed absolute POSIX path; whether it is an
/// allowed root is decided by [`crate::roots::AllowedRoots`].
pub fn validate_root(root: &str) -> Result<()> {
    if root.is_empty() {
        return Err(Error::fallback("source root is empty"));
    }
    if root.len() > MAX_PATH_BYTES {
        return Err(Error::fallback("source root is too long"));
    }
    if !root.starts_with('/') {
        return Err(Error::fallback("source root is not absolute"));
    }
    if root.len() > 1 && root.ends_with('/') {
        return Err(Error::fallback("source root ends with a separator"));
    }
    if root == "/" {
        return Ok(());
    }
    for component in root.trim_start_matches('/').split('/') {
        check_component(component)?;
    }
    Ok(())
}

/// Relative symlink target used to publish `dst` from the view directory.
///
/// The view `XodusDlcMount-<nonce>` and the read-only FUSE mount `.dlc-assets` are
/// siblings directly under the workspace, so the target is a chain of `..` up to the
/// workspace plus the nonce-scoped backing path. A relative link keeps working when the
/// workspace is reached through a different textual path (Wine drive mapping, bind mount,
/// renamed parent) and never points at the installed payload.
pub fn link_target(dst: &str, nonce: &str) -> String {
    let parents = dst.split('/').count().saturating_sub(1);
    let mut target = String::with_capacity(dst.len() + nonce.len() + 3 * (parents + 1) + 13);
    for _ in 0..=parents {
        target.push_str("../");
    }
    target.push_str(crate::tree::ASSETS_MOUNT_NAME);
    target.push('/');
    target.push_str(nonce);
    target.push('/');
    target.push_str(dst);
    target
}

/// Reject duplicate destinations and file/directory conflicts among the destinations.
pub fn check_dst_conflicts(rows: &[Row]) -> Result<()> {
    use std::collections::HashSet;

    let mut files: HashSet<&str> = HashSet::with_capacity(rows.len());
    let mut dirs: HashSet<&str> = HashSet::new();
    for row in rows {
        let dst = row.dst.as_str();
        if files.contains(dst) {
            return Err(Error::fallback(format!(
                "duplicate destination path `{dst}`"
            )));
        }
        if dirs.contains(dst) {
            return Err(Error::fallback(format!(
                "destination `{dst}` is both a file and a directory"
            )));
        }
        files.insert(dst);

        // Walk the ancestors of this destination: any ancestor that is already a file
        // makes the plan ambiguous, every ancestor is recorded as a directory.
        for (idx, byte) in dst.as_bytes().iter().enumerate() {
            if *byte != b'/' {
                continue;
            }
            let prefix = &dst[..idx];
            if files.contains(prefix) {
                return Err(Error::fallback(format!(
                    "destination `{prefix}` is both a file and a directory"
                )));
            }
            dirs.insert(prefix);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(src: &str, dst: &str) -> Row {
        Row {
            src: src.to_string(),
            dst: dst.to_string(),
            expected_size: 1,
        }
    }

    #[test]
    fn accepts_normal_relative_paths() {
        for path in ["a", "a/b", "a/b/c.pak", "Content/Data/level 01.pak", "x.y/z-1_2"] {
            assert!(validate_relative("test", path).is_ok(), "rejected {path}");
        }
    }

    #[test]
    fn rejects_traversal_shapes() {
        for path in [
            "",
            "/abs",
            "a/",
            "a//b",
            "./a",
            "a/./b",
            "..",
            "a/..",
            "../a",
            "a/b/../c",
        ] {
            assert!(
                validate_relative("test", path).is_err(),
                "accepted {path:?}"
            );
        }
    }

    #[test]
    fn rejects_unsafe_characters() {
        for path in [
            "a\\b",
            "C:/x/a",
            "a/b:c",
            "a/\0b",
            "a/b\nc",
            "a/b*c",
            "a/b?c",
            "a/b\"c",
            "a/b<c",
            "a/b>c",
            "a/b|c",
            "a/\u{7f}",
        ] {
            assert!(
                validate_relative("test", path).is_err(),
                "accepted {path:?}"
            );
        }
    }

    #[test]
    fn rejects_overlong_pieces() {
        let long_component = "a".repeat(MAX_COMPONENT_BYTES + 1);
        assert!(validate_relative("test", &long_component).is_err());
        let many = format!("{}/{}", "a".repeat(2000), "b".repeat(2000));
        assert!(validate_relative("test", &many).is_err());
    }

    #[test]
    fn validates_roots() {
        assert!(validate_root("/").is_ok());
        assert!(validate_root("/games/DLC").is_ok());
        assert!(validate_root("/games/Content 1/x").is_ok());
        for bad in ["", "games", "/games/", "/games//x", "/games/../x", "/games/./x"] {
            assert!(validate_root(bad).is_err(), "accepted {bad:?}");
        }
        assert!(validate_root("/x\\y").is_err());
    }

    #[test]
    fn detects_duplicate_and_conflicting_destinations() {
        let ok = vec![row("a", "x/a.pak"), row("b", "x/b.pak"), row("c", "x/d/c.pak")];
        assert!(check_dst_conflicts(&ok).is_ok());

        let duplicate = vec![row("a", "x/a.pak"), row("b", "x/a.pak")];
        assert!(check_dst_conflicts(&duplicate).is_err());

        let file_then_dir = vec![row("a", "x/a"), row("b", "x/a/b.pak")];
        assert!(check_dst_conflicts(&file_then_dir).is_err());

        let dir_then_file = vec![row("b", "x/a/b.pak"), row("a", "x/a")];
        assert!(check_dst_conflicts(&dir_then_file).is_err());
    }

    #[test]
    fn link_target_is_relative_and_scoped_to_the_nonce() {
        assert_eq!(
            link_target("c.pak", "0123456789abcdef0123456789abcdef"),
            "../.dlc-assets/0123456789abcdef0123456789abcdef/c.pak"
        );
        assert_eq!(
            link_target("a/b/c.pak", "0123456789abcdef0123456789abcdef"),
            "../../../.dlc-assets/0123456789abcdef0123456789abcdef/a/b/c.pak"
        );
    }
}
