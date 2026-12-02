//! Validated install path set for the Xbox PC file namespace.
//!
//! Everything here is pure: no filesystem, no network, no profile inspection. The
//! input is the set of relative paths a package declares; the output is the same
//! paths in order, normalized to `/` separators, after checking the set for lexical
//! aliases in the supported Windows path profile. No on-disk identity is assumed.
//!
//! # What is enforced
//!
//! * Segments must be non-empty and neither `.` nor `..`; no leading, trailing or
//!   doubled separators; no drive prefix, absolute or UNC/device form, and no NTFS
//!   alternate data stream (`:` anywhere after normalization).
//! * Only `\` is rewritten to `/` (Windows-authored declarations). A path may not mix
//!   both separators, because `a\b` and `a/b` name the same file and mixed input only
//!   creates alias ambiguity.
//! * Each segment must not end in a space or dot (NTFS silently strips both), must not
//!   be a reserved device name — bare, with any extension, or as `COM1`…`COM9`/`LPT1`…
//!   `LPT9` including superscript digits — and must not contain NUL, control or the
//!   reserved `<>"|?*` characters.
//! * No segment at any depth may enter the `.nexus-*` / `.xodus-*` internal artifact
//!   namespaces.
//! * Two paths may not collide under ASCII case folding, and a file may not also be a
//!   directory (either declaration order).
//! * Unsupported Unicode fails closed: this first profile accepts printable ASCII plus
//!   space inside a name only. A declared name outside that set is rejected rather
//!   than guessed at — the exact real-world name alphabet arrives with the actual
//!   package names, and widening the profile is a deliberate change here.
//! * The set is bounded to [`MAX_PATHS`] entries, [`MAX_PATH_BYTES`] per path and
//!   [`MAX_SEGMENT_BYTES`] per segment. Any future writer must independently enforce
//!   destination identity, no-follow traversal, filesystem limits and short-name aliases.
//!
//! [`PathError`] is `Copy` and carries no path fragment, so a rejected package cannot
//! smuggle names into logs or diagnostics.

use std::collections::HashMap;

/// Upper bound on the number of declared paths in one install set.
pub const MAX_PATHS: usize = 100_000;
/// Upper bound on one normalized path, in bytes.
pub const MAX_PATH_BYTES: usize = 255;
/// Upper bound on one normalized path segment, in bytes.
pub const MAX_SEGMENT_BYTES: usize = 255;

/// Reasons a declared install path set is rejected.
///
/// Deliberately name-free: mapping a rejection to a path would put package-controlled
/// text into caller logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathError {
    /// More than [`MAX_PATHS`] entries.
    TooManyPaths,
    /// Empty, whitespace-only or structurally empty path.
    EmptyPath,
    /// Path or segment exceeds the length bound.
    TooLong,
    /// Empty, `.` or `..` segment, or a doubled separator.
    BadSegment,
    /// Leading or trailing separator (absolute or dangling).
    BadSeparator,
    /// Drive prefix, UNC or device namespace.
    Absolute,
    /// `\` and `/` both appear in the same path.
    MixedSeparators,
    /// Alternate data stream (`:`) or a character outside the accepted profile.
    BadCharacter,
    /// Segment ends in a space or dot.
    TrailingSpaceOrDot,
    /// Reserved Windows device name (`CON`, `NUL`, `COM1`, `LPT1`, … and `…d` forms).
    ReservedName,
    /// NUL or control character.
    ControlCharacter,
    /// `.nexus-*` or `.xodus-*` internal namespace.
    InternalNamespace,
    /// Two paths differ only by ASCII case.
    CaseCollision,
    /// The same path is declared twice.
    Duplicate,
    /// A path is also declared as a directory prefix of another.
    FileDirectoryConflict,
}

/// Validates and normalizes a declared install path set.
///
/// On success the returned vector is the input, one-to-one and in order, with every
/// `\` replaced by `/`. The returned set is free of case-folding collisions, exact
/// duplicates and file/directory prefix conflicts.
pub(super) fn validate_paths(paths: &[String]) -> Result<Vec<String>, PathError> {
    if paths.len() > MAX_PATHS {
        return Err(PathError::TooManyPaths);
    }
    let mut out = Vec::with_capacity(paths.len());
    // One ASCII-folded key per path: catches aliases, and its position in `out` points
    // back at the accepted spelling, so a byte-identical repeat is told apart from a
    // mere case alias without a second set. Each path costs one entry regardless of
    // depth, so memory is O(paths); the file/directory scan is the O(total segments) part.
    let mut folded = HashMap::<String, usize>::with_capacity(paths.len());
    for path in paths {
        let normalized = normalize(path)?;
        let mut key = normalized.clone();
        key.make_ascii_lowercase();
        if let Some(&index) = folded.get(&key) {
            return Err(if out[index] == normalized {
                PathError::Duplicate
            } else {
                PathError::CaseCollision
            });
        }
        folded.insert(key, out.len());
        out.push(normalized);
    }
    // Any strict directory prefix of a path that is also a file makes the materialized
    // namespace ambiguous (`a/b` cannot coexist with file `a`). Testing every declared
    // path against the set covers both declaration orders without sorting.
    for path in &out {
        let mut end = 0;
        while let Some(pos) = path[end..].find('/') {
            end += pos;
            if folded.contains_key(&path[..end].to_ascii_lowercase()) {
                return Err(PathError::FileDirectoryConflict);
            }
            end += 1;
        }
    }
    // Directory prefixes are directories, not files: the same directory may not be
    // spelled two ways (`Dir/a` + `dir/b`), or both land in one NTFS directory under two
    // case variants. Repeats with the identical spelling are the normal case.
    let mut dirs: HashMap<String, &str> = HashMap::with_capacity(out.len());
    for path in &out {
        let mut end = 0;
        while let Some(pos) = path[end..].find('/') {
            end += pos;
            let spelling = &path[..end];
            let key = spelling.to_ascii_lowercase();
            if let Some(first) = dirs.get(&key).copied() {
                if first != spelling {
                    return Err(PathError::CaseCollision);
                }
            } else {
                dirs.insert(key, spelling);
            }
            end += 1;
        }
    }
    Ok(out)
}

/// Validates one path and returns it with `/` separators.
fn normalize(path: &str) -> Result<String, PathError> {
    if path.is_empty() {
        return Err(PathError::EmptyPath);
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(PathError::TooLong);
    }
    if !path.bytes().any(|b| b == b'\\') {
        return normalize_slash(path);
    }
    if path.bytes().any(|b| b == b'/') {
        return Err(PathError::MixedSeparators);
    }
    normalize_slash(&path.replace('\\', "/"))
}

/// Structural, per-segment and conflict-free checks for an already `/`-separated path.
fn normalize_slash(path: &str) -> Result<String, PathError> {
    if path.len() > MAX_PATH_BYTES {
        return Err(PathError::TooLong);
    }
    // A leading or trailing separator yields an empty first/last segment; without it
    // every empty segment is a doubled separator.
    if path.starts_with('/') || path.ends_with('/') {
        return Err(PathError::BadSeparator);
    }
    for segment in path.split('/') {
        if segment.len() > MAX_SEGMENT_BYTES {
            return Err(PathError::TooLong);
        }
        check_segment(segment)?;
    }
    Ok(path.to_owned())
}

/// Everything a single segment must satisfy, independent of its position.
fn check_segment(segment: &str) -> Result<(), PathError> {
    if segment.is_empty() || segment == "." || segment == ".." {
        return Err(PathError::BadSegment);
    }
    // Segments never contain `/` here, so `//` (UNC/device) is gone by construction.
    // Any remaining colon is a drive prefix (`C:`), a device namespace escape or an
    // NTFS alternate data stream; all three are rejected the same way.
    if segment.contains(':') {
        return Err(PathError::Absolute);
    }
    if segment.ends_with(' ') || segment.ends_with('.') {
        return Err(PathError::TrailingSpaceOrDot);
    }
    for &b in segment.as_bytes() {
        if b < 0x20 || b == 0x7f {
            return Err(PathError::ControlCharacter);
        }
        // Printable ASCII plus the internal space accepted above. Non-ASCII bytes fail
        // closed (see the module note on the finite first profile).
        if !((0x20..0x7f).contains(&b) && !b"<>\"|?*\\/".contains(&b)) {
            return Err(PathError::BadCharacter);
        }
    }
    if is_internal_namespace(segment) {
        return Err(PathError::InternalNamespace);
    }
    if is_reserved_name(segment) {
        return Err(PathError::ReservedName);
    }
    Ok(())
}

/// Windows reserved device names, matched after trimming the extension.
fn is_reserved_name(segment: &str) -> bool {
    let stem = match segment.find('.') {
        Some(pos) => &segment[..pos],
        None => segment,
    };
    // A trailing dot/space was already rejected, but trimming here keeps the check
    // correct if that rule ever loosens.
    let stem = stem.trim_end_matches([' ', '.']).to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let Some(rest) = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
    else {
        return false;
    };
    // `COM0`/`LPT0` are treated as reserved too: NTFS opens them through the same path.
    // Superscript digits are rejected earlier by the ASCII-only profile; they are
    // still reserved names on Windows, so keep them here for when that widens.
    matches!(
        rest,
        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
    )
}

/// `.nexus-*` / `.xodus-*` names, and the `.`/`..` aliases of that namespace, at any depth.
fn is_internal_namespace(segment: &str) -> bool {
    let lower = segment.get(..1).map(|c| c.to_ascii_lowercase());
    matches!(lower.as_deref(), Some(".")) && {
        let name = segment.as_bytes();
        let prefix = |p: &[u8]| name.len() >= p.len() && name[..p.len()].eq_ignore_ascii_case(p);
        prefix(b".nexus-") || prefix(b".xodus-")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|s| s.to_string()).collect()
    }

    fn check(paths: &[&str]) -> Result<Vec<String>, PathError> {
        validate_paths(&v(paths))
    }

    #[test]
    fn accepts_plausible_windows_paths() {
        let input = v(&[
            "GameRoot",
            "Game\\Binaries\\Win64\\Game.exe",
            "Game/Content/Levels/Campaign/Level 01.map",
            "Game\\Content\\My Documents\\save.dat",
        ]);
        let out = validate_paths(&input).unwrap();
        assert_eq!(
            out,
            v(&[
                "GameRoot",
                "Game/Binaries/Win64/Game.exe",
                "Game/Content/Levels/Campaign/Level 01.map",
                "Game/Content/My Documents/save.dat",
            ])
        );
        assert_eq!(validate_paths(&[]).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn preserves_order() {
        let out = check(&["b.txt", "a.txt", "c/d.txt"]).unwrap();
        assert_eq!(out, v(&["b.txt", "a.txt", "c/d.txt"]));
    }

    #[test]
    fn rejects_duplicates_and_case_aliases() {
        assert_eq!(check(&["a/b", "a/b"]), Err(PathError::Duplicate));
        assert_eq!(
            check(&["A/b.txt", "a/B.txt"]),
            Err(PathError::CaseCollision)
        );
        assert_eq!(
            check(&["a\\B.txt", "a/b.txt"]),
            Err(PathError::CaseCollision)
        );
        // Separate spellings of the separator normalize to the same path: a duplicate.
        assert_eq!(check(&["a/b", "a\\b"]), Err(PathError::Duplicate));
    }

    #[test]
    fn rejects_directory_spelling_aliases() {
        // Same directory, different spelling: two distinct file names beneath it.
        assert_eq!(
            check(&["Dir/one.txt", "dir/two.txt"]),
            Err(PathError::CaseCollision)
        );
        assert_eq!(
            check(&["Game\\BIN\\a.dll", "game\\bin\\b.dll"]),
            Err(PathError::CaseCollision)
        );
        assert_eq!(check(&["a/B/c", "a/b/C"]), Err(PathError::CaseCollision));
    }

    #[test]
    fn rejects_file_directory_conflicts_both_orders() {
        assert_eq!(check(&["a", "a/b"]), Err(PathError::FileDirectoryConflict));
        assert_eq!(check(&["a/b", "a"]), Err(PathError::FileDirectoryConflict));
        assert_eq!(
            check(&["Data/Levels", "data/levels/one.map"]),
            Err(PathError::FileDirectoryConflict)
        );
    }

    #[test]
    fn allows_sibling_directories_sharing_a_prefix() {
        let out = check(&["a/b", "a/c", "ab", "a.txt"]).unwrap();
        assert_eq!(out, v(&["a/b", "a/c", "ab", "a.txt"]));
    }

    #[test]
    fn rejects_path_escape_and_structure() {
        for bad in [
            "",
            "/",
            "..",
            ".",
            "a/../b",
            "a/./b",
            "a//b",
            "a/",
            "/a",
            "\\a",
            "a\\\\b",
            "C:\\Game",
            "C:Game",
            "//server/share/x",
            "\\\\?\\C:\\x",
            "\\\\.\\PhysicalDrive0",
            "file.txt:stream",
            "a\\b/c",
        ] {
            assert!(check(&[bad]).is_err(), "accepted {bad:?}");
        }
        assert_eq!(check(&["a/../b"]), Err(PathError::BadSegment));
        assert_eq!(check(&["a/"]), Err(PathError::BadSeparator));
        assert_eq!(check(&["C:\\Game"]), Err(PathError::Absolute));
        assert_eq!(check(&["a\\b/c"]), Err(PathError::MixedSeparators));
        assert_eq!(check(&["file.txt:stream"]), Err(PathError::Absolute));
    }

    #[test]
    fn rejects_reserved_device_names() {
        for bad in [
            "CON",
            "con",
            "Nul",
            "aux.txt",
            "Game/PRN.bin",
            "COM1",
            "com9.dat",
            "LPT1",
            "lpt3.log",
            "COM0",
            "CONIN$",
            "Game\\NUL\\x",
        ] {
            assert_eq!(
                check(&[bad]),
                Err(PathError::ReservedName),
                "accepted {bad:?}"
            );
        }
        // Device-like but not reserved.
        assert!(check(&["COM10", "COM.txt", "CONSOLE", "null.txt"]).is_ok());
    }

    #[test]
    fn rejects_ntfs_trailing_space_or_dot() {
        assert_eq!(check(&["a /b"]), Err(PathError::TrailingSpaceOrDot));
        assert_eq!(check(&["Game/name."]), Err(PathError::TrailingSpaceOrDot));
        assert!(check(&["Game/name .txt"]).is_ok());
    }

    #[test]
    fn rejects_control_and_reserved_characters() {
        assert_eq!(check(&["a\u{0}b"]), Err(PathError::ControlCharacter));
        assert_eq!(check(&["a\tb"]), Err(PathError::ControlCharacter));
        assert_eq!(check(&["a<b"]), Err(PathError::BadCharacter));
        assert_eq!(check(&["a>|b"]), Err(PathError::BadCharacter));
        assert_eq!(check(&["a?b"]), Err(PathError::BadCharacter));
        assert_eq!(check(&["a*b"]), Err(PathError::BadCharacter));
        assert_eq!(check(&["a\"b"]), Err(PathError::BadCharacter));
    }

    #[test]
    fn rejects_unsupported_unicode_fail_closed() {
        // The finite first profile is ASCII only; widening it is a deliberate change.
        assert_eq!(
            check(&["Hra/Žluťoučký kůň.exe"]),
            Err(PathError::BadCharacter)
        );
        assert_eq!(check(&["Game/é.txt"]), Err(PathError::BadCharacter));
        assert_eq!(check(&["Game/😀.txt"]), Err(PathError::BadCharacter));
    }

    #[test]
    fn rejects_internal_namespaces_at_all_depths() {
        for bad in [
            ".nexus-state",
            ".NEXUS-STATE/x",
            "a/b/.nexus-lock",
            ".xodus-profile/data",
            "Game/.xodus-run/db",
            ".nexus-",
        ] {
            assert_eq!(
                check(&[bad]),
                Err(PathError::InternalNamespace),
                "accepted {bad:?}"
            );
        }
        assert!(check(&[".nexus", "x.nexus-state", "game/.nx"]).is_ok());
    }

    #[test]
    fn enforces_size_bounds() {
        let long_segment = "a".repeat(MAX_SEGMENT_BYTES + 1);
        assert_eq!(check(&[&long_segment]), Err(PathError::TooLong));
        let ok_segment = "a".repeat(MAX_SEGMENT_BYTES);
        assert!(check(&[&ok_segment]).is_ok());
        let many = (0..=MAX_PATHS).map(|i| format!("f{i}")).collect::<Vec<_>>();
        assert_eq!(validate_paths(&many), Err(PathError::TooManyPaths));
        let at_limit = (0..MAX_PATHS).map(|i| format!("f{i}")).collect::<Vec<_>>();
        assert_eq!(validate_paths(&at_limit).unwrap().len(), MAX_PATHS);
    }

    #[test]
    fn errors_carry_no_names() {
        // The error type is a fieldless enum, so a rejection cannot leak package text.
        let err = check(&["CON"]).unwrap_err();
        assert_eq!(err, PathError::ReservedName);
        // No path text can reach the error, so nothing package-controlled is logged.
        assert_eq!(format!("{err:?}"), "ReservedName");
    }
}
