//! Errors for the portable encrypted credential store.
//!
//! Discipline (see README threat model):
//!  * `Debug`/`Display` never include entry names, key material, ciphertext
//!    bodies, or OS error text that could echo a path containing a name.
//!  * `diagnostic_code()` is a stable allowlist in the spirit of the SDK's
//!    `TokenStoreError::diagnostic_code`, but this is an independent type; it is
//!    not the SDK enum and this crate does not link the SDK.
//!  * Nothing here writes to stdout/stderr/logs; callers decide whether to
//!    surface a code.

use std::fmt;

/// Stable, payload-free failure classes.
///
/// Each variant is deliberately coarse so that callers cannot accidentally
/// depend on filesystem detail, and so that a diagnostic line can never carry a
/// secret or a synthesized path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ErrorKind {
    /// An entry name or value exceeded a hard bound, or was structurally invalid.
    InvalidInput,
    /// The profile directory or a file inside it failed a safety check
    /// (symlink, non-regular file, wrong owner, group/other permissions,
    /// hard link count != 1, or a path that escapes the profile root).
    UnsafeLayout,
    /// The store could not be opened or did not exist (nothing was read).
    Unavailable,
    /// Ciphertext exists but the local identity key is missing. Refused rather
    /// than repaired: no re-provisioning, no overwrite, no data loss.
    KeyMissing,
    /// The identity key file exists but is malformed, wrong-owner, or does not
    /// correspond to this store (e.g. another store's key). Refused.
    KeyInvalid,
    /// Authentication of a stored record failed: wrong key, tampered
    /// ciphertext, truncated record, or payload binding mismatch (record
    /// swapped between entries/profile/schema). Nothing is overwritten.
    AuthenticationFailed,
    /// A record's framing/version was understood but out of bounds or not
    /// parseable without decryption ambiguity.
    CorruptRecord,
    /// The encryption engine could not run: feature not selected, or the
    /// engine reported an internal failure. Never a reason to write plaintext.
    EngineUnavailable,
    /// A write did not complete cleanly. The outcome is **not** a guarantee:
    /// failure before `rename` leaves the previous record untouched, while a
    /// directory-sync failure **after** `rename` means the new record may already
    /// be in place and its crash durability is unproven. Callers must re-read the
    /// record rather than assume either outcome.
    CommitFailed,
    /// The cross-process mutation lock could not be taken within the caller's
    /// bound. No operation was attempted.
    LockUnavailable,
    /// I/O failed outside the classes above, with OS detail deliberately
    /// dropped.
    Io,
}

impl ErrorKind {
    /// Stable, secret-free code suitable for a diagnostic surface.
    pub const fn diagnostic_code(self) -> &'static str {
        match self {
            Self::InvalidInput => "credential-invalid-input",
            Self::UnsafeLayout => "credential-unsafe-layout",
            Self::Unavailable => "credential-unavailable",
            Self::KeyMissing => "credential-key-missing",
            Self::KeyInvalid => "credential-key-invalid",
            Self::AuthenticationFailed => "credential-authentication-failed",
            Self::CorruptRecord => "credential-corrupt-record",
            Self::EngineUnavailable => "credential-engine-unavailable",
            Self::CommitFailed => "credential-commit-failed",
            Self::LockUnavailable => "credential-lock-unavailable",
            Self::Io => "credential-io",
        }
    }
}

/// Error carrying only a kind and an internal numeric cause for debugging
/// without exposing content.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    /// Raw OS errno where relevant; never a path or message.
    os_code: Option<i32>,
}

impl Error {
    pub(crate) const fn new(kind: ErrorKind) -> Self {
        Self { kind, os_code: None }
    }

    pub(crate) const fn with_os(kind: ErrorKind, errno: i32) -> Self {
        Self { kind, os_code: Some(errno) }
    }

    pub(crate) fn from_io(io: std::io::Error) -> Self {
        let kind = match io.kind() {
            std::io::ErrorKind::NotFound => ErrorKind::Unavailable,
            std::io::ErrorKind::InvalidInput => ErrorKind::InvalidInput,
            _ => ErrorKind::Io,
        };
        Self { kind, os_code: io.raw_os_error() }
    }

    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub const fn diagnostic_code(&self) -> &'static str {
        self.kind.diagnostic_code()
    }

    pub const fn os_code(&self) -> Option<i32> {
        self.os_code
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Intentionally structured and content-free.
        f.debug_struct("Error")
            .field("kind", &self.kind)
            .field("os_code", &self.os_code)
            .finish()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind.diagnostic_code())
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
