//! Error type shared by the projection host.
//!
//! Two classes matter to the caller:
//!
//! * [`Kind::Fallback`] — the request cannot be projected safely (unsupported layout,
//!   resource cap, trust boundary violation, stale size, ...). The connected controller
//!   receives the single-byte fallback reply and must copy the content instead.
//! * [`Kind::Fatal`] — the host itself cannot work (no FUSE, no usable workspace, socket
//!   unavailable, ...). There is nothing to project in this launch.
//!
//! Every locally detected refusal is classified as a fallback: refusing to project is
//! always safe because the controller falls back to a real copy, while guessing would not
//! be.

use std::fmt;
use std::io;

/// Severity of an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The request was refused; the controller must fall back to a copy.
    Fallback,
    /// The host cannot operate at all.
    Fatal,
}

/// Error reported by the projection host.
#[derive(Debug)]
pub struct Error {
    kind: Kind,
    message: String,
    source: Option<io::Error>,
}

impl Error {
    /// Refuse the request; the controller falls back to copying.
    pub fn fallback(message: impl Into<String>) -> Self {
        Self {
            kind: Kind::Fallback,
            message: message.into(),
            source: None,
        }
    }

    /// Report an unrecoverable host failure.
    pub fn fatal(message: impl Into<String>) -> Self {
        Self {
            kind: Kind::Fatal,
            message: message.into(),
            source: None,
        }
    }

    /// Attach the operating system error that caused this failure.
    pub fn with_io(kind: Kind, message: impl Into<String>, err: io::Error) -> Self {
        Self {
            kind,
            message: message.into(),
            source: Some(err),
        }
    }

    /// Severity of this error.
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Whether the request must fall back to a copy.
    pub fn is_fallback(&self) -> bool {
        self.kind == Kind::Fallback
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.source {
            Some(err) => write!(f, "{}: {}", self.message, err),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::with_io(Kind::Fatal, "host I/O failure", err)
    }
}

/// Result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Convenience constructor for a fatal I/O error.
pub(crate) fn fatal_io(message: impl Into<String>, err: io::Error) -> Error {
    Error::with_io(Kind::Fatal, message, err)
}

/// Convenience constructor for a fallback-triggering I/O error.
pub(crate) fn fallback_io(message: impl Into<String>, err: io::Error) -> Error {
    Error::with_io(Kind::Fallback, message, err)
}
