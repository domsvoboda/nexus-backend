//! The single encryption seam.
//!
//! Engine: `age` 0.12.1, classic X25519 recipient mode, using the crate's
//! small-message helpers `age::encrypt` / `age::decrypt`. No custom AEAD, header,
//! nonce, or key derivation is implemented here: age owns the whole file format.
//!
//! The identity is a plain age `x25519::Identity` kept in a local owner-only
//! file. It is treated as a secret string and scrubbed where possible, but it is
//! inherently recoverable by anyone holding the file — that is the approved,
//! explicitly limited portable threat model (see README).

use age::secrecy::{ExposeSecret, SecretString};
use age::x25519;
use std::str::FromStr;
use zeroize::Zeroizing;

use crate::error::{Error, ErrorKind, Result};

/// Fill a buffer with cryptographically secure random bytes from the OS.
///
/// Deliberately uses only `std::fs` on the kernel entropy device so this module
/// has no RNG crate dependency and cannot silently fall back to a weak source.
pub(crate) fn random_bytes(buf: &mut [u8]) -> Result<()> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| Error::with_os(ErrorKind::EngineUnavailable, e.raw_os_error().unwrap_or(0)))?;
    f.read_exact(buf)
        .map_err(|e| Error::with_os(ErrorKind::EngineUnavailable, e.raw_os_error().unwrap_or(0)))
}

/// A freshly generated identity in its only durable form: the secret text that
/// is written to the local key file.
///
/// The in-memory `Identity` is intentionally not retained here. The store is
/// stateless with respect to keys: after provisioning it re-reads and re-parses
/// the durable file, so there is no cached identity that could go stale when the
/// key is removed or replaced.
pub(crate) struct GeneratedIdentity {
    /// Secret text exactly as written to the local key file.
    pub(crate) encoded: Zeroizing<String>,
}

/// Generate a fresh random age X25519 identity and serialize it.
pub(crate) fn generate_identity() -> Result<GeneratedIdentity> {
    let identity = x25519::Identity::generate();
    let secret = identity.to_string();
    Ok(GeneratedIdentity {
        encoded: Zeroizing::new(secret.expose_secret().to_owned()),
    })
}

/// Parse an identity from the local key file contents.
///
/// Only the documented secret-key string is accepted. Anything else (including a
/// recipient public key, which would make decryption impossible) is refused.
pub(crate) fn parse_identity(text: &str) -> Result<x25519::Identity> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(Error::new(ErrorKind::KeyInvalid));
    }
    // Reject multi-line files: a key file is exactly one secret string.
    if trimmed.lines().count() != 1 {
        return Err(Error::new(ErrorKind::KeyInvalid));
    }
    if !trimmed.starts_with("AGE-SECRET-KEY-1") {
        return Err(Error::new(ErrorKind::KeyInvalid));
    }
    x25519::Identity::from_str(trimmed).map_err(|_| Error::new(ErrorKind::KeyInvalid))
}

/// Encrypt a bounded payload for the given recipient.
pub(crate) fn encrypt(recipient: &x25519::Recipient, payload: &[u8]) -> Result<Vec<u8>> {
    age::encrypt(recipient, payload).map_err(|_| Error::new(ErrorKind::EngineUnavailable))
}

/// Decrypt a bounded ciphertext with the given identity.
///
/// A failure here is reported as `AuthenticationFailed`: it is indistinguishable
/// (by design) from a wrong key, tampering, truncation, or a foreign record.
pub(crate) fn decrypt(identity: &x25519::Identity, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    match age::decrypt(identity, ciphertext) {
        Ok(plaintext) => Ok(Zeroizing::new(plaintext)),
        Err(_) => Err(Error::new(ErrorKind::AuthenticationFailed)),
    }
}

/// Recipient corresponding to an identity.
pub(crate) fn recipient_of(identity: &x25519::Identity) -> x25519::Recipient {
    identity.to_public()
}

/// Keeps the secret string type reachable for future callers without exporting it.
#[allow(dead_code)]
pub(crate) fn secret(text: String) -> SecretString {
    SecretString::from(text)
}
