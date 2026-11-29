//! Small helpers: bounded names, filename derivation, payload framing.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, ErrorKind, Result};

/// Hard bounds. Every record and every allocation derived from disk data or a
/// caller-supplied value is checked against one of these BEFORE allocation.
pub(crate) const MAX_ENTRY_NAME: usize = 64;
pub(crate) const MAX_VALUE: usize = 64 * 1024;
/// age overhead on top of the payload (v1 header + MAC + chunk tags) is well
/// under a few KiB at these sizes; this is a generous, fixed ceiling.
pub(crate) const MAX_CIPHERTEXT: u64 = 128 * 1024;
/// Plaintext payload = magic + schema + len-prefixed profile/entry + value.
pub(crate) const MAX_PAYLOAD: usize = MAX_VALUE + 512;
pub(crate) const MAX_PROFILE: usize = 64;
/// The age identity string (bech32 AGE-SECRET-KEY-1...) is ~74 chars; allow slack
/// for comments/whitespace but never a large file.
pub(crate) const MAX_KEY_FILE: u64 = 4 * 1024;

/// Entry names are opaque to us but must be bounded and cannot be path
/// components. We never use a name as a filename; see `record_file`.
pub(crate) fn validate_entry_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_ENTRY_NAME {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    if name.bytes().any(|b| b == 0 || b == b'/' || b == b'\\') {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    if name == "." || name == ".." || name.contains("..") {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    // Restrict to a conservative printable ASCII set so that diagnostics and
    // external tools cannot be confused by control characters.
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b':')) {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(())
}

/// Derive the on-disk filename for an entry.
///
/// The name is hashed with SHA-256 keyed by nothing (names are not secrets) and a
/// fixed domain separator, then hex-encoded. This is *path derivation*, not
/// encryption and not an integrity boundary: integrity and identity binding live
/// in the authenticated payload.
pub(crate) fn record_file(profile: &str, name: &str) -> Result<String> {
    let mut h = Sha256::new();
    h.update(b"nexus-portable-credentials/record/v1\0");
    h.update(profile.as_bytes());
    h.update(b"\0");
    h.update(name.as_bytes());
    let digest = h.finalize();
    let mut out = String::with_capacity(64 + 16);
    out.push_str("rec-");
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

/// Bounded payload framing that age encrypts as opaque application data.
///
/// Layout (fixed header then fields), all lengths validated on decode:
///   magic "NPCR1" | schema u16 BE | profile_len u16 BE | key_len u16 BE
///   | value_len u32 BE | profile | key | value
pub(crate) fn encode_payload(profile: &str, key: &str, value: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    validate_entry_name(key)?;
    if profile.is_empty() || profile.len() > MAX_PROFILE {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    if value.len() > MAX_VALUE {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    const HDR: usize = 15; // 5 magic + 2 schema + 2 profile_len + 2 key_len + 4 value_len
    let mut out = Zeroizing::new(Vec::with_capacity(HDR + profile.len() + key.len() + value.len()));
    out.extend_from_slice(b"NPCR1");
    out.extend_from_slice(&(crate::SCHEMA_VERSION as u16).to_be_bytes());
    out.extend_from_slice(&(profile.len() as u16).to_be_bytes());
    out.extend_from_slice(&(key.len() as u16).to_be_bytes());
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(profile.as_bytes());
    out.extend_from_slice(key.as_bytes());
    out.extend_from_slice(value);
    Ok(out)
}

/// Decode and authenticate-verify a payload. `expected` supplies the entry we
/// asked for; a mismatch means the record was swapped and is refused.
pub(crate) fn decode_payload<'a>(
    payload: &'a [u8],
    profile: &str,
    key: &str,
) -> Result<&'a [u8]> {
    const HDR: usize = 15;
    if payload.len() > MAX_PAYLOAD || payload.len() < HDR {
        return Err(Error::new(ErrorKind::CorruptRecord));
    }
    if &payload[0..5] != b"NPCR1" {
        return Err(Error::new(ErrorKind::CorruptRecord));
    }
    let schema = u16::from_be_bytes([payload[5], payload[6]]);
    if schema != crate::SCHEMA_VERSION as u16 {
        return Err(Error::new(ErrorKind::CorruptRecord));
    }
    let plen = u16::from_be_bytes([payload[7], payload[8]]) as usize;
    let klen = u16::from_be_bytes([payload[9], payload[10]]) as usize;
    let vlen = u32::from_be_bytes([payload[11], payload[12], payload[13], payload[14]]) as usize;
    if plen > MAX_PROFILE || klen > MAX_ENTRY_NAME || vlen > MAX_VALUE {
        return Err(Error::new(ErrorKind::CorruptRecord));
    }
    let need = HDR
        .checked_add(plen)
        .and_then(|n| n.checked_add(klen))
        .and_then(|n| n.checked_add(vlen))
        .ok_or(Error::new(ErrorKind::CorruptRecord))?;
    if payload.len() != need {
        return Err(Error::new(ErrorKind::CorruptRecord));
    }
    let p = &payload[HDR..HDR + plen];
    let k = &payload[HDR + plen..HDR + plen + klen];
    let v = &payload[HDR + plen + klen..];
    // Exact-match binding; constant-time is unnecessary for public identifiers but
    // we avoid early-exit differences across the two fields.
    if p != profile.as_bytes() || k != key.as_bytes() {
        return Err(Error::new(ErrorKind::AuthenticationFailed));
    }
    Ok(v)
}

/// Random hex used for unique temp names (not key material).
pub(crate) fn rand_hex8() -> Result<String> {
    let mut buf = [0u8; 8];
    crate::engine::random_bytes(&mut buf)?;
    let mut s = String::with_capacity(16);
    for b in buf {
        s.push_str(&format!("{b:02x}"));
    }
    Ok(s)
}
