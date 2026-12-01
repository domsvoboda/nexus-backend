//! Wire protocol between the controller (SDK side) and this host helper.
//!
//! Fixed layout, little endian, exactly as agreed:
//!
//! ```text
//! request  := magic "NXDLC01\n" (8 ASCII bytes)
//!             row_count        u32 LE, 1..=65536
//!             root_len         u16 LE, 1..=4095
//!             root             root_len UTF-8 bytes of an absolute POSIX path
//!             nonce            32 ASCII lowercase hex bytes
//!             rows             row_count times:
//!                                src_len  u16 LE, 1..=4095
//!                                dst_len  u16 LE, 1..=4095
//!                                size     u64 LE (expected size of the source file)
//!                                src      src_len UTF-8 bytes, relative path
//!                                dst      dst_len UTF-8 bytes, relative path
//! reply    := one byte: 0 = projection established (OK), 1 = fall back to a copy
//! ```
//!
//! After a `0` reply the stream stays open and carries no further requests; it is a
//! lifetime channel only, and EOF is what ends the view.
//!
//! Resource caps (`row_count` above the configured cap, request larger than
//! `max_request_bytes`) are answered with the fallback byte instead of an error, which
//! is exactly the "lower gracefully" behaviour the controller expects.

use std::io::Read;
use std::time::Instant;

use crate::error::{Error, Result};
use crate::pathrules;

/// Request magic, exactly eight ASCII bytes.
pub const MAGIC: &[u8; 8] = b"NXDLC01\n";

/// Length of the lowercase hex nonce.
pub const NONCE_LEN: usize = 32;

/// Absolute protocol ceiling for the row count, independent of the local cap.
pub const MAX_ROWS_PROTOCOL: u32 = 65536;

/// Reply byte meaning "projection established".
pub const REPLY_OK: u8 = 0;

/// Reply byte meaning "fall back to a real copy".
pub const REPLY_FALLBACK: u8 = 1;

/// Length of the loopback authentication key (64 lowercase hex ASCII bytes).
pub const LOOPBACK_KEY_LEN: usize = 64;

/// Local resource limits applied on top of the protocol.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Maximum number of rows accepted in one request.
    pub max_rows: usize,
    /// Maximum number of bytes accepted for the whole request.
    pub max_request_bytes: usize,
    /// Upper bound for reading a complete request.
    pub handshake_timeout: std::time::Duration,
    /// Maximum number of simultaneously pinned source files.
    pub max_pinned_fds: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            // Matches the controller-side cap on the SDK side of the boundary.
            max_rows: 4096,
            // Matches the controller-side request cap.
            max_request_bytes: 4 * 1024 * 1024,
            handshake_timeout: std::time::Duration::from_secs(10),
            max_pinned_fds: 4096,
        }
    }
}

/// One asset of the projection request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// Path relative to the trusted source root.
    pub src: String,
    /// Path relative to the published view directory.
    pub dst: String,
    /// Size the controller validated against the package layout.
    pub expected_size: u64,
}

/// A complete, validated projection request.
#[derive(Debug, Clone)]
pub struct Request {
    /// Absolute POSIX path of the trusted source root.
    pub root: String,
    /// 32 lowercase hex characters, also the view directory suffix.
    pub nonce: String,
    /// Assets to project.
    pub rows: Vec<Row>,
}

impl Request {
    /// Number of assets.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether the request is empty (never accepted by the decoder).
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

fn is_lower_hex(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

/// Decode and validate a request.
pub fn read_request(
    reader: &mut impl Read,
    limits: &Limits,
    deadline: Instant,
) -> Result<Request> {
    let mut reader = GuardedReader {
        inner: reader,
        max_bytes: limits.max_request_bytes,
        read_bytes: 0,
        deadline,
    };

    let mut magic = [0u8; 8];
    reader.exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(Error::fallback("request magic mismatch"));
    }

    let mut word = [0u8; 4];
    reader.exact(&mut word)?;
    let row_count = u32::from_le_bytes(word);
    if row_count == 0 {
        return Err(Error::fallback("request contains no rows"));
    }
    if row_count > MAX_ROWS_PROTOCOL {
        return Err(Error::fallback("request exceeds the protocol row limit"));
    }
    if row_count as usize > limits.max_rows {
        return Err(Error::fallback(format!(
            "request row count {row_count} exceeds the host cap of {}",
            limits.max_rows
        )));
    }
    let row_count = row_count as usize;

    let mut half = [0u8; 2];
    reader.exact(&mut half)?;
    let root_len = u16::from_le_bytes(half) as usize;
    if root_len == 0 || root_len > pathrules::MAX_PATH_BYTES {
        return Err(Error::fallback("source root length is invalid"));
    }
    let mut root_bytes = vec![0u8; root_len];
    reader.exact(&mut root_bytes)?;
    let root = String::from_utf8(root_bytes)
        .map_err(|_| Error::fallback("source root is not valid UTF-8"))?;
    pathrules::validate_root(&root)?;

    let mut nonce = [0u8; NONCE_LEN];
    reader.exact(&mut nonce)?;
    if !is_lower_hex(&nonce) {
        return Err(Error::fallback("nonce is not 32 lowercase hex characters"));
    }
    let nonce =
        std::str::from_utf8(&nonce).map_err(|_| Error::fallback("nonce is not valid ASCII"))?;

    let mut rows = Vec::with_capacity(row_count.min(256));
    for _ in 0..row_count {
        let mut entry = [0u8; 12];
        reader.exact(&mut entry)?;
        let src_len = u16::from_le_bytes([entry[0], entry[1]]) as usize;
        let dst_len = u16::from_le_bytes([entry[2], entry[3]]) as usize;
        let expected_size = u64::from_le_bytes(entry[4..12].try_into().expect("slice length"));
        if src_len == 0 || src_len > pathrules::MAX_PATH_BYTES {
            return Err(Error::fallback("source path length is invalid"));
        }
        if dst_len == 0 || dst_len > pathrules::MAX_PATH_BYTES {
            return Err(Error::fallback("destination path length is invalid"));
        }

        let mut src_bytes = vec![0u8; src_len];
        reader.exact(&mut src_bytes)?;
        let mut dst_bytes = vec![0u8; dst_len];
        reader.exact(&mut dst_bytes)?;
        let src = String::from_utf8(src_bytes)
            .map_err(|_| Error::fallback("source path is not valid UTF-8"))?;
        let dst = String::from_utf8(dst_bytes)
            .map_err(|_| Error::fallback("destination path is not valid UTF-8"))?;
        pathrules::validate_relative("source", &src)?;
        pathrules::validate_relative("destination", &dst)?;
        rows.push(Row {
            src,
            dst,
            expected_size,
        });
    }

    pathrules::check_dst_conflicts(&rows)?;

    Ok(Request {
        root,
        nonce: nonce.to_string(),
        rows,
    })
}

/// Read and verify the loopback authentication key that precedes the request.
///
/// The key is sent only on the loopback transport (the released Wine runtimes cannot open
/// `AF_UNIX` sockets from PE code), and it must match exactly before a single request byte
/// reaches [`read_request`]. The comparison accumulates the difference of every byte and
/// branches only on the final value, so it does not leak where a mismatching key diverges.
pub(crate) fn read_loopback_key(
    reader: &mut impl Read,
    expected: &[u8; LOOPBACK_KEY_LEN],
    deadline: Instant,
) -> Result<()> {
    let mut received = [0u8; LOOPBACK_KEY_LEN];
    let mut filled = 0usize;
    while filled < LOOPBACK_KEY_LEN {
        if Instant::now() >= deadline {
            return Err(Error::fallback("timed out while reading the loopback key"));
        }
        match reader.read(&mut received[filled..]) {
            Ok(0) => return Err(Error::fallback("connection ended before the loopback key")),
            Ok(read) => filled += read,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err(Error::fallback("timed out while reading the loopback key"));
            }
            Err(err) => {
                return Err(Error::fallback(format!(
                    "loopback key read failed: {err}"
                )))
            }
        }
    }
    let mut difference = 0u8;
    for (received, expected) in received.iter().zip(expected.iter()) {
        difference |= received ^ expected;
    }
    if difference != 0 {
        return Err(Error::fallback("loopback authentication key mismatch"));
    }
    Ok(())
}

/// Whether a configured key is 64 lowercase hex ASCII bytes.
pub fn is_valid_loopback_key(key: &[u8; LOOPBACK_KEY_LEN]) -> bool {
    key.iter()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

/// Encoder for the single-byte reply (kept for tests and callers that need the bytes).
pub fn reply_bytes(ok: bool) -> [u8; 1] {
    [if ok { REPLY_OK } else { REPLY_FALLBACK }]
}

struct GuardedReader<'a, R: Read> {
    inner: &'a mut R,
    max_bytes: usize,
    read_bytes: usize,
    deadline: Instant,
}

impl<R: Read> GuardedReader<'_, R> {
    fn exact(&mut self, buf: &mut [u8]) -> Result<()> {
        let mut filled = 0usize;
        while filled < buf.len() {
            if self.read_bytes + (buf.len() - filled) > self.max_bytes {
                return Err(Error::fallback("request exceeds the host byte cap"));
            }
            if Instant::now() >= self.deadline {
                return Err(Error::fallback("timed out while reading the request"));
            }
            match self.inner.read(&mut buf[filled..]) {
                Ok(0) => return Err(Error::fallback("request ended before it was complete")),
                Ok(n) => {
                    filled += n;
                    self.read_bytes += n;
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        || err.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Err(Error::fallback("timed out while reading the request"));
                }
                Err(err) => return Err(Error::fallback(format!("request read failed: {err}"))),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::time::Duration;

    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    fn encode(root: &str, nonce: &str, rows: &[(&str, &str, u64)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(rows.len() as u32).to_le_bytes());
        out.extend_from_slice(&(root.len() as u16).to_le_bytes());
        out.extend_from_slice(root.as_bytes());
        out.extend_from_slice(nonce.as_bytes());
        for (src, dst, size) in rows {
            out.extend_from_slice(&(src.len() as u16).to_le_bytes());
            out.extend_from_slice(&(dst.len() as u16).to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(src.as_bytes());
            out.extend_from_slice(dst.as_bytes());
        }
        out
    }

    fn decode(bytes: &[u8]) -> Result<Request> {
        let mut cursor = Cursor::new(bytes.to_vec());
        read_request(
            &mut cursor,
            &Limits::default(),
            Instant::now() + Duration::from_secs(5),
        )
    }

    #[test]
    fn decodes_valid_request() {
        let bytes = encode(
            "/games/DLC",
            NONCE,
            &[("a/b.pak", "a/b.pak", 12), ("c.pak", "x/c.pak", 0)],
        );
        let req = decode(&bytes).expect("valid request");
        assert_eq!(req.root, "/games/DLC");
        assert_eq!(req.nonce, NONCE);
        assert_eq!(req.rows.len(), 2);
        assert_eq!(req.rows[0].src, "a/b.pak");
        assert_eq!(req.rows[1].dst, "x/c.pak");
    }

    #[test]
    fn rejects_bad_magic() {
        let mut bytes = encode("/games/DLC", NONCE, &[("a", "b", 1)]);
        bytes[0] = b'X';
        assert!(decode(&bytes).is_err());
    }

    #[test]
    fn rejects_zero_and_excessive_rows() {
        let mut bytes = encode("/games/DLC", NONCE, &[]);
        assert!(decode(&bytes).is_err());

        // row_count above the local cap but below the protocol ceiling.
        bytes[8..12].copy_from_slice(&5000u32.to_le_bytes());
        assert!(decode(&bytes).is_err());

        // row_count above the protocol ceiling.
        bytes[8..12].copy_from_slice(&(MAX_ROWS_PROTOCOL + 1).to_le_bytes());
        assert!(decode(&bytes).is_err());
    }

    #[test]
    fn rejects_malformed_nonce() {
        for nonce in [
            "0123456789ABCDEF0123456789ABCDEF", // uppercase
            "0123456789abcdef0123456789abcdeg", // non-hex
            "0123456789abcdef0123456789abcde-", // separator
        ] {
            assert_eq!(nonce.len(), NONCE_LEN);
            let mut bytes = encode("/games/DLC", NONCE, &[("a", "b", 1)]);
            let start = 8 + 4 + 2 + b"/games/DLC".len();
            bytes[start..start + NONCE_LEN].copy_from_slice(nonce.as_bytes());
            assert!(decode(&bytes).is_err(), "accepted nonce {nonce}");
        }

        // Truncated nonce field.
        let bytes = encode("/games/DLC", NONCE, &[("a", "b", 1)]);
        let start = 8 + 4 + 2 + b"/games/DLC".len();
        assert!(decode(&bytes[..start + NONCE_LEN - 1]).is_err());
    }

    #[test]
    fn rejects_bad_roots() {
        for root in ["", "relative/path", "/root/../etc", "/root//x", "/root/"] {
            let bytes = encode(root, NONCE, &[("a", "b", 1)]);
            assert!(decode(&bytes).is_err(), "accepted root {root:?}");
        }
    }

    #[test]
    fn rejects_truncated_requests() {
        let bytes = encode("/games/DLC", NONCE, &[("a/b.pak", "a/b.pak", 12)]);
        for cut in [1usize, 9, 15, 50, bytes.len() - 1] {
            assert!(decode(&bytes[..cut]).is_err(), "accepted truncation at {cut}");
        }
    }

    #[test]
    fn rejects_duplicate_and_conflicting_destinations() {
        let duplicate = encode(
            "/games/DLC",
            NONCE,
            &[("a.pak", "x/a.pak", 1), ("b.pak", "x/a.pak", 1)],
        );
        assert!(decode(&duplicate).is_err());

        let conflict = encode(
            "/games/DLC",
            NONCE,
            &[("a.pak", "x/a", 1), ("b.pak", "x/a/b.pak", 1)],
        );
        assert!(decode(&conflict).is_err());
    }

    #[test]
    fn rejects_path_escape_rows() {
        for (src, dst) in [
            ("../etc/passwd", "x/a"),
            ("a/../../b", "x/a"),
            ("/abs", "x/a"),
            ("a", "/abs/dst"),
            ("a", "../out"),
            ("a", "x/../y"),
            ("a\\b", "x/a"),
            ("a", "x/C:/a"),
            ("a", "x/a:b"),
        ] {
            let bytes = encode("/games/DLC", NONCE, &[(src, dst, 1)]);
            assert!(decode(&bytes).is_err(), "accepted {src:?} -> {dst:?}");
        }
    }

    #[test]
    fn enforces_the_byte_cap_gracefully() {
        let mut limits = Limits::default();
        limits.max_request_bytes = 64;
        let bytes = encode("/games/DLC", NONCE, &[("a", "b", 1)]);
        let mut cursor = Cursor::new(bytes);
        let err = read_request(
            &mut cursor,
            &limits,
            Instant::now() + Duration::from_secs(5),
        )
        .expect_err("cap must reject");
        assert!(err.is_fallback());
    }

    fn key(text: &str) -> [u8; LOOPBACK_KEY_LEN] {
        let mut out = [0u8; LOOPBACK_KEY_LEN];
        out.copy_from_slice(text.as_bytes());
        out
    }

    #[test]
    fn loopback_key_is_required_before_the_request() {
        let expected = key("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        let mut reader = Cursor::new(expected.to_vec());
        read_loopback_key(
            &mut reader,
            &expected,
            Instant::now() + Duration::from_secs(5),
        )
        .expect("matching key");
    }

    #[test]
    fn wrong_or_short_loopback_keys_are_refused() {
        let expected = key("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        for received in [
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee", // last byte
            "f123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",  // first byte
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",   // short
        ] {
            let mut reader = Cursor::new(received.as_bytes().to_vec());
            assert!(
                read_loopback_key(&mut reader, &expected, Instant::now() + Duration::from_secs(5))
                    .is_err(),
                "accepted key {received}"
            );
        }
        assert!(is_valid_loopback_key(&expected));
        let mut uppercase = expected;
        uppercase[0] = b'A';
        assert!(!is_valid_loopback_key(&uppercase));
    }

    #[test]
    fn reply_bytes_carry_protocol_values() {
        assert_eq!(reply_bytes(true), [0]);
        assert_eq!(reply_bytes(false), [1]);
    }
}
