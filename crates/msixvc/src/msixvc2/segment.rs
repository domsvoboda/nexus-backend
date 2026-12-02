//! Pure decoder for one *ordinary* MSIXVC2 content segment.
//!
//! This module turns a single, already-fetched segment ciphertext plus its signed
//! descriptor metadata back into its logical (plaintext) bytes. It is deliberately the
//! smallest piece that carries the verified algorithm: no file system, no network, no
//! extractor, no trust decisions, no policy, no caller-side state. The caller is
//! responsible for obtaining the metadata from a verified descriptor and for deciding
//! what to do with the returned bytes.
//!
//! # Verified recipe
//!
//! The recipe is the one that was proven end to end on a signed ordinary segment from a
//! real package (96 stored bytes, 83 Brotli bytes, 99 logical bytes), where both the
//! stored and the logical SHA-384 agreed with the signed descriptor:
//!
//! 1. SHA-384 over the stored ciphertext must equal [`SegmentMetadata::stored_sha384`].
//!    This happens **before any decryption**, so an unauthenticated segment is never
//!    fed to the cipher or the compressor.
//! 2. Key derivation: SP800-108 (counter mode, HMAC-SHA256), one block, with the label
//!    `MSIXVC2:PackageData:AES_256_CBC`, a zero separator, the 32-byte key context and
//!    the big-endian output length in bits (256). The HMAC key is the caller's key.
//! 3. Two AES-256-CBC *unwrap* stages. Each stage is a plain CBC decryption without
//!    padding of a 32-byte wrapped key: the package stage uses
//!    [`SegmentMetadata::package_wrapped`] with [`SegmentMetadata::package_iv`], the
//!    segment stage uses [`SegmentMetadata::segment_wrapped`] with
//!    [`SegmentMetadata::wrap_iv`].
//! 4. The logical ciphertext is AES-256-CBC decrypted without padding under the segment
//!    key, with the first 16 bytes of the logical SHA-384 as the IV. The result is
//!    `stored_len` bytes, block aligned because the stored form is padded, even though
//!    the payload itself usually is not (e.g. 96 stored for an 83-byte Brotli stream).
//! 5. Only the first [`SegmentMetadata::compressed_len`] bytes of that output are the
//!    payload: exactly `compressed_len` bytes of Brotli data, or, for
//!    [`Compression::None`], the logical bytes themselves (then `compressed_len` and
//!    `logical_len` must agree). The remaining bytes are padding; they are never parsed
//!    and no assumption is made about their contents.
//! 6. The decoded output must be exactly [`SegmentMetadata::logical_len`] bytes and its
//!    SHA-384 must equal [`SegmentMetadata::logical_sha384`].
//!
//! Only after step 6 is the result returned. There is no partial-success path.
//!
//! # Trust model
//!
//! A successful decode proves that the bytes match the hashes the caller supplied. It
//! does **not** prove that those hashes were themselves authentic: that is the caller's
//! descriptor/signature verification, which this module cannot and does not perform.
//!
//! # Boundaries
//!
//! * Read-protected files are always rejected ([`SegmentError::Protected`]).
//! * Every length is bounded by [`MAX_LOGICAL_BYTES`] before anything is allocated.
//! * A ciphertext longer than the declared stored length is rejected before it is
//!   hashed or decrypted; CBC padding after the declared payload is dropped without
//!   being interpreted; trailing bytes inside the declared Brotli payload, after the end
//!   of the stream, are rejected.
//! * The caller's key and the input ciphertext are borrowed and never copied or cleared.
//!   Derived keys and every intermediate buffer are zeroized.
//! * No error variant carries key material or payload contents; [`SegmentError`] is a
//!   fixed-string error type.

use aes::Aes256;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::NoPadding};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha384};
use zeroize::Zeroizing;

/// Hard ceiling for every length this module will allocate or accept, in bytes.
///
/// Far above the largest ordinary segment observed in the field (≈1 MiB here, ≈2 MiB in
/// another package) and small enough that a hostile descriptor cannot make the decoder
/// allocate an unreasonable amount of memory.
pub const MAX_LOGICAL_BYTES: usize = 4 * 1024 * 1024;

/// SP800-108 label for the package data key derivation (verified on the real sample).
const KDF_LABEL: &[u8] = b"MSIXVC2:PackageData:AES_256_CBC";

/// Length in bits of the single derived key, big-endian, as SP800-108 requires.
const KDF_OUTPUT_BITS: u32 = 256;

/// AES-CBC block size in bytes.
const BLOCK: usize = 16;

/// A wrapped or derived AES-256 key.
const KEY: usize = 32;

/// A SHA-384 digest.
const DIGEST: usize = 48;

/// Payload encoding declared by the segment descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// The decrypted payload is the logical byte stream.
    None,
    /// The decrypted payload is a Brotli (RFC 7932) stream.
    Brotli,
    /// Any other declared tag. Never decoded.
    Unsupported(u16),
}

impl Compression {
    /// Maps a descriptor compression tag onto a supported mode.
    ///
    /// Observed tags: `0` uncompressed, `2` Brotli. Everything else is reported as
    /// unsupported and rejected by [`decode_ordinary`].
    #[must_use]
    pub fn from_tag(tag: u16) -> Self {
        match tag {
            0 => Self::None,
            2 => Self::Brotli,
            other => Self::Unsupported(other),
        }
    }
}

/// The signed per-segment metadata [`decode_ordinary`] needs.
///
/// Every field is a fixed-size value copied out of a verified descriptor; nothing here
/// is derived at decode time. See the module documentation for what each field is used
/// for and for the trust model.
#[derive(Clone, PartialEq, Eq)]
pub struct SegmentMetadata {
    /// Whether the owning logical file is marked read-protected. Must be `false`.
    pub read_protected: bool,
    /// Declared payload encoding.
    pub compression: Compression,
    /// Declared stored (ciphertext) length, padding included. Must equal the supplied
    /// ciphertext length; it is a multiple of 16 and may be **larger** than
    /// [`Self::compressed_len`] by the CBC padding that only the plaintext length exposes.
    pub stored_len: u32,
    /// Declared payload length, i.e. how many bytes of the CBC-decrypted output belong to
    /// the payload. For [`Compression::Brotli`] this is the Brotli stream length; for
    /// [`Compression::None`] it equals [`Self::logical_len`]. The remainder of the
    /// decrypted output up to `stored_len` is padding and is ignored, never inspected.
    pub compressed_len: u32,
    /// Exact expected logical length.
    pub logical_len: u32,
    /// Signed SHA-384 of the stored ciphertext.
    pub stored_sha384: [u8; DIGEST],
    /// Signed SHA-384 of the logical bytes.
    pub logical_sha384: [u8; DIGEST],
    /// 32-byte key-derivation context from the descriptor key source.
    pub key_context: [u8; 32],
    /// IV for the package key unwrap.
    pub package_iv: [u8; BLOCK],
    /// 32-byte wrapped package key.
    pub package_wrapped: [u8; KEY],
    /// IV for the segment key unwrap, derived from the segment's wrap counter.
    pub wrap_iv: [u8; BLOCK],
    /// 32-byte wrapped segment key.
    pub segment_wrapped: [u8; KEY],
}

impl std::fmt::Debug for SegmentMetadata {
    /// Prints the fixed-size metadata shape without the key material.
    ///
    /// The wrapped keys, IVs, KDF context and digests are not secret in the sense of the
    /// caller's key, but they belong to descriptor internals; a debug rendering that
    /// leaves them out keeps logs free of package-specific bytes at no cost.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SegmentMetadata")
            .field("read_protected", &self.read_protected)
            .field("compression", &self.compression)
            .field("stored_len", &self.stored_len)
            .field("compressed_len", &self.compressed_len)
            .field("logical_len", &self.logical_len)
            .finish_non_exhaustive()
    }
}

/// Why a segment could not be decoded.
///
/// Fixed strings only: no key material, no payload bytes and no package-provided text is
/// ever included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SegmentError {
    /// The owning logical file is read-protected; this decoder does not handle those.
    #[error("msixvc2 segment: read-protected segments are not supported")]
    Protected,
    /// The declared payload encoding is not supported.
    #[error("msixvc2 segment: compressed payload encoding is not supported")]
    UnsupportedCompression,
    /// A declared length disagrees with the supplied data.
    #[error("msixvc2 segment: declared length does not match the supplied data")]
    LengthMismatch,
    /// A declared length exceeds [`MAX_LOGICAL_BYTES`].
    #[error("msixvc2 segment: declared length exceeds the supported maximum")]
    TooLarge,
    /// The ciphertext is not a whole number of AES blocks.
    #[error("msixvc2 segment: ciphertext is not block aligned")]
    NotBlockAligned,
    /// The stored ciphertext checksum disagrees with the signed value.
    #[error("msixvc2 segment: stored ciphertext checksum mismatch")]
    StoredHashMismatch,
    /// The decoded payload checksum disagrees with the signed value.
    #[error("msixvc2 segment: logical payload checksum mismatch")]
    LogicalHashMismatch,
    /// The compressed payload is malformed or truncated.
    #[error("msixvc2 segment: payload is malformed or truncated")]
    Malformed,
    /// The decoder produced more output than the signed logical length.
    #[error("msixvc2 segment: payload exceeds the signed logical length")]
    Truncated,
}

/// Decodes one ordinary (non read-protected) MSIXVC2 segment into its logical bytes.
///
/// `ciphertext` is the exact stored segment range; `key` is the caller's existing
/// content key. The result is returned only if both signed SHA-384 values agree with the
/// stored and the decoded bytes respectively. See the module documentation for the full
/// recipe and trust model.
///
/// `ciphertext` and `key` are borrowed and never mutated or cleared. Derived keys, the
/// unwrap buffers, the decrypted payload and the result are zeroized.
///
/// # Errors
///
/// Returns [`SegmentError`] if the segment is read-protected, uses an unsupported
/// encoding, declares an impossible or oversized length, is not block aligned, fails
/// either checksum, or is malformed/truncated/over-long when decoded.
pub fn decode_ordinary(
    ciphertext: &[u8],
    metadata: &SegmentMetadata,
    key: &[u8; KEY],
) -> Result<Zeroizing<Vec<u8>>, SegmentError> {
    if metadata.read_protected {
        return Err(SegmentError::Protected);
    }
    decode_payload(ciphertext, &PayloadMetadata::from(metadata), || {
        let derived_key = derive_key(key, &metadata.key_context);
        let package_key = cbc_unwrap(
            &derived_key,
            &metadata.package_iv,
            &metadata.package_wrapped,
        )?;
        cbc_unwrap(&package_key, &metadata.wrap_iv, &metadata.segment_wrapped)
    })
}

/// Shared by ordinary segments and the signed name-table reader. Transport
/// keys embedded by the publisher are admitted only by the latter.
pub(super) struct PayloadMetadata {
    pub(super) compression: Compression,
    pub(super) stored_len: u32,
    pub(super) compressed_len: u32,
    pub(super) logical_len: u32,
    pub(super) stored_sha384: [u8; DIGEST],
    pub(super) logical_sha384: [u8; DIGEST],
}

impl From<&SegmentMetadata> for PayloadMetadata {
    fn from(m: &SegmentMetadata) -> Self {
        Self {
            compression: m.compression,
            stored_len: m.stored_len,
            compressed_len: m.compressed_len,
            logical_len: m.logical_len,
            stored_sha384: m.stored_sha384,
            logical_sha384: m.logical_sha384,
        }
    }
}

#[cfg(feature = "opc-verification")]
pub(super) fn decode_inline_transport(
    ciphertext: &[u8],
    metadata: &PayloadMetadata,
    inline_key: &[u8; KEY],
) -> Result<Zeroizing<Vec<u8>>, SegmentError> {
    decode_payload(ciphertext, metadata, || Ok(Zeroizing::new(*inline_key)))
}

fn decode_payload(
    ciphertext: &[u8],
    metadata: &PayloadMetadata,
    key: impl FnOnce() -> Result<Zeroizing<[u8; KEY]>, SegmentError>,
) -> Result<Zeroizing<Vec<u8>>, SegmentError> {
    if matches!(metadata.compression, Compression::Unsupported(_)) {
        return Err(SegmentError::UnsupportedCompression);
    }
    let stored_len = check_length(metadata.stored_len)?;
    let compressed_len = check_length(metadata.compressed_len)?;
    let logical_len = check_length(metadata.logical_len)?;
    if stored_len != ciphertext.len() || compressed_len == 0 || compressed_len > stored_len {
        return Err(SegmentError::LengthMismatch);
    }
    if !stored_len.is_multiple_of(BLOCK) {
        return Err(SegmentError::NotBlockAligned);
    }
    if metadata.compression == Compression::None && compressed_len != logical_len {
        return Err(SegmentError::LengthMismatch);
    }

    // Step 1 — authenticate the stored bytes before they touch any cipher.
    verify_sha384(ciphertext, &metadata.stored_sha384)
        .map_err(|_| SegmentError::StoredHashMismatch)?;

    let segment_key = key()?;
    // Decrypt the payload with the logical hash as IV.
    let iv: &[u8; BLOCK] = metadata.logical_sha384[..BLOCK]
        .try_into()
        .expect("digest prefix is 16 bytes");
    let mut decrypted = cbc_decrypt(&segment_key, iv, ciphertext)?;

    // Step 5 — split the block-aligned plaintext into the declared payload and the CBC
    // padding that follows it. The padding is never interpreted or inspected.
    let (payload, padding) = decrypted.split_at_mut(compressed_len);
    let _ = &padding;
    let payload: &mut [u8] = payload;
    let logical = match metadata.compression {
        Compression::None => {
            if payload.len() != logical_len {
                return Err(SegmentError::LengthMismatch);
            }
            payload.to_vec().into()
        }
        Compression::Brotli => brotli_exact(payload, logical_len)?,
        Compression::Unsupported(_) => return Err(SegmentError::UnsupportedCompression),
    };

    // Step 6 — authenticate the logical bytes.
    verify_sha384(&logical, &metadata.logical_sha384)
        .map_err(|_| SegmentError::LogicalHashMismatch)?;
    Ok(logical)
}

/// Converts a declared length into a `usize`, rejecting anything above the cap.
fn check_length(declared: u32) -> Result<usize, SegmentError> {
    let length = usize::try_from(declared).map_err(|_| SegmentError::TooLarge)?;
    if length > MAX_LOGICAL_BYTES {
        return Err(SegmentError::TooLarge);
    }
    Ok(length)
}

/// Constant-time-enough comparison of a SHA-384 value against its signed counterpart.
///
/// The inputs are public-length digests of public-or-derived bytes; a straightforward
/// comparison is used, and the caller maps any mismatch onto its own error variant.
fn verify_sha384(data: &[u8], expected: &[u8; DIGEST]) -> Result<(), ()> {
    let actual = Sha384::digest(data);
    if actual.as_slice() == expected {
        Ok(())
    } else {
        Err(())
    }
}

/// SP800-108 counter-mode KDF, single 256-bit block, HMAC-SHA256.
///
/// Input: `[1u32 BE][label][0x00][context][256u32 BE]`. The result is zeroized on drop.
fn derive_key(key: &[u8; KEY], context: &[u8; 32]) -> Zeroizing<[u8; KEY]> {
    let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key).expect("HMAC key length");
    mac.update(&1u32.to_be_bytes());
    mac.update(KDF_LABEL);
    mac.update(&[0u8]);
    mac.update(context);
    mac.update(&KDF_OUTPUT_BITS.to_be_bytes());
    let mut out = Zeroizing::new([0u8; KEY]);
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

/// AES-256-CBC decryption **without padding**, returning a zeroized block-aligned buffer.
///
/// Requires the input to be a non-zero multiple of the block size; the caller's length
/// checks guarantee this for the two unwrap stages, and the segment stage re-checks.
fn cbc_decrypt(
    key: &[u8; KEY],
    iv: &[u8; BLOCK],
    input: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SegmentError> {
    if input.is_empty() || !input.len().is_multiple_of(BLOCK) {
        return Err(SegmentError::NotBlockAligned);
    }
    debug_assert!(input.len() <= MAX_LOGICAL_BYTES);
    let cipher = <cbc::Decryptor<Aes256> as KeyIvInit>::new(key.into(), iv.into());
    let mut out = Zeroizing::new(vec![0u8; input.len()]);
    cipher
        .decrypt_padded_b2b::<NoPadding>(input, &mut out)
        .map_err(|_| SegmentError::Malformed)?;
    Ok(out)
}

/// One unwrap stage: CBC decryption without padding, required to yield a 32-byte key.
///
/// The verified recipe treats each 32-byte wrapped value as a plain two-block CBC
/// ciphertext; there is no key-check, XOR or other key-wrap step.
fn cbc_unwrap(
    key: &[u8; KEY],
    iv: &[u8; BLOCK],
    input: &[u8; KEY],
) -> Result<Zeroizing<[u8; KEY]>, SegmentError> {
    let plain = cbc_decrypt(key, iv, input)?;
    let mut out = Zeroizing::new([0u8; KEY]);
    out.copy_from_slice(&plain);
    Ok(out)
}

/// Brotli-decodes `input` into exactly `expected_len` bytes in a single bounded pass.
///
/// The decoder writes into a fixed buffer of `expected_len + 1` bytes that is allocated
/// once, so the amount of memory and the amount of output are both bounded by the signed
/// logical length: a stream that decodes longer stops immediately instead of growing a
/// vector. A result is accepted only if the stream ended successfully, every declared
/// payload byte was consumed (`available_in == 0`; the decoder unloads its lookahead on
/// success, so this is exact for any payload length, including one that ends exactly at
/// its last byte) and the output is exactly `expected_len` bytes.
///
/// The strict decoder state is used, so large-window streams are not accepted.
fn brotli_exact(input: &[u8], expected_len: usize) -> Result<Zeroizing<Vec<u8>>, SegmentError> {
    type State = brotli::BrotliState<
        brotli::HeapAlloc<u8>,
        brotli::HeapAlloc<u32>,
        brotli::HeapAlloc<brotli::HuffmanCode>,
    >;

    let Some(capacity) = expected_len.checked_add(1) else {
        return Err(SegmentError::TooLarge);
    };
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(capacity)
        .map_err(|_| SegmentError::TooLarge)?;
    output.resize(capacity, 0);

    let mut state = State::new_strict(
        brotli::HeapAlloc::<u8>::default(),
        brotli::HeapAlloc::<u32>::default(),
        brotli::HeapAlloc::<brotli::HuffmanCode>::default(),
    );
    let mut available_in = input.len();
    let mut input_offset = 0usize;
    let mut available_out = capacity;
    let mut output_offset = 0usize;
    let mut written = 0usize;
    let result = brotli::BrotliDecompressStream(
        &mut available_in,
        &mut input_offset,
        input,
        &mut available_out,
        &mut output_offset,
        &mut output,
        &mut written,
        &mut state,
    );
    if !matches!(result, brotli::BrotliResult::ResultSuccess) {
        return Err(SegmentError::Malformed);
    }
    // Trailing data inside the declared payload: the stream ended before its last byte.
    if available_in != 0 || input_offset != input.len() {
        return Err(SegmentError::Malformed);
    }
    // The +1 spare byte tells "too long" apart from "too short".
    if output_offset == capacity {
        return Err(SegmentError::Truncated);
    }
    if output_offset != expected_len {
        return Err(SegmentError::LengthMismatch);
    }
    output.truncate(expected_len);
    Ok(output)
}

#[cfg(test)]
mod tests;
