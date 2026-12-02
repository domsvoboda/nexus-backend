//! Tests for the pure ordinary-segment decoder.
//!
//! Every value here is synthetic: fixed non-secret keys, simulated wrapped keys and
//! freshly generated payloads. Nothing reads a real package, a profile, a network
//! resource or a user key, and no test output contains key or payload bytes.
//!
//! The fixture builder mirrors the verified recipe *by construction* (encrypt with the
//! same primitives the decoder decrypts with), so these tests prove the decoder's
//! structure, bounds and rejection behaviour. They cannot and do not re-prove the real
//! recipe — that is what the authenticated end-to-end proof on real segments does.

use super::*;
use std::io::Write as _;

use cbc::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::NoPadding};

/// Synthetic caller key. Fixed and public on purpose.
const CALLER_KEY: [u8; KEY] = [0x11; KEY];
/// Synthetic 32-byte KDF context. Fixed and public on purpose.
const CONTEXT: [u8; 32] = [0x22; 32];

/// AES-256-CBC encryption without padding, used only to build fixtures.
fn cbc_encrypt(key: &[u8; KEY], iv: &[u8; BLOCK], input: &[u8]) -> Vec<u8> {
    assert!(!input.is_empty() && input.len().is_multiple_of(BLOCK));
    let mut out = vec![0u8; input.len()];
    <cbc::Encryptor<Aes256> as KeyIvInit>::new(key.into(), iv.into())
        .encrypt_padded_b2b::<NoPadding>(input, &mut out)
        .expect("fixture encryption");
    out
}

fn sha384(data: &[u8]) -> [u8; DIGEST] {
    Sha384::digest(data).into()
}

/// Builds a complete synthetic segment (stored bytes + metadata) from a logical payload.
///
/// Picks a real wrapped-key chain: `package_key = encrypt(derived, package_iv)` and
/// `segment_key = encrypt(package_key, wrap_iv)`, so the decoder's two unwrap stages
/// must reproduce exactly those keys.
struct Fixture {
    stored: Vec<u8>,
    metadata: SegmentMetadata,
    /// The encrypted payload bytes, i.e. what the decoder must consume before decoding.
    decrypted_payload: Vec<u8>,
    package_key: [u8; KEY],
    segment_key: [u8; KEY],
}

fn build(
    logical: &[u8],
    compression: Compression,
    read_protected: bool,
    package_iv: [u8; BLOCK],
    wrap_iv: [u8; BLOCK],
) -> Fixture {
    let payload = match compression {
        Compression::None => logical.to_vec(),
        Compression::Brotli => {
            let mut out = Vec::new();
            brotli::CompressorWriter::new(&mut out, 4096, 5, 22)
                .write_all(logical)
                .unwrap();
            out
        }
        Compression::Unsupported(tag) => panic!("unsupported tag {tag} has no payload"),
    };
    assert!(!payload.is_empty());
    // Pad the payload to a block boundary with deterministic, non-zero bytes so the
    // decoder never sees a well-known pad pattern.
    let padded_len = payload.len().div_ceil(BLOCK) * BLOCK;
    let mut padded = payload.clone();
    padded.extend((0..(padded_len - payload.len())).map(|i| 0xA5 ^ (i as u8)));

    let derived = derive_key(&CALLER_KEY, &CONTEXT);
    let package_key = [0x33; KEY];
    let segment_key = [0x44; KEY];
    let package_wrapped = cbc_encrypt(&derived, &package_iv, &package_key);
    let segment_wrapped = cbc_encrypt(&package_key, &wrap_iv, &segment_key);

    let logical_sha384 = sha384(logical);
    let iv: [u8; BLOCK] = logical_sha384[..BLOCK].try_into().unwrap();
    let stored = cbc_encrypt(&segment_key, &iv, &padded);
    let stored_sha384 = sha384(&stored);

    let metadata = SegmentMetadata {
        read_protected,
        compression,
        stored_len: u32::try_from(stored.len()).unwrap(),
        compressed_len: u32::try_from(payload.len()).unwrap(),
        logical_len: u32::try_from(logical.len()).unwrap(),
        stored_sha384,
        logical_sha384,
        key_context: CONTEXT,
        package_iv,
        package_wrapped: package_wrapped.try_into().unwrap(),
        wrap_iv,
        segment_wrapped: segment_wrapped.try_into().unwrap(),
    };
    Fixture {
        stored,
        metadata,
        decrypted_payload: payload,
        package_key,
        segment_key,
    }
}

/// The canonical Brotli fixture: similar to the real 96/83/99 sample in shape only.
fn brotli_fixture() -> Fixture {
    // Long enough that the Brotli stream itself is not a multiple of the AES block size,
    // which is what makes `compressed_len < stored_len` meaningful.
    let logical = brotli_logical();
    build(
        &logical,
        Compression::Brotli,
        false,
        [0x01; BLOCK],
        [0x02; BLOCK],
    )
}

/// The canonical synthetic Brotli payload.
fn brotli_logical() -> Vec<u8> {
    b"ordinary segment: deterministic synthetic payload\n".repeat(6)
}

/// An uncompressed fixture whose stored length is block padded past the logical length.
fn none_fixture() -> Fixture {
    let logical: Vec<u8> = (0..70u8).cycle().take(70).collect();
    build(
        &logical,
        Compression::None,
        false,
        [0x03; BLOCK],
        [0x04; BLOCK],
    )
}

/// A Brotli fixture whose plaintext is far from block aligned (1 byte of padding only).
fn brotli_unaligned_fixture() -> Fixture {
    let logical: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
    build(
        &logical,
        Compression::Brotli,
        false,
        [0x05; BLOCK],
        [0x06; BLOCK],
    )
}

#[test]
fn brotli_segment_decodes_to_exact_logical_bytes() {
    let logical = brotli_logical();
    let fixture = brotli_fixture();
    // The fixture really is padded: stored is a block multiple, payload is not.
    assert_eq!(fixture.metadata.stored_len % BLOCK as u32, 0);
    assert!(fixture.metadata.compressed_len < fixture.metadata.stored_len);

    let decoded = decode_ordinary(&fixture.stored, &fixture.metadata, &CALLER_KEY).expect("decode");
    assert_eq!(decoded.as_slice(), logical.as_slice());
}

#[test]
fn unwrap_stages_reproduce_the_derived_chain() {
    let fixture = none_fixture();
    let derived = derive_key(&CALLER_KEY, &CONTEXT);
    let package = cbc_unwrap(
        &derived,
        &fixture.metadata.package_iv,
        &fixture.metadata.package_wrapped,
    )
    .unwrap();
    assert_eq!(*package, fixture.package_key);
    let segment = cbc_unwrap(
        &package,
        &fixture.metadata.wrap_iv,
        &fixture.metadata.segment_wrapped,
    )
    .unwrap();
    assert_eq!(*segment, fixture.segment_key);
    // And the payload ciphertext really is the segment key's CBC output.
    let iv: [u8; BLOCK] = fixture.metadata.logical_sha384[..BLOCK].try_into().unwrap();
    let expected_cipher = cbc_encrypt(&fixture.segment_key, &iv, &build_expected_padded(&fixture));
    assert_eq!(fixture.stored, expected_cipher);
    assert_eq!(
        decode_ordinary(&fixture.stored, &fixture.metadata, &CALLER_KEY)
            .unwrap()
            .as_slice(),
        fixture.decrypted_payload.as_slice()
    );
}

/// Re-pads the fixture's payload exactly as `build` did.
fn build_expected_padded(fixture: &Fixture) -> Vec<u8> {
    let mut padded = fixture.decrypted_payload.clone();
    let padded_len = padded.len().div_ceil(BLOCK) * BLOCK;
    padded.extend((0..(padded_len - fixture.decrypted_payload.len())).map(|i| 0xA5 ^ (i as u8)));
    padded
}

#[test]
fn uncompressed_segment_ignores_block_padding_tail() {
    let fixture = none_fixture();
    assert!(fixture.metadata.stored_len > fixture.metadata.compressed_len);
    assert_eq!(
        fixture.metadata.compressed_len,
        fixture.metadata.logical_len
    );
    let decoded = decode_ordinary(&fixture.stored, &fixture.metadata, &CALLER_KEY).expect("decode");
    assert_eq!(decoded.as_slice(), fixture.decrypted_payload.as_slice());
}

#[test]
fn brotli_segment_with_one_byte_of_padding_decodes() {
    let logical: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
    let fixture = brotli_unaligned_fixture();
    let decoded = decode_ordinary(&fixture.stored, &fixture.metadata, &CALLER_KEY).expect("decode");
    assert_eq!(decoded.as_slice(), logical.as_slice());
}

#[test]
fn kdf_is_sp800_108_counter_mode_with_the_verified_label() {
    // Independent recomputation from the published message layout.
    let mut message = Vec::new();
    message.extend_from_slice(&1u32.to_be_bytes());
    message.extend_from_slice(b"MSIXVC2:PackageData:AES_256_CBC");
    message.push(0);
    message.extend_from_slice(&CONTEXT);
    message.extend_from_slice(&256u32.to_be_bytes());
    let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&CALLER_KEY).unwrap();
    mac.update(&message);
    let expected: [u8; KEY] = mac.finalize().into_bytes().into();
    assert_eq!(*derive_key(&CALLER_KEY, &CONTEXT), expected);
    // It must depend on both the key and the context.
    assert_ne!(*derive_key(&CALLER_KEY, &[0x23; 32]), expected);
    assert_ne!(*derive_key(&[0x12; KEY], &CONTEXT), expected);
}

#[test]
fn truncated_brotli_stream_is_rejected() {
    let fixture = brotli_fixture();
    let mut truncated: Vec<u8> = fixture.decrypted_payload.clone();
    truncated.truncate(truncated.len() / 2);
    assert!(brotli_exact(&truncated, fixture.metadata.logical_len as usize).is_err());
}

#[test]
fn brotli_trailing_bytes_after_the_stream_are_rejected() {
    let fixture = brotli_fixture();
    let expected = fixture.metadata.logical_len as usize;
    assert!(brotli_exact(&fixture.decrypted_payload, expected).is_ok());
    // A full extra *block* after a complete stream must be refused: it is not payload,
    // and accepting it would mean ignoring unaccounted trailing input. The extra bytes
    // are 0xFF rather than zero because a real block-aligned Brotli stream legitimately
    // continues into the CBC padding, which Brotli skips without emitting output.
    let mut extended: Vec<u8> = fixture.decrypted_payload.clone();
    extended.extend_from_slice(&[0xFF; 32]);
    assert_eq!(
        brotli_exact(&extended, expected).unwrap_err(),
        SegmentError::Malformed
    );
}

#[test]
fn brotli_output_longer_than_declared_is_rejected() {
    let fixture = brotli_fixture();
    let shorter = fixture.metadata.logical_len as usize - 1;
    assert_eq!(
        brotli_exact(&fixture.decrypted_payload, shorter).unwrap_err(),
        SegmentError::Truncated
    );
}

#[test]
fn stored_hash_mismatch_is_rejected_before_decryption() {
    let fixture = brotli_fixture();
    let mut metadata = fixture.metadata.clone();
    metadata.stored_sha384[0] ^= 0xFF;
    assert_eq!(
        decode_ordinary(&fixture.stored, &metadata, &CALLER_KEY).unwrap_err(),
        SegmentError::StoredHashMismatch
    );
    // Corrupting the ciphertext itself with a still-outdated hash is also a mismatch,
    // and it must be reported as such rather than as a decryption error.
    let mut stored = fixture.stored.clone();
    stored[3] ^= 0xFF;
    assert_eq!(
        decode_ordinary(&stored, &fixture.metadata, &CALLER_KEY).unwrap_err(),
        SegmentError::StoredHashMismatch
    );
}

#[test]
fn logical_hash_mismatch_is_rejected() {
    // Uncompressed segment: the payload is served verbatim, so a wrong signed logical
    // hash is reported as a logical mismatch (nothing downstream can mask it).
    let fixture = none_fixture();
    let mut metadata = fixture.metadata.clone();
    metadata.logical_sha384[1] ^= 0xFF;
    assert_eq!(
        decode_ordinary(&fixture.stored, &metadata, &CALLER_KEY).unwrap_err(),
        SegmentError::LogicalHashMismatch
    );
    // Brotli segment: the logical hash is also the payload IV, so a wrong one usually
    // corrupts the stream first; either rejection is acceptable, success is not.
    let brotli = brotli_fixture();
    let mut metadata = brotli.metadata.clone();
    metadata.logical_sha384[1] ^= 0xFF;
    assert!(
        decode_ordinary(&brotli.stored, &metadata, &CALLER_KEY).is_err(),
        "a wrong logical hash must never decode"
    );
}

#[test]
fn wrong_caller_key_is_rejected() {
    let fixture = brotli_fixture();
    // A wrong caller key breaks the unwrap chain; the payload then fails its gate.
    let error = decode_ordinary(&fixture.stored, &fixture.metadata, &[0x99; KEY]).unwrap_err();
    assert!(
        matches!(
            error,
            SegmentError::LogicalHashMismatch
                | SegmentError::Malformed
                | SegmentError::LengthMismatch
        ),
        "unexpected error for wrong key"
    );
}

#[test]
fn read_protected_segment_is_rejected() {
    let fixture = brotli_fixture();
    let mut metadata = fixture.metadata.clone();
    metadata.read_protected = true;
    assert_eq!(
        decode_ordinary(&fixture.stored, &metadata, &CALLER_KEY).unwrap_err(),
        SegmentError::Protected
    );
}

#[test]
fn unsupported_compression_is_rejected() {
    let fixture = brotli_fixture();
    let mut metadata = fixture.metadata.clone();
    metadata.compression = Compression::from_tag(7);
    assert_eq!(metadata.compression, Compression::Unsupported(7));
    assert_eq!(
        decode_ordinary(&fixture.stored, &metadata, &CALLER_KEY).unwrap_err(),
        SegmentError::UnsupportedCompression
    );
}

#[test]
fn compression_tags_map_to_the_supported_modes() {
    assert_eq!(Compression::from_tag(0), Compression::None);
    assert_eq!(Compression::from_tag(2), Compression::Brotli);
    assert_eq!(Compression::from_tag(1), Compression::Unsupported(1));
    assert_eq!(Compression::from_tag(7), Compression::Unsupported(7));
    assert_eq!(
        Compression::from_tag(u16::MAX),
        Compression::Unsupported(u16::MAX)
    );
}

#[test]
fn oversized_declared_lengths_are_rejected_without_allocation() {
    let fixture = none_fixture();
    for mutate in [
        (|m: &mut SegmentMetadata| m.logical_len = MAX_LOGICAL_BYTES as u32 + 1)
            as fn(&mut SegmentMetadata),
        |m: &mut SegmentMetadata| m.compressed_len = MAX_LOGICAL_BYTES as u32 + 1,
        |m: &mut SegmentMetadata| m.stored_len = MAX_LOGICAL_BYTES as u32 + 1,
    ] {
        let mut metadata = fixture.metadata.clone();
        mutate(&mut metadata);
        assert_eq!(
            decode_ordinary(&fixture.stored, &metadata, &CALLER_KEY).unwrap_err(),
            SegmentError::TooLarge
        );
    }
}

#[test]
fn length_disagreements_are_rejected() {
    let fixture = brotli_fixture();
    // Declared stored length must equal the supplied ciphertext length.
    let mut metadata = fixture.metadata.clone();
    metadata.stored_len += BLOCK as u32;
    assert_eq!(
        decode_ordinary(&fixture.stored, &metadata, &CALLER_KEY).unwrap_err(),
        SegmentError::LengthMismatch
    );
    // Payload length cannot exceed the stored length.
    let mut metadata = fixture.metadata.clone();
    metadata.compressed_len = metadata.stored_len + BLOCK as u32;
    assert_eq!(
        decode_ordinary(&fixture.stored, &metadata, &CALLER_KEY).unwrap_err(),
        SegmentError::LengthMismatch
    );
    // Payload length cannot be zero.
    let mut metadata = fixture.metadata.clone();
    metadata.compressed_len = 0;
    assert_eq!(
        decode_ordinary(&fixture.stored, &metadata, &CALLER_KEY).unwrap_err(),
        SegmentError::LengthMismatch
    );
    // Uncompressed payloads must declare compressed_len == logical_len.
    let none = none_fixture();
    let mut metadata = none.metadata.clone();
    metadata.compressed_len -= 1;
    assert_eq!(
        decode_ordinary(&none.stored, &metadata, &CALLER_KEY).unwrap_err(),
        SegmentError::LengthMismatch
    );
}

#[test]
fn unaligned_ciphertext_is_rejected() {
    let fixture = brotli_fixture();
    // A ciphertext that is not a whole number of AES blocks must be refused. The length
    // guard runs first (compressed_len cannot exceed stored_len), so the fixture declares
    // consistent lengths and only the alignment is wrong.
    let short = &fixture.stored[..fixture.stored.len() - 8];
    let mut metadata = fixture.metadata.clone();
    metadata.stored_len = u32::try_from(short.len()).unwrap();
    metadata.compressed_len = metadata.compressed_len.min(metadata.stored_len);
    assert!(
        !metadata.stored_len.is_multiple_of(BLOCK as u32),
        "the fixture must actually be unaligned"
    );
    assert_eq!(
        decode_ordinary(short, &metadata, &CALLER_KEY).unwrap_err(),
        SegmentError::NotBlockAligned
    );
    // An empty ciphertext cannot be block aligned; a zero payload length is refused
    // by the length guard first.
    let mut metadata = fixture.metadata.clone();
    metadata.stored_len = 0;
    assert_eq!(
        decode_ordinary(&[], &metadata, &CALLER_KEY).unwrap_err(),
        SegmentError::LengthMismatch
    );
}

#[test]
fn malformed_brotli_payload_is_rejected_after_the_stored_gate() {
    // A structurally valid fixture whose "payload" is not a Brotli stream at all.
    let fixture = build(
        &[0u8; 64],
        Compression::None,
        false,
        [0x07; BLOCK],
        [0x08; BLOCK],
    );
    let mut metadata = fixture.metadata.clone();
    metadata.compression = Compression::Brotli;
    metadata.logical_len = 32;
    assert_eq!(
        decode_ordinary(&fixture.stored, &metadata, &CALLER_KEY).unwrap_err(),
        SegmentError::Malformed
    );
}

#[test]
fn trailing_ciphertext_after_the_declared_range_is_rejected() {
    let fixture = brotli_fixture();
    let mut stored = fixture.stored.clone();
    stored.extend_from_slice(&[0u8; BLOCK]);
    // Declared lengths are validated before hashing, so an over-long ciphertext is
    // reported as a length mismatch: the buffer is never hashed, decrypted or decoded.
    assert_eq!(
        decode_ordinary(&stored, &fixture.metadata, &CALLER_KEY).unwrap_err(),
        SegmentError::LengthMismatch
    );
}

#[test]
fn digest_helper_matches_a_known_sha384_value() {
    // SHA-384("abc") from NIST FIPS 180-4 test vectors.
    let expected = [
        0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50,
        0x07, 0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff,
        0x5b, 0xed, 0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34,
        0xc8, 0x25, 0xa7,
    ];
    assert_eq!(sha384(b"abc"), expected);
    assert!(verify_sha384(b"abc", &expected).is_ok());
    assert!(verify_sha384(b"abd", &expected).is_err());
}

#[test]
fn debug_output_contains_no_key_or_digest_material() {
    let fixture = brotli_fixture();
    let rendered = format!(
        "{:?} {:?}",
        fixture.metadata,
        SegmentError::LogicalHashMismatch
    );
    assert!(rendered.contains("SegmentMetadata"));
    assert!(rendered.contains("logical_len"));
    assert!(!rendered.contains("package_wrapped"));
    assert!(!rendered.contains("key_context"));
    // No hex form of the synthetic caller key or of the signed digests appears.
    let ctx_hex: String = CONTEXT.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!rendered.contains(&ctx_hex));
    let digest_hex: String = fixture
        .metadata
        .logical_sha384
        .iter()
        .take(4)
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(!rendered.contains(&digest_hex));
}

/// Deterministic, moderately compressible test payload of an exact length.
fn payload_of(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i % 61) as u8 ^ ((i / 61) % 7) as u8)
        .collect()
}

#[test]
fn brotli_exact_lengths_across_the_block_and_word_boundaries_are_accepted() {
    // Payload lengths at and around multiples of 12/16/32 exercise the decoder's
    // read-ahead: the declared payload is exactly the stream and nothing else.
    for len in [
        1usize, 7, 11, 12, 13, 15, 16, 17, 31, 32, 33, 48, 64, 99, 128, 4096,
    ] {
        let logical = payload_of(len);
        let fixture = build(
            &logical,
            Compression::Brotli,
            false,
            [0x0B; BLOCK],
            [0x0C; BLOCK],
        );
        let decoded = decode_ordinary(&fixture.stored, &fixture.metadata, &CALLER_KEY)
            .unwrap_or_else(|_| panic!("len {len} must decode"));
        assert_eq!(decoded.len(), len);
        assert_eq!(decoded.as_slice(), logical.as_slice());
    }
}

#[test]
fn brotli_payload_with_extra_trailing_bytes_is_rejected_for_any_stream_length() {
    for len in [1usize, 12, 16, 32, 99, 4096] {
        let logical = payload_of(len);
        let mut stream: Vec<u8> = {
            let mut out = Vec::new();
            brotli::CompressorWriter::new(&mut out, 4096, 5, 22)
                .write_all(&logical)
                .unwrap();
            out
        };
        // Exactly the stream: accepted.
        assert!(brotli_exact(&stream, len).is_ok(), "len {len}");
        // One stray byte after the stream: rejected.
        stream.push(0x00);
        assert_eq!(
            brotli_exact(&stream, len).unwrap_err(),
            SegmentError::Malformed
        );
        stream.pop();
        // A whole extra block of stray bytes: rejected too.
        stream.extend_from_slice(&[0x00; BLOCK]);
        assert_eq!(
            brotli_exact(&stream, len).unwrap_err(),
            SegmentError::Malformed
        );
    }
}

#[test]
fn none_payload_with_shorter_padded_tail_is_not_logical_data() {
    // An uncompressed payload whose stored form is padded by 3 bytes.
    let logical = payload_of(61);
    let fixture = build(
        &logical,
        Compression::None,
        false,
        [0x0D; BLOCK],
        [0x0E; BLOCK],
    );
    assert_eq!(fixture.metadata.compressed_len, 61);
    assert_eq!(fixture.metadata.stored_len, 64);
    let decoded = decode_ordinary(&fixture.stored, &fixture.metadata, &CALLER_KEY).unwrap();
    assert_eq!(decoded.as_slice(), logical.as_slice());
    // Declaring the padded length as payload changes the logical length and must fail
    // its signed hash rather than silently returning padding.
    let mut metadata = fixture.metadata.clone();
    metadata.compressed_len = 64;
    metadata.logical_len = 64;
    assert_eq!(
        decode_ordinary(&fixture.stored, &metadata, &CALLER_KEY).unwrap_err(),
        SegmentError::LogicalHashMismatch
    );
}
