use std::io::Cursor;

use super::*;
use crate::msixvc2::{
    opc::{RevocationLists, verify},
    segment::Compression,
};

fn file(offset: u64, secondary: bool, protected: bool, digest: u8) -> WireFile {
    WireFile {
        chunk_id: 1,
        file_id: 1,
        logical_len: 1,
        logical_hash: [4; 48],
        protected,
        segments: vec![PayloadSegment {
            range: BoxRange {
                path: Arc::from("box"),
                offset,
                len: 16,
            },
            payload: PayloadMetadata {
                compression: Compression::None,
                stored_len: 16,
                compressed_len: 1,
                logical_len: 1,
                stored_sha384: [digest; 48],
                logical_sha384: [4; 48],
            },
            key: SegmentKey::Inline(Zeroizing::new([2; 32])),
            secondary,
        }],
    }
}

#[test]
fn shared_ranges_require_one_unambiguous_primary_and_consistent_metadata() {
    let validate = |files: &[WireFile]| checked_ranges(files, std::iter::empty());
    assert!(
        validate(&[
            file(0, false, false, 1),
            file(0, true, false, 1),
            file(16, false, false, 1)
        ])
        .is_ok()
    );
    assert!(validate(&[file(0, true, false, 1), file(0, false, false, 1)]).is_ok());
    assert!(validate(&[file(0, true, false, 1)]).is_err());
    assert!(validate(&[file(0, false, false, 1), file(0, false, false, 1)]).is_err());
    assert!(validate(&[file(0, false, false, 1), file(0, true, false, 2)]).is_err());
    assert!(validate(&[file(0, false, false, 1), file(0, true, true, 1)]).is_err());
    assert!(validate(&[file(0, false, false, 1), file(15, false, false, 1)]).is_err());
    assert!(validate(&[file(u64::MAX - 15, false, false, 1)]).is_err());
}

#[test]
fn protected_decoder_refuses_before_key_lookup_even_on_invalid_data() {
    let wire = file(0, false, true, 0);
    let f = PayloadFile {
        name: FileName {
            path: "protected.exe".into(),
            chunk_id: 1,
            file_id: 1,
            logical_len: 1,
            read_protected: true,
        },
        wire: &wire,
    };
    assert_eq!(
        f.decode_ordinary(0, &[0; 16], |_| panic!(
            "protected file must not ask for a key"
        ))
        .err(),
        Some(PayloadError::Protected)
    );
    assert_eq!(
        f.verify_stored(0, &[0; 16]).err(),
        Some(PayloadError::Payload)
    );
}

#[test]
#[ignore = "requires original signed retail descriptors and current DER CRLs at MSIXVC2_FIXTURE_DIR"]
fn real_payload_plans_bind_direct_indirect_protected_and_shared_records() {
    let root = std::path::PathBuf::from(std::env::var_os("MSIXVC2_FIXTURE_DIR").unwrap());
    let crl_root = std::fs::read(root.join("opc-root.crl.der")).unwrap();
    let crl_intermediate = std::fs::read(root.join("opc-pca.crl.der")).unwrap();
    for (name, store, content, expected) in [
        (
            "morrowind.msixvc",
            "BXVCFBJBNS17",
            "64ec2e44-0e42-4e80-b9d5-9a0395f5ff63",
            PayloadStats {
                file_count: 212,
                segment_references: 4765,
                unique_ranges: 4748,
                protected_files: 3,
                logical_bytes: 1273907761,
            },
        ),
        (
            "fuzion.msixvc",
            "C2P985H1H42H",
            "bc3ea99f-9654-445f-8e1c-100b0ce16047",
            PayloadStats {
                file_count: 217,
                segment_references: 5117,
                unique_ranges: 4650,
                protected_files: 3,
                logical_bytes: 2302835436,
            },
        ),
    ] {
        let bytes = std::fs::read(root.join(name)).unwrap();
        let verified = verify(
            Cursor::new(&bytes),
            RevocationLists {
                root: &crl_root,
                intermediate: &crl_intermediate,
            },
        )
        .unwrap();
        let content = Uuid::parse_str(content).unwrap();
        assert_eq!(
            FilePayloadPlan::from_verified(&verified, "000000000000", content).err(),
            Some(PayloadError::Metadata)
        );
        let plan = FilePayloadPlan::from_verified(&verified, store, content)
            .expect("signed payload graph");
        assert_eq!(plan.stats(), expected);
    }
}
