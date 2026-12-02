use std::io::Write;

use super::*;

fn repack(
    input: &[u8],
    mut change: impl FnMut(&str, &mut Vec<u8>),
    extra: Option<&str>,
) -> Vec<u8> {
    let mut existing = zip::ZipArchive::new(Cursor::new(input)).unwrap();
    let mut out = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for i in 0..existing.len() {
        let mut file = existing.by_index(i).unwrap();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        change(file.name(), &mut bytes);
        out.start_file(file.name(), options).unwrap();
        out.write_all(&bytes).unwrap();
    }
    if let Some(name) = extra {
        out.start_file(name, options).unwrap();
        out.write_all(b"synthetic extra part").unwrap();
    }
    out.finish().unwrap().into_inner()
}

fn mutate_opening_text(bytes: &mut [u8], element: &[u8]) {
    let start = bytes
        .windows(element.len())
        .position(|w| w == element)
        .unwrap()
        + element.len();
    bytes[start] = if bytes[start] == b'A' { b'B' } else { b'A' };
}

fn missing_crls() -> RevocationLists<'static> {
    RevocationLists {
        root: &[],
        intermediate: &[],
    }
}

#[test]
fn rejects_unsigned_or_ambiguous_signature_locator() {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    zip.start_file("XboxPackage.cbor", options).unwrap();
    zip.write_all(b"unsigned").unwrap();
    let bytes = zip.finish().unwrap().into_inner();
    assert_eq!(
        verify(Cursor::new(&bytes), missing_crls()).err(),
        Some(OpcError::SignatureProfile)
    );
    let first = format!("{SIGNATURE_DIR}first.psdsxs");
    let second = format!("{SIGNATURE_DIR}second.psdsxs");
    let with_one = repack(&bytes, |_, _| {}, Some(&first));
    let ambiguous = repack(&with_one, |_, _| {}, Some(&second));
    assert_eq!(
        verify(Cursor::new(&ambiguous), missing_crls()).err(),
        Some(OpcError::SignatureProfile)
    );
}

#[test]
#[ignore = "requires original descriptors and current DER CRLs at MSIXVC2_FIXTURE_DIR"]
fn real_signed_profiles_have_verified_part_coverage() {
    let dir = std::path::PathBuf::from(std::env::var_os("MSIXVC2_FIXTURE_DIR").unwrap());
    let crl_root = std::fs::read(dir.join("opc-root.crl.der")).unwrap();
    let crl_intermediate = std::fs::read(dir.join("opc-pca.crl.der")).unwrap();
    let lists = || RevocationLists {
        root: &crl_root,
        intermediate: &crl_intermediate,
    };
    for (fixture, expected_parts) in [("morrowind.msixvc", 19), ("fuzion.msixvc", 20)] {
        let bytes = std::fs::read(dir.join(fixture)).unwrap();
        let verified =
            verify(Cursor::new(&bytes), lists()).expect("authentic current retail signature");
        assert_eq!(verified.part_names().count(), expected_parts);
        for name in [
            "XboxPackage.cbor",
            "Chunks/1000.cbor",
            "UserData/MicrosoftGame.config",
        ] {
            assert!(verified.part(name).is_some_and(|p| !p.is_empty()));
        }
        assert!(verified.part(CONTENT_TYPES).is_none());
        assert!(
            !verified
                .part_names()
                .any(|name| name.starts_with(SIGNATURE_DIR))
        );
        assert_eq!(
            verify(Cursor::new(&bytes), missing_crls()).err(),
            Some(OpcError::RevocationMaterial)
        );
        let swapped = RevocationLists {
            root: &crl_intermediate,
            intermediate: &crl_root,
        };
        assert_eq!(
            verify(Cursor::new(&bytes), swapped).err(),
            Some(OpcError::RevocationMaterial)
        );

        let mut corrupted = crl_intermediate.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        let invalid = RevocationLists {
            root: &crl_root,
            intermediate: &corrupted,
        };
        assert_eq!(
            verify(Cursor::new(&bytes), invalid).err(),
            Some(OpcError::Chain)
        );

        for (marker, expected_error) in [
            (&b"<SignatureValue>"[..], OpcError::Signature),
            (&b"<DigestValue>"[..], OpcError::Signature),
            (&b"<X509Certificate>"[..], OpcError::Signer),
        ] {
            let modified = repack(
                &bytes,
                |name, data| {
                    if name.starts_with(SIGNATURE_DIR) {
                        mutate_opening_text(data, marker);
                    }
                },
                None,
            );
            assert_eq!(
                verify(Cursor::new(&modified), lists()).err(),
                Some(expected_error)
            );
        }
        let changed_part = repack(
            &bytes,
            |name, data| {
                if name == "UserData/Metadata.json" {
                    data.push(b' ');
                }
            },
            None,
        );
        assert_eq!(
            verify(Cursor::new(&changed_part), lists()).err(),
            Some(OpcError::PartDigest)
        );
        let unsigned_part = repack(&bytes, |_, _| {}, Some("Files/0.cbor"));
        assert_eq!(
            verify(Cursor::new(&unsigned_part), lists()).err(),
            Some(OpcError::Coverage)
        );
    }
}
