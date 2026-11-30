use super::*;

#[test]
fn arbitrary_truncated_headers_return_errors() {
    let control = Cancellation::default();
    for size in 0..400 {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&vec![0; size]).unwrap();
        assert!(
            Encrypted::open(
                &file,
                0,
                size as u64,
                None,
                &KeyCollection::default(),
                &control
            )
            .is_err()
        );
    }
}

fn fixture() -> File {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(include_bytes!("../tests/fixtures/encrypted/synthetic.exph"))
        .unwrap();
    file
}
fn keys() -> KeyCollection {
    let mut keys = KeyCollection::default();
    let id: Vec<_> = (32..64).collect();
    keys.add(
        KeyId::Guid((
            uuid::Uuid::from_bytes_le(id[..16].try_into().unwrap()),
            uuid::Uuid::from_bytes_le(id[16..].try_into().unwrap()),
        )),
        (0..32).collect(),
    );
    let outer: Vec<_> = (64..96).collect();
    keys.add(
        KeyId::Guid((
            uuid::Uuid::from_bytes_le(outer[..16].try_into().unwrap()),
            uuid::Uuid::from_bytes_le(outer[16..].try_into().unwrap()),
        )),
        (0..32).collect(),
    );
    keys
}
#[test]
fn prepares_independent_xts_deflate_fixture_with_original_names_and_footprints() {
    let file = fixture();
    let control = Cancellation::default();
    let package = Encrypted::open(
        &file,
        0,
        file.metadata().unwrap().len(),
        None,
        &keys(),
        &control,
    )
    .unwrap();
    let root = tempfile::tempdir().unwrap();
    let destination = root.path().join("layout");
    let emitted = package.prepare(&file, &destination, &control).unwrap();
    assert_emitted_inventory(&destination, &emitted);
    let data = std::fs::read(destination.join("Assets/Data.bin")).unwrap();
    assert_eq!(data.len(), 66001);
    assert_eq!(
        Sha256::digest(&data).as_slice(),
        &[
            71, 70, 148, 55, 53, 232, 125, 16, 115, 73, 53, 84, 31, 38, 38, 71, 79, 77, 206, 75,
            164, 22, 42, 78, 161, 176, 157, 103, 254, 252, 14, 114
        ]
    );
    assert_eq!(
        std::fs::read(destination.join("Plain.txt")).unwrap(),
        b"independently checked deflate\n"
    );
    assert_eq!(std::fs::read(destination.join("Empty.dat")).unwrap(), b"");
    assert_eq!(
        std::fs::read(destination.join("AppxSignature.p7x")).unwrap(),
        b"original signature bytes"
    );
    assert_eq!(
        std::fs::read(destination.join("AppxMetadata/CodeIntegrity.cat")).unwrap(),
        b"original integrity bytes"
    );
}

#[test]
fn enumerates_mixed_members_by_manifest_ranges_and_prepares_selected_contents() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(include_bytes!("../tests/fixtures/encrypted/mixed.exbh"))
        .unwrap();
    let control = Cancellation::default();
    let mut bundle = Bundle::open(file.path(), &keys(), &control).unwrap();
    assert_eq!(
        bundle
            .members
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>(),
        ["Different.appx", "Neutral.appx", "Locales.appx"]
    );
    let root = tempfile::tempdir().unwrap();
    let emitted = bundle
        .prepare_member(1, &root.path().join("selected"), &control)
        .unwrap();
    assert_emitted_inventory(&root.path().join("selected"), &emitted);
    assert_eq!(
        std::fs::read(root.path().join("selected/AppxMetadata/CodeIntegrity.cat")).unwrap(),
        b"original integrity bytes"
    );
    let emitted = bundle
        .prepare_member(2, &root.path().join("resource"), &control)
        .unwrap();
    assert_emitted_inventory(&root.path().join("resource"), &emitted);
    assert_eq!(
        std::fs::read(root.path().join("resource/resource.dat")).unwrap(),
        b"plain resource bytes\n"
    );
    assert_eq!(
        std::fs::read(root.path().join("resource/AppxSignature.p7x")).unwrap(),
        b"original plain signature"
    );
}

fn raw_fixture() -> Vec<u8> {
    include_bytes!("../tests/fixtures/encrypted/synthetic.exph").to_vec()
}
fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}
fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}
fn footer(bytes: &[u8], id: u64) -> usize {
    let offset = u64_at(bytes, 14) as usize;
    (offset..offset + u64_at(bytes, 22) as usize)
        .step_by(40)
        .find(|at| u64_at(bytes, at + 8) == id)
        .unwrap()
}
fn file_with(bytes: &[u8]) -> File {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(bytes).unwrap();
    file
}
#[test]
fn truncated_deflate_terminator_never_publishes_a_layout() {
    let mut bytes = raw_fixture();
    let record = footer(&bytes, 20);
    let stored = u64_at(&bytes, record + 32);
    put64(&mut bytes, record + 32, stored - 1);
    let file = file_with(&bytes);
    let control = Cancellation::default();
    let package = Encrypted::open(&file, 0, bytes.len() as u64, None, &keys(), &control).unwrap();
    let root = tempfile::tempdir().unwrap();
    assert!(
        package
            .prepare(&file, &root.path().join("layout"), &control)
            .is_err()
    );
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}

// Replace only original blockmap bytes and the descriptors which bind them.
// This models malformed, internally consistent metadata without touching crypto.
fn map_fixture(edit: impl FnOnce(String) -> String) -> Vec<u8> {
    let mut bytes = raw_fixture();
    let record = footer(&bytes, 999);
    let start = u64_at(&bytes, record + 16) as usize;
    let stored = u64_at(&bytes, record + 32) as usize;
    let mut map = String::new();
    flate2::read::DeflateDecoder::new(&bytes[start..start + stored])
        .read_to_string(&mut map)
        .unwrap();
    let map = edit(map).into_bytes();
    let mut deflate =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    deflate.write_all(&map).unwrap();
    let compressed = deflate.finish().unwrap();
    let old_footer = u64_at(&bytes, 14) as usize;
    let delta = compressed.len() as i64 - stored as i64;
    bytes.splice(start..start + stored, compressed.clone());
    put64(&mut bytes, 14, (old_footer as i64 + delta) as u64);
    for at in [38, 56] {
        let value = u64_at(&bytes, at);
        put64(&mut bytes, at, (value as i64 + delta) as u64);
    }
    let record = footer(&bytes, 999);
    put64(&mut bytes, record + 24, map.len() as u64);
    put64(&mut bytes, record + 32, compressed.len() as u64);
    let header = u16::from_le_bytes(bytes[4..6].try_into().unwrap()) as usize;
    bytes[header - 32..header].copy_from_slice(&Sha256::digest(&map));
    bytes
}
fn without_file_hash(xml: String, name: &str) -> String {
    let file = xml.find(&format!("Name=\"{name}\"")).unwrap();
    let start = file + xml[file..].find("<b2:FileHash").unwrap();
    let end = start + xml[start..].find("/>").unwrap() + 2;
    xml[..start].to_owned() + &xml[end..]
}

#[test]
fn container_empty_files_without_file_hash_are_verified_by_exact_length() {
    let bytes = map_fixture(|xml| without_file_hash(xml, "Empty.dat"));
    let file = file_with(&bytes);
    let control = Cancellation::default();
    let package = Encrypted::open(&file, 0, bytes.len() as u64, None, &keys(), &control).unwrap();
    let root = tempfile::tempdir().unwrap();
    let destination = root.path().join("layout");
    let emitted = package.prepare(&file, &destination, &control).unwrap();
    assert_eq!(std::fs::read(destination.join("Empty.dat")).unwrap(), b"");
    assert_emitted_inventory(&destination, &emitted);
}

#[test]
fn container_nonempty_files_still_require_plaintext_file_hash() {
    let bytes = map_fixture(|xml| without_file_hash(xml, "Plain.txt"));
    let file = file_with(&bytes);
    let error = Encrypted::open(&file, 0, bytes.len() as u64, None, &keys(), &Cancellation::default()).err().unwrap();
    assert!(error.to_string().contains("plaintext integrity evidence missing"));
}

#[test]
fn missing_original_block_integrity_evidence_is_refused_before_writes() {
    let bytes = map_fixture(|map| {
        let start = map.find("<Block ").unwrap();
        let end = start + map[start..].find("/>").unwrap() + 2;
        map[..start].to_string() + &map[end..]
    });
    let file = file_with(&bytes);
    assert!(
        Encrypted::open(
            &file,
            0,
            bytes.len() as u64,
            None,
            &keys(),
            &Cancellation::default()
        )
        .is_err()
    );
}

#[test]
fn rejects_zip64_metadata_before_constructing_the_plaintext_parser() {
    let mut bytes = include_bytes!("../tests/fixtures/encrypted/mixed.exbh").to_vec();
    let end = bytes.windows(4).rposition(|s| s == b"PK\x05\x06").unwrap();
    bytes[end + 8..end + 12].copy_from_slice(&[0xff; 4]);
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(&bytes).unwrap();
    let mut bundle = Bundle::open(file.path(), &keys(), &Cancellation::default()).unwrap();
    let root = tempfile::tempdir().unwrap();
    let error = bundle
        .prepare_member(2, &root.path().join("resource"), &Cancellation::default())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("unsupported ZIP64 or multipart plaintext member"),
        "{error}"
    );
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
fn malformed_header_directives_are_bounded_errors() {
    let control = Cancellation::default();
    for (offset, data) in [
        (4, 99u16.to_le_bytes().to_vec()),
        (6, 0u64.to_le_bytes().to_vec()),
        (14, u64::MAX.to_le_bytes().to_vec()),
        (22, 41u64.to_le_bytes().to_vec()),
        (30, 10001u64.to_le_bytes().to_vec()),
        (74, 12345u64.to_le_bytes().to_vec()),
        (82, 16u32.to_le_bytes().to_vec()),
        (86, 65u16.to_le_bytes().to_vec()),
        (122, u16::MAX.to_le_bytes().to_vec()),
    ] {
        let mut bytes = raw_fixture();
        bytes[offset..offset + data.len()].copy_from_slice(&data);
        let file = file_with(&bytes);
        assert!(
            Encrypted::open(&file, 0, bytes.len() as u64, None, &keys(), &control).is_err(),
            "header offset {offset}"
        );
    }
    let bytes = raw_fixture();
    let header = u16::from_le_bytes(bytes[4..6].try_into().unwrap()) as usize;
    for size in 6..header {
        let file = file_with(&bytes[..size]);
        assert!(
            Encrypted::open(&file, 0, size as u64, None, &keys(), &control).is_err(),
            "truncation at {size}"
        );
    }
}

#[test]
fn malformed_footer_ranges_counts_and_references_are_refused() {
    let control = Cancellation::default();
    for (field, data) in [
        (0, 0u16.to_le_bytes().to_vec()),
        (2, 39u16.to_le_bytes().to_vec()),
        (4, 1u16.to_le_bytes().to_vec()),
        (6, 2u16.to_le_bytes().to_vec()),
        (8, 999u64.to_le_bytes().to_vec()),
        (16, 0u64.to_le_bytes().to_vec()),
        (16, u64::MAX.to_le_bytes().to_vec()),
        (24, (MAX_FILE + 1).to_le_bytes().to_vec()),
        (32, u64::MAX.to_le_bytes().to_vec()),
    ] {
        let mut bytes = raw_fixture();
        let record = footer(&bytes, 17);
        bytes[record + field..record + field + data.len()].copy_from_slice(&data);
        let file = file_with(&bytes);
        assert!(
            Encrypted::open(&file, 0, bytes.len() as u64, None, &keys(), &control).is_err(),
            "footer field {field}"
        );
    }
    let mut bytes = raw_fixture();
    let a = footer(&bytes, 17);
    let b = footer(&bytes, 18);
    let overlap = u64_at(&bytes, a + 16);
    put64(&mut bytes, b + 16, overlap);
    let file = file_with(&bytes);
    assert!(Encrypted::open(&file, 0, bytes.len() as u64, None, &keys(), &control).is_err());
}

#[test]
fn paths_collisions_reserved_names_and_directory_conflicts_fail_preflight() {
    for name in [
        "../escape",
        "/root",
        "C:drive",
        "a//b",
        "a/./b",
        "a/../b",
        "trailing. ",
        "a&#0;b",
        "CON",
        "LPT1.log",
        "a&#10;b",
        "é",
        "AppxBlockMap.xml",
        "CodeIntegrity.cat/child",
        "plain.TXT",
        "Plain.txt/child",
    ] {
        let bytes = map_fixture(|xml| xml.replace("Assets\\Data.bin", name));
        let file = file_with(&bytes);
        assert!(
            Encrypted::open(
                &file,
                0,
                bytes.len() as u64,
                None,
                &keys(),
                &Cancellation::default()
            )
            .is_err(),
            "{name}"
        );
    }
}

#[test]
fn malformed_xml_and_integrity_metadata_are_refused_without_panics() {
    for (old, new) in [
        ("Id=\"11\"", "Id=\"not-hex\""),
        ("Id=\"11\"", "Id=\"12\""),
        ("Encrypted=\"true\"", "Encrypted=\"false\""),
        ("Encrypted=\"true\"", "Encrypted=\"maybe\""),
        ("Size=\"66001\"", "Size=\"66002\""),
        ("sha256", "sha512"),
        ("<b2:FileHash Hash=\"", "<b2:FileHash Hash=\"!"),
        ("<b2:FileHash", "<b2:Unknown"),
    ] {
        let bytes = map_fixture(|xml| xml.replace(old, new));
        let file = file_with(&bytes);
        assert!(
            Encrypted::open(
                &file,
                0,
                bytes.len() as u64,
                None,
                &keys(),
                &Cancellation::default()
            )
            .is_err(),
            "{old} -> {new}"
        );
    }
    let bytes = map_fixture(|xml| {
        let start = xml.find("<b2:FileHash").unwrap();
        let end = start + xml[start..].find("/>").unwrap() + 2;
        xml[..start].to_string() + &xml[end..]
    });
    let file = file_with(&bytes);
    assert!(
        Encrypted::open(
            &file,
            0,
            bytes.len() as u64,
            None,
            &keys(),
            &Cancellation::default()
        )
        .is_err()
    );
    let mut bytes = raw_fixture();
    let header = u16::from_le_bytes(bytes[4..6].try_into().unwrap()) as usize;
    bytes[header - 1] ^= 1;
    let file = file_with(&bytes);
    assert!(
        Encrypted::open(
            &file,
            0,
            bytes.len() as u64,
            None,
            &keys(),
            &Cancellation::default()
        )
        .is_err()
    );
}

#[test]
fn exact_key_identifiers_and_lengths_are_required() {
    let file = fixture();
    let control = Cancellation::default();
    let mut wrong_id = KeyCollection::default();
    wrong_id.add(
        KeyId::Guid((
            uuid::Uuid::from_bytes_le((32..48).collect::<Vec<_>>().try_into().unwrap()),
            uuid::Uuid::nil(),
        )),
        (0..32).collect(),
    );
    for missing in [KeyCollection::default(), wrong_id] {
        assert!(
            Encrypted::open(
                &file,
                0,
                file.metadata().unwrap().len(),
                None,
                &missing,
                &control
            )
            .is_err()
        );
    }
    let mut bad = keys();
    for key in bad.keys.values_mut() {
        *key = vec![1; 31];
    }
    assert!(
        Encrypted::open(
            &file,
            0,
            file.metadata().unwrap().len(),
            None,
            &bad,
            &control
        )
        .is_err()
    );
}

#[test]
fn wrong_keys_and_payload_corruption_leave_no_destination_or_staging() {
    let control = Cancellation::default();
    for wrong_key in [true, false] {
        let mut bytes = raw_fixture();
        let mut keys = keys();
        if wrong_key {
            for key in keys.keys.values_mut() {
                key[0] ^= 1;
            }
        } else {
            let record = footer(&bytes, 18);
            let at = u64_at(&bytes, record + 16) as usize;
            bytes[at] ^= 1;
        }
        let file = file_with(&bytes);
        let package = Encrypted::open(&file, 0, bytes.len() as u64, None, &keys, &control).unwrap();
        let root = tempfile::tempdir().unwrap();
        assert!(
            package
                .prepare(&file, &root.path().join("layout"), &control)
                .is_err()
        );
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    }
}

#[test]
fn footprint_ranges_cannot_alias_payloads_tables_or_other_footprints() {
    for at in [0, 14, 38] {
        let mut bytes = raw_fixture();
        let target = match at {
            0 => 1,
            14 => u64_at(&bytes, 14),
            _ => u64_at(&bytes, 38),
        };
        put64(&mut bytes, 56, target);
        let file = file_with(&bytes);
        assert!(
            Encrypted::open(
                &file,
                0,
                bytes.len() as u64,
                None,
                &keys(),
                &Cancellation::default()
            )
            .is_err()
        );
    }
}

#[test]
fn cancellation_and_existing_destinations_preserve_owned_files() {
    let file = fixture();
    let control = Cancellation::default();
    let package = Encrypted::open(
        &file,
        0,
        file.metadata().unwrap().len(),
        None,
        &keys(),
        &control,
    )
    .unwrap();
    let root = tempfile::tempdir().unwrap();
    let destination = root.path().join("layout");
    std::fs::create_dir(&destination).unwrap();
    std::fs::write(destination.join("keep"), b"keep").unwrap();
    assert!(package.prepare(&file, &destination, &control).is_err());
    assert_eq!(std::fs::read(destination.join("keep")).unwrap(), b"keep");
    control.cancel();
    assert!(
        Encrypted::open(
            &file,
            0,
            file.metadata().unwrap().len(),
            None,
            &keys(),
            &control
        )
        .is_err()
    );
    assert!(
        package
            .prepare(&file, &root.path().join("cancelled"), &control)
            .is_err()
    );
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
}

#[test]
fn decoding_completes_short_writes_and_observes_cancellation_during_output() {
    struct ShortWriter {
        bytes: Vec<u8>,
        cancel: Option<Cancellation>,
    }
    impl Write for ShortWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let count = bytes.len().min(3);
            self.bytes.extend_from_slice(&bytes[..count]);
            if let Some(control) = &self.cancel {
                control.cancel();
            }
            Ok(count)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let file = fixture();
    let control = Cancellation::default();
    let package = Encrypted::open(
        &file,
        0,
        file.metadata().unwrap().len(),
        None,
        &keys(),
        &control,
    )
    .unwrap();
    let output = package
        .files
        .iter()
        .find(|f| f.name == "Assets\\Data.bin")
        .unwrap();
    let mut writer = ShortWriter {
        bytes: Vec::new(),
        cancel: None,
    };
    package.emit(&file, output, &mut writer, &control).unwrap();
    assert_eq!(writer.bytes.len(), 66001);
    assert_eq!(
        Sha256::digest(&writer.bytes).as_slice(),
        &[
            71, 70, 148, 55, 53, 232, 125, 16, 115, 73, 53, 84, 31, 38, 38, 71, 79, 77, 206, 75,
            164, 22, 42, 78, 161, 176, 157, 103, 254, 252, 14, 114
        ]
    );
    let mut writer = ShortWriter {
        bytes: Vec::new(),
        cancel: Some(control.clone()),
    };
    assert!(package.emit(&file, output, &mut writer, &control).is_err());
}

#[test]
fn nested_relative_footprints_use_the_container_base_and_ambiguous_addresses_fail() {
    let bytes = raw_fixture();
    let control = Cancellation::default();
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(&vec![0; 256]).unwrap();
    file.write_all(&bytes).unwrap();
    let mut parent = BTreeSet::from([(0, 256), (256, 256 + bytes.len() as u64)]);
    let package = Encrypted::open(
        &file,
        256,
        bytes.len() as u64,
        Some(&mut parent),
        &keys(),
        &control,
    )
    .unwrap();
    let root = tempfile::tempdir().unwrap();
    package
        .prepare(&file, &root.path().join("layout"), &control)
        .unwrap();
    assert_eq!(
        std::fs::read(root.path().join("layout/AppxSignature.p7x")).unwrap(),
        b"original signature bytes"
    );
    let base = 1024 * 1024;
    let mut file = tempfile::tempfile().unwrap();
    file.seek(SeekFrom::Start(base)).unwrap();
    file.write_all(&bytes).unwrap();
    let mut parent = BTreeSet::from([(0, 128), (base, base + bytes.len() as u64)]);
    assert!(
        Encrypted::open(
            &file,
            base,
            bytes.len() as u64,
            Some(&mut parent),
            &keys(),
            &control
        )
        .is_err()
    );
}

#[test]
fn selected_members_cannot_share_external_footprints() {
    let mut bytes = include_bytes!("../tests/fixtures/encrypted/mixed.exbh").to_vec();
    let a = footer(&bytes, 100);
    let b = footer(&bytes, 101);
    let first = u64_at(&bytes, a + 16) as usize;
    let second = u64_at(&bytes, b + 16) as usize;
    let signature = u64_at(&bytes, first + 38);
    put64(&mut bytes, second + 38, signature);
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(&bytes).unwrap();
    let control = Cancellation::default();
    let mut bundle = Bundle::open(file.path(), &keys(), &control).unwrap();
    let root = tempfile::tempdir().unwrap();
    bundle
        .prepare_member(0, &root.path().join("first"), &control)
        .unwrap();
    assert!(
        bundle
            .prepare_member(1, &root.path().join("second"), &control)
            .is_err()
    );
    assert_eq!(
        std::fs::read(root.path().join("first/AppxMetadata/CodeIntegrity.cat")).unwrap(),
        b"original integrity bytes"
    );
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
}

#[test]
fn expanded_and_compressed_overruns_and_failed_writes_are_errors() {
    let control = Cancellation::default();
    for extra in [1, 2] {
        let mut bytes = raw_fixture();
        let record = footer(&bytes, 20);
        let stored = u64_at(&bytes, record + 32);
        put64(&mut bytes, record + 32, stored + extra);
        let file = file_with(&bytes);
        // The extra bytes alias the adjacent blockmap, so range validation must
        // reject them before a decompressor can consume another member's data.
        assert!(Encrypted::open(&file, 0, bytes.len() as u64, None, &keys(), &control).is_err());
    }
    struct ZeroWriter;
    impl Write for ZeroWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Ok(0)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let file = fixture();
    let package = Encrypted::open(
        &file,
        0,
        file.metadata().unwrap().len(),
        None,
        &keys(),
        &control,
    )
    .unwrap();
    assert!(
        package
            .emit(&file, &package.files[0], &mut ZeroWriter, &control)
            .is_err()
    );
}

#[test]
fn outer_and_selected_inner_require_their_own_complete_identifiers() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(include_bytes!("../tests/fixtures/encrypted/mixed.exbh"))
        .unwrap();
    let control = Cancellation::default();
    let all = keys();
    let mut outer = KeyCollection::default();
    let mut inner = KeyCollection::default();
    for (id, key) in all.keys {
        let KeyId::Guid((first, _)) = &id else {
            panic!("fixture must use complete GUID pairs")
        };
        if first.to_bytes_le()[0] == 64 {
            outer.add(id, key);
        } else {
            inner.add(id, key);
        }
    }
    assert!(Bundle::open(file.path(), &inner, &control).is_err());
    let mut bundle = Bundle::open(file.path(), &outer, &control).unwrap();
    let root = tempfile::tempdir().unwrap();
    assert!(
        bundle
            .prepare_member(0, &root.path().join("selected"), &control)
            .is_err()
    );
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    // An unencrypted selected member does not demand unrelated inner keys.
    bundle
        .prepare_member(2, &root.path().join("resource"), &control)
        .unwrap();
}

#[test]
fn code_integrity_retains_its_package_metadata_footprint_location() {
    let file = fixture();
    let control = Cancellation::default();
    let package = Encrypted::open(
        &file,
        0,
        file.metadata().unwrap().len(),
        None,
        &keys(),
        &control,
    )
    .unwrap();
    let root = tempfile::tempdir().unwrap();
    package
        .prepare(&file, &root.path().join("layout"), &control)
        .unwrap();
    assert_eq!(
        std::fs::read(root.path().join("layout/AppxMetadata/CodeIntegrity.cat")).unwrap(),
        b"original integrity bytes"
    );
    let bytes =
        map_fixture(|xml| xml.replace("Assets\\Data.bin", "AppxMetadata\\CodeIntegrity.cat"));
    let file = file_with(&bytes);
    assert!(Encrypted::open(&file, 0, bytes.len() as u64, None, &keys(), &control).is_err());
}

#[test]
fn original_application_manifest_is_required_before_preparing_a_layout() {
    let bytes = map_fixture(|xml| xml.replace("AppxManifest.xml", "Nested\\AppxManifest.xml"));
    let file = file_with(&bytes);
    assert!(
        Encrypted::open(
            &file,
            0,
            bytes.len() as u64,
            None,
            &keys(),
            &Cancellation::default()
        )
        .is_err()
    );
}

fn bundle_with_manifest(manifest: &[u8]) -> File {
    let original = include_bytes!("../tests/fixtures/encrypted/mixed.exbh");
    let header_size = u16::from_le_bytes(original[4..6].try_into().unwrap()) as usize;
    let mut bytes = original[..header_size].to_vec();
    let blocks = manifest
        .chunks(65536)
        .map(|b| {
            format!(
                "<Block Hash=\"{}\"/>",
                BASE64_STANDARD.encode(Sha256::digest(b))
            )
        })
        .collect::<String>();
    let map = format!("<BlockMap HashMethod=\"{HASH_ALGORITHM}\"><File Name=\"AppxMetadata\\AppxBundleManifest.xml\" Id=\"11\" Size=\"{}\" Encrypted=\"false\">{blocks}<FileHash Hash=\"{}\"/></File></BlockMap>",manifest.len(),BASE64_STANDARD.encode(Sha256::digest(manifest))).into_bytes();
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&map).unwrap();
    let compressed = encoder.finish().unwrap();
    let metadata_offset = header_size + manifest.len();
    put64(&mut bytes, 14, (metadata_offset + compressed.len()) as u64);
    put64(&mut bytes, 22, 80);
    put64(&mut bytes, 30, 2);
    bytes[header_size - 32..].copy_from_slice(&Sha256::digest(&map));
    bytes.extend_from_slice(manifest);
    bytes.extend_from_slice(&compressed);
    for (id, offset, expanded, stored, compression) in [
        (17, header_size, manifest.len(), manifest.len(), 0u16),
        (999, metadata_offset, map.len(), compressed.len(), 1u16),
    ] {
        for v in [0x4645u16, 40, 0xffff, compression] {
            bytes.extend_from_slice(&v.to_le_bytes());
        }
        for v in [id as u64, offset as u64, expanded as u64, stored as u64] {
            bytes.extend_from_slice(&v.to_le_bytes());
        }
    }
    file_with(&bytes)
}
#[test]
fn oversized_bundle_element_names_are_refused_before_path_allocation() {
    let name = "x".repeat(1024 * 1024);
    let manifest = format!("<Bundle><{name}>{}</{name}></Bundle>", "<a/>".repeat(9990));
    let file = bundle_with_manifest(manifest.as_bytes());
    // NamedTempFile supplies the path expected by the public bundle reader.
    let mut source = tempfile::NamedTempFile::new().unwrap();
    let mut view = Window::new(
        &file,
        0,
        file.metadata().unwrap().len(),
        &Cancellation::default(),
    )
    .unwrap();
    std::io::copy(&mut view, &mut source).unwrap();
    let error = Bundle::open(source.path(), &keys(), &Cancellation::default())
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("XML element name exceeds limit"), "{error}");
}

#[test]
fn reserved_footprint_ancestors_cannot_be_ordinary_files() {
    let bytes = map_fixture(|xml| xml.replace("Assets\\Data.bin", "AppxMetadata"));
    let file = file_with(&bytes);
    assert!(
        Encrypted::open(
            &file,
            0,
            bytes.len() as u64,
            None,
            &keys(),
            &Cancellation::default()
        )
        .is_err()
    );
}

#[test]
fn zip64_extra_fields_cannot_override_ordinary_zip32_sizes_or_offsets() {
    let outer = include_bytes!("../tests/fixtures/encrypted/mixed.exbh");
    let record = footer(outer, 102);
    let start = u64_at(outer, record + 16) as usize;
    let length = u64_at(outer, record + 24) as usize;
    let mut bytes = outer[start..start + length].to_vec();
    let end = bytes.windows(4).rposition(|s| s == b"PK\x05\x06").unwrap();
    let directory = u32::from_le_bytes(bytes[end + 16..end + 20].try_into().unwrap()) as usize;
    let name =
        u16::from_le_bytes(bytes[directory + 28..directory + 30].try_into().unwrap()) as usize;
    let field_at = directory + 46 + name;
    let mut extra = Vec::new();
    extra.extend_from_slice(&1u16.to_le_bytes());
    extra.extend_from_slice(&24u16.to_le_bytes());
    for n in [MAX_FILE + 1, 1, 0] {
        extra.extend_from_slice(&n.to_le_bytes());
    }
    bytes.splice(field_at..field_at, extra);
    bytes[directory + 30..directory + 32].copy_from_slice(&28u16.to_le_bytes());
    let end = end + 28;
    let old = u32::from_le_bytes(bytes[end + 12..end + 16].try_into().unwrap());
    bytes[end + 12..end + 16].copy_from_slice(&(old + 28).to_le_bytes());
    let file = file_with(&bytes);
    let control = Cancellation::default();
    let root = tempfile::tempdir().unwrap();
    let error = prepare_plain(
        Window::new(&file, 0, bytes.len() as u64, &control).unwrap(),
        &root.path().join("layout"),
        &control,
        MAX_TOTAL,
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("unsupported plaintext ZIP extra field"),
        "{error}"
    );
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}

// A large game's per-64-KiB hashes make its blockmap exceed the generic
// manifest/footprint limit even though the blockmap is otherwise valid.
#[test]
fn large_game_blockmap_above_32_mib_prepares_with_original_integrity() {
    let bytes = map_fixture(|map| {
        map.replace(
            "</b2:BlockMap>",
            &format!("{} </b2:BlockMap>", " ".repeat(33 * 1024 * 1024)),
        )
    });
    let file = file_with(&bytes);
    let control = Cancellation::default();
    let package = Encrypted::open(&file, 0, bytes.len() as u64, None, &keys(), &control)
        .unwrap_or_else(|error| panic!("large game blockmap rejected: {error}"));
    let root = tempfile::tempdir().unwrap();
    let destination = root.path().join("layout");
    package.prepare(&file, &destination, &control).unwrap();
    assert_eq!(
        fs::read(destination.join("Plain.txt")).unwrap(),
        b"independently checked deflate\n"
    );
    assert!(
        fs::metadata(destination.join("AppxBlockMap.xml"))
            .unwrap()
            .len()
            > 32 * 1024 * 1024
    );
}

#[test]
fn blockmap_xml_budget_covers_more_than_one_million_payload_blocks() {
    let mut input = tempfile::tempfile().unwrap();
    {
        let mut writer = std::io::BufWriter::new(&mut input);
        writer.write_all(b"<BlockMap><File>").unwrap();
        for _ in 0..1_000_001 {
            writer.write_all(b"<Block/>").unwrap();
        }
        writer.write_all(b"</File></BlockMap>").unwrap();
        writer.flush().unwrap();
    }
    input.rewind().unwrap();
    let mut count = 0;
    walk_blockmap(
        BufReader::new(input),
        &Cancellation::default(),
        |path, _| {
            if path == "BlockMap/File/Block" {
                count += 1;
            }
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(count, 1_000_001);
}

#[test]
fn large_blockmap_still_requires_its_original_plaintext_digest() {
    let mut bytes = map_fixture(|map| format!("{}{}", map, " ".repeat(33 * 1024 * 1024)));
    let header = u16::from_le_bytes(bytes[4..6].try_into().unwrap()) as usize;
    bytes[header - 1] ^= 1;
    let file = file_with(&bytes);
    let error = Encrypted::open(
        &file,
        0,
        bytes.len() as u64,
        None,
        &keys(),
        &Cancellation::default(),
    )
    .err()
    .unwrap()
    .to_string();
    assert!(
        error.contains("plaintext integrity hash mismatch"),
        "{error}"
    );
}

#[test]
fn independent_blockmap_size_bound_and_protection_are_enforced() {
    let mut bytes = raw_fixture();
    let record = footer(&bytes, 999);
    put64(&mut bytes, record + 24, MAX_BLOCKMAP + 1);
    let file = file_with(&bytes);
    let error = Encrypted::open(
        &file,
        0,
        bytes.len() as u64,
        None,
        &keys(),
        &Cancellation::default(),
    )
    .err()
    .unwrap()
    .to_string();
    assert!(error.contains("blockmap exceeds size limit"), "{error}");
    let mut bytes = raw_fixture();
    let record = footer(&bytes, 999);
    bytes[record + 4..record + 6].copy_from_slice(&0u16.to_le_bytes());
    let file = file_with(&bytes);
    let error = Encrypted::open(
        &file,
        0,
        bytes.len() as u64,
        None,
        &keys(),
        &Cancellation::default(),
    )
    .err()
    .unwrap()
    .to_string();
    assert!(error.contains("encrypted blockmap unsupported"), "{error}");
}

#[test]
fn plaintext_bundle_member_streams_a_large_blockmap_and_checks_payload_hashes() {
    let manifest = b"<Package/>";
    let hash = BASE64_STANDARD.encode(Sha256::digest(manifest));
    let map = format!(
        "<BlockMap HashMethod=\"{HASH_ALGORITHM}\"><File Name=\"AppxManifest.xml\" Size=\"{}\"><Block Hash=\"{hash}\"/></File>{}</BlockMap>",
        manifest.len(),
        " ".repeat(33 * 1024 * 1024)
    );
    for corrupt in [false, true] {
        let file = tempfile::tempfile().unwrap();
        let mut writer = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        writer.start_file("AppxManifest.xml", options).unwrap();
        writer
            .write_all(if corrupt { b"<Broken />" } else { manifest })
            .unwrap();
        writer.start_file("AppxBlockMap.xml", options).unwrap();
        writer.write_all(map.as_bytes()).unwrap();
        let file = writer.finish().unwrap();
        let control = Cancellation::default();
        let input = Window::new(&file, 0, file.metadata().unwrap().len(), &control).unwrap();
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("layout");
        let result = prepare_plain(input, &destination, &control, MAX_TOTAL);
        if corrupt {
            let error = result.unwrap_err().to_string();
            assert!(
                error.contains("plaintext original block hash mismatch"),
                "{error}"
            );
            assert!(!destination.exists());
        } else {
            result.unwrap();
            assert_eq!(
                fs::read(destination.join("AppxManifest.xml")).unwrap(),
                manifest
            );
            assert!(
                fs::metadata(destination.join("AppxBlockMap.xml"))
                    .unwrap()
                    .len()
                    > 32 * 1024 * 1024
            );
        }
    }
}

// Independently read every output, including empty files and package footprints,
// to compare the streaming inventory with the actual installed bytes.
fn assert_emitted_inventory(root: &Path, emitted: &[PreparedFile]) {
    fn walk(root: &Path, at: &Path, actual: &mut BTreeMap<PathBuf, (u64, String)>) {
        for entry in fs::read_dir(at).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                walk(root, &entry.path(), actual);
            } else {
                let bytes = fs::read(entry.path()).unwrap();
                actual.insert(
                    entry.path().strip_prefix(root).unwrap().to_owned(),
                    (bytes.len() as u64, format!("{:x}", Sha256::digest(&bytes))),
                );
            }
        }
    }
    let mut actual = BTreeMap::new();
    walk(root, root, &mut actual);
    assert_eq!(actual.len(), emitted.len());
    for file in emitted {
        assert_eq!(
            actual.remove(&file.path),
            Some((file.size, file.sha256.clone()))
        );
    }
    assert!(actual.is_empty());
}

#[test]
fn plaintext_inventory_hashes_only_successfully_written_bytes() {
    struct ShortWriter(Vec<u8>);
    impl Write for ShortWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let count = bytes.len().min(3);
            self.0.extend_from_slice(&bytes[..count]);
            Ok(count)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut writer = HashingWriter {
        inner: ShortWriter(Vec::new()),
        hash: Sha256::new(),
    };
    writer
        .write_all(b"short writes must not duplicate hashes")
        .unwrap();
    assert_eq!(writer.hash.finalize(), Sha256::digest(&writer.inner.0));
}
