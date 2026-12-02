//! Tests for the read-only MSIXVC2 descriptor inspector.
//!
//! Synthetic containers are built in-memory so the default suite runs without any
//! real package bytes. The real-fixture test is `#[ignore]`d and reads the two sample
//! descriptors from disk only when explicitly requested.

use super::*;
use ciborium::value::Value;
use std::io::Write as _;

const CONTENT_ID: &str = "64ec2e44-0e42-4e80-b9d5-9a0395f5ff63";
const PACKAGE_FULL_NAME: &str =
    "Xbox360BackwardCompatibil.MorrowindGAMGOTYNAGAMGOT_2610.3007.1901.0_x64__ksqcvrsvwz2jp";

fn kv(key: u64, value: Value) -> (Value, Value) {
    (Value::Integer(key.into()), value)
}

fn tagged(tag: u64, value: Value) -> Value {
    Value::Tag(tag, Box::new(value))
}

fn encode(value: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(value, &mut bytes).expect("cbor encode");
    bytes
}

/// A logical file in a chunk, parameterised so tests can vary protection and length.
fn logical_file(id: u64, length: u64, protected: Option<bool>) -> Value {
    let mut entries = vec![
        kv(24, Value::Integer(id.into())),
        kv(2, Value::Integer(length.into())),
    ];
    if let Some(flag) = protected {
        entries.push(kv(37, Value::Bool(flag)));
    }
    Value::Map(entries)
}

fn chunk_value(chunk_id: u64, files: Vec<Value>) -> Value {
    tagged(
        CHUNK_TAG,
        Value::Map(vec![
            kv(24, Value::Integer(chunk_id.into())),
            kv(27, Value::Bytes(vec![0u8; 16])),
            kv(28, Value::Array(files)),
        ]),
    )
}

struct PackageSpec {
    content_id: Value,
    full_name: Value,
    refs: Vec<Value>,
    extra: Vec<(Value, Value)>,
}

impl Default for PackageSpec {
    fn default() -> Self {
        Self {
            content_id: Value::Text(CONTENT_ID.to_owned()),
            full_name: Value::Text(PACKAGE_FULL_NAME.to_owned()),
            refs: vec![
                Value::Map(vec![kv(25, Value::Text("/10/aaaa/bbbb.box".to_owned()))]),
                Value::Map(vec![kv(25, Value::Text("/2/cccc/dddd.box".to_owned()))]),
            ],
            extra: Vec::new(),
        }
    }
}

impl PackageSpec {
    fn with_chunk_refs(mut self, ids: &[u64]) -> Self {
        self.extra.push(kv(
            265,
            Value::Array(
                ids.iter()
                    .map(|id| {
                        Value::Map(vec![
                            kv(24, Value::Integer((*id).into())),
                            kv(26, Value::Map(vec![])),
                        ])
                    })
                    .collect(),
            ),
        ));
        self
    }

    fn with_key_list(mut self, groups: Vec<Vec<u64>>) -> Self {
        self.extra.push(kv(
            262,
            Value::Array(
                groups
                    .into_iter()
                    .map(|g| {
                        Value::Array(g.into_iter().map(|id| Value::Integer(id.into())).collect())
                    })
                    .collect(),
            ),
        ));
        self
    }

    fn to_value(&self) -> Value {
        let mut entries = vec![
            kv(256, Value::Map(vec![kv(257, Value::Integer(3.into()))])),
            kv(260, self.content_id.clone()),
            kv(279, self.content_id.clone()),
            kv(294, self.full_name.clone()),
            kv(264, Value::Array(self.refs.clone())),
            kv(293, Value::Array(vec![])),
        ];
        entries.extend(self.extra.clone());
        tagged(PACKAGE_TAG, Value::Map(entries))
    }
}

/// A ZIP entry to place in a synthetic container.
struct Entry {
    name: &'static str,
    bytes: Vec<u8>,
}

fn zip_entries(entries: &[Entry]) -> Vec<u8> {
    let mut buffer = std::io::Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut buffer);
        let options: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for entry in entries {
            writer.start_file(entry.name, options).expect("start entry");
            writer.write_all(&entry.bytes).expect("write entry");
        }
        writer.finish().expect("finish zip");
    }
    buffer.into_inner()
}

/// The default healthy container: one package descriptor and two chunks.
fn healthy_entries() -> Vec<Entry> {
    vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&PackageSpec::default().to_value()),
        },
        Entry {
            name: "Chunks/1000.cbor",
            bytes: encode(&chunk_value(
                1000,
                vec![
                    logical_file(0, 100, None),
                    logical_file(1, 200, Some(true)),
                    logical_file(2, 300, None),
                ],
            )),
        },
        Entry {
            name: "Chunks/1073741827.cbor",
            bytes: encode(&chunk_value(
                1073741827,
                vec![logical_file(0, 50, None), logical_file(1, 25, None)],
            )),
        },
    ]
}

/// Builds a ZIP with a deliberately duplicated entry name.
///
/// `zip::ZipWriter` refuses duplicate names, so this splices two stored copies of the
/// same entry by hand: local header + data, local header + data, then one central
/// directory listing both.
fn zip_with_duplicate(name: &str, payload: &[u8], extra_payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut offsets = Vec::new();
    for body in [payload, extra_payload] {
        offsets.push(out.len() as u32);
        let crc = crc32(body);
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(body);
    }
    let cd_start = out.len() as u32;
    for (offset, body) in offsets.iter().zip([payload, extra_payload]) {
        let crc = crc32(body);
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&20u16.to_le_bytes()); // version made by
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra
        out.extend_from_slice(&0u16.to_le_bytes()); // comment
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
    }
    let cd_size = out.len() as u32 - cd_start;
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
    out.extend_from_slice(&2u16.to_le_bytes()); // entries on disk
    out.extend_from_slice(&2u16.to_le_bytes()); // total entries
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn inspect_entries(entries: &[Entry]) -> Result<Descriptor, InspectError> {
    inspect(std::io::Cursor::new(zip_entries(entries)))
}

fn sample() -> Descriptor {
    inspect_entries(&healthy_entries()).expect("healthy container")
}

#[test]
fn counts_logical_files_across_chunks() {
    let descriptor = sample();
    assert_eq!(descriptor.file_count, 5);
    assert_eq!(descriptor.protected_file_count, 1);
    assert_eq!(descriptor.installed_bytes, 675);
    assert_eq!(descriptor.external_box_count, 2);
    assert_eq!(descriptor.content_id.to_string(), CONTENT_ID);
    assert_eq!(descriptor.package_full_name, PACKAGE_FULL_NAME);
}

#[test]
fn protects_on_presence_not_value() {
    // Label 37 observed only as true; a false value still marks the entry protected so
    // a wrong reading stays on the safe side, but a non-boolean is rejected outright.
    let entries = vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&PackageSpec::default().to_value()),
        },
        Entry {
            name: "Chunks/1.cbor",
            bytes: encode(&chunk_value(
                1,
                vec![logical_file(0, 10, Some(false)), logical_file(1, 20, None)],
            )),
        },
    ];
    let descriptor = inspect_entries(&entries).expect("inspect");
    assert_eq!(descriptor.protected_file_count, 1);
    assert_eq!(descriptor.file_count, 2);

    let bad = vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&PackageSpec::default().to_value()),
        },
        Entry {
            name: "Chunks/1.cbor",
            bytes: encode(&tagged(
                CHUNK_TAG,
                Value::Map(vec![kv(
                    28,
                    Value::Array(vec![Value::Map(vec![
                        kv(2, Value::Integer(10.into())),
                        kv(37, Value::Integer(1.into())),
                    ])]),
                )]),
            )),
        },
    ];
    assert!(matches!(
        inspect_entries(&bad),
        Err(InspectError::UnsupportedShape)
    ));
}

#[test]
fn counts_only_absolute_external_refs() {
    let mut spec = PackageSpec::default();
    spec.refs.push(Value::Map(vec![kv(
        25,
        Value::Text("Metadata.json".to_owned()),
    )]));
    let entries = vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&spec.to_value()),
        },
        Entry {
            name: "Chunks/1.cbor",
            bytes: encode(&chunk_value(1, vec![logical_file(0, 1, None)])),
        },
    ];
    let descriptor = inspect_entries(&entries).expect("inspect");
    assert_eq!(descriptor.external_box_count, 2, "relative ref not counted");
}

#[test]
fn does_not_require_files_entries_for_chunks() {
    // No Files/*.cbor entry at all: every chunk still counts its logical files.
    let descriptor = sample();
    assert_eq!(descriptor.file_count, 5);

    // A chunk mapped to many Files entries must not inflate the count either.
    let mut entries = healthy_entries();
    entries.push(Entry {
        name: "Files/143.cbor",
        bytes: vec![0u8; 8],
    });
    entries.push(Entry {
        name: "Files/144.cbor",
        bytes: vec![0u8; 8],
    });
    let descriptor = inspect_entries(&entries).expect("inspect");
    assert_eq!(
        descriptor.file_count, 5,
        "Files/*.cbor is not a logical file"
    );
}

#[test]
fn rejects_missing_package() {
    let entries = vec![Entry {
        name: "Chunks/1000.cbor",
        bytes: encode(&chunk_value(1000, vec![logical_file(0, 1, None)])),
    }];
    assert!(matches!(
        inspect_entries(&entries),
        Err(InspectError::MissingEntry)
    ));
}

#[test]
fn rejects_missing_chunks() {
    let entries = vec![Entry {
        name: "XboxPackage.cbor",
        bytes: encode(&PackageSpec::default().to_value()),
    }];
    assert!(matches!(
        inspect_entries(&entries),
        Err(InspectError::MissingEntry)
    ));
}

#[test]
fn rejects_duplicate_required_entries() {
    let package = encode(&PackageSpec::default().to_value());
    let archive = zip_with_duplicate("XboxPackage.cbor", &package, &package);
    assert!(matches!(
        inspect(std::io::Cursor::new(archive)),
        Err(InspectError::DuplicateEntry)
    ));

    // A duplicated chunk entry is rejected too.
    let chunk = encode(&chunk_value(1, vec![logical_file(0, 1, None)]));
    let archive = zip_with_duplicate("Chunks/1.cbor", &chunk, &chunk);
    assert!(matches!(
        inspect(std::io::Cursor::new(archive.clone())),
        Err(InspectError::DuplicateEntry)
    ));

    // Sanity: the hand-built container is otherwise well-formed and readable.
    let parseable = inspect(std::io::Cursor::new(archive));
    assert!(!matches!(parseable, Err(InspectError::NotZip)));
}

#[test]
fn rejects_unicode_path_aliases() {
    let mut buffer = Cursor::new(Vec::new());
    let mut writer = zip::ZipWriter::new(&mut buffer);
    for entry in healthy_entries() {
        writer
            .start_file(entry.name, zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(&entry.bytes).unwrap();
    }
    let raw_name = "alternate.cbor";
    writer
        .start_file(raw_name, zip::write::SimpleFileOptions::default())
        .unwrap();
    writer
        .write_all(&encode(&PackageSpec::default().to_value()))
        .unwrap();
    writer.finish().unwrap();

    // ZipWriter validates an extra before it knows the raw name. Add this
    // standard field to the last central-directory record after writing.
    let mut bytes = buffer.into_inner();
    let eocd = bytes.len() - 22;
    let record = eocd - raw_name.len() - 46;
    assert_eq!(bytes[record..record + 4], CENTRAL_MAGIC);
    assert_eq!(&bytes[record + 46..eocd], raw_name.as_bytes());
    let effective = b"XboxPackage.cbor";
    let mut extra = Vec::new();
    extra.extend_from_slice(&0x7075u16.to_le_bytes());
    extra.extend_from_slice(&((5 + effective.len()) as u16).to_le_bytes());
    extra.push(1);
    extra.extend_from_slice(&crc32(raw_name.as_bytes()).to_le_bytes());
    extra.extend_from_slice(effective);
    bytes[record + 30..record + 32].copy_from_slice(&(extra.len() as u16).to_le_bytes());
    let cd_size = u32::from_le_bytes(bytes[eocd + 12..eocd + 16].try_into().unwrap());
    bytes[eocd + 12..eocd + 16].copy_from_slice(&(cd_size + extra.len() as u32).to_le_bytes());
    bytes.splice(eocd..eocd, extra);
    assert_eq!(zip::ZipArchive::new(Cursor::new(&bytes)).unwrap().len(), 3);
    assert!(matches!(
        inspect(Cursor::new(bytes)),
        Err(InspectError::UnsupportedContainer)
    ));
}

#[test]
fn rejects_wrong_and_missing_tags() {
    let mut entries = healthy_entries();
    entries[1].bytes = encode(&tagged(
        7,
        Value::Map(vec![kv(28, Value::Array(vec![logical_file(0, 1, None)]))]),
    ));
    assert!(matches!(
        inspect_entries(&entries),
        Err(InspectError::UnsupportedTag)
    ));

    let untagged = vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&PackageSpec::default().to_value()),
        },
        Entry {
            name: "Chunks/1.cbor",
            bytes: encode(&Value::Map(vec![kv(
                28,
                Value::Array(vec![logical_file(0, 1, None)]),
            )])),
        },
    ];
    assert!(matches!(
        inspect_entries(&untagged),
        Err(InspectError::Malformed)
    ));
}

#[test]
fn rejects_malformed_and_truncated_descriptors() {
    for cut in [0usize, 1, 4] {
        let mut entries = healthy_entries();
        let original = entries[0].bytes.clone();
        entries[0].bytes = original[..cut.min(original.len())].to_vec();
        assert!(
            matches!(inspect_entries(&entries), Err(InspectError::Malformed)),
            "truncation at {cut} must be rejected"
        );
    }

    // Trailing bytes after a complete CBOR document are rejected.
    let mut entries = healthy_entries();
    entries[0].bytes.extend_from_slice(&[0x00]);
    assert!(matches!(
        inspect_entries(&entries),
        Err(InspectError::Malformed)
    ));
}

#[test]
fn rejects_unreasonable_counts_and_overflow() {
    let overflow = vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&PackageSpec::default().to_value()),
        },
        Entry {
            name: "Chunks/1.cbor",
            bytes: encode(&chunk_value(
                1,
                vec![logical_file(0, u64::MAX, None), logical_file(1, 2, None)],
            )),
        },
    ];
    assert!(matches!(
        inspect_entries(&overflow),
        Err(InspectError::Overflow)
    ));

    let negative = vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&PackageSpec::default().to_value()),
        },
        Entry {
            name: "Chunks/1.cbor",
            bytes: encode(&chunk_value(
                1,
                vec![Value::Map(vec![kv(2, Value::Integer((-1i64).into()))])],
            )),
        },
    ];
    assert!(matches!(
        inspect_entries(&negative),
        Err(InspectError::UnsupportedShape)
    ));
}

#[test]
fn rejects_bad_content_id_and_package_name() {
    let spec = PackageSpec {
        content_id: Value::Text("not-a-uuid".to_owned()),
        ..PackageSpec::default()
    };
    let entries = vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&spec.to_value()),
        },
        Entry {
            name: "Chunks/1.cbor",
            bytes: encode(&chunk_value(1, vec![logical_file(0, 1, None)])),
        },
    ];
    assert!(matches!(
        inspect_entries(&entries),
        Err(InspectError::UnsupportedShape)
    ));

    let spec = PackageSpec {
        full_name: Value::Text("bad name with spaces".to_owned()),
        ..PackageSpec::default()
    };
    let entries = vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&spec.to_value()),
        },
        Entry {
            name: "Chunks/1.cbor",
            bytes: encode(&chunk_value(1, vec![logical_file(0, 1, None)])),
        },
    ];
    assert!(matches!(
        inspect_entries(&entries),
        Err(InspectError::UnsupportedShape)
    ));
}

#[test]
fn rejects_oversized_entry_before_retaining_it() {
    let mut entries = healthy_entries();
    entries.push(Entry {
        name: "Chunks/2.cbor",
        bytes: vec![0; MAX_CBOR_ENTRY_BYTES as usize + 1],
    });
    assert!(matches!(
        inspect_entries(&entries),
        Err(InspectError::EntryTooLarge)
    ));
}

#[test]
fn rejects_excessive_cbor_depth() {
    let mut entries = healthy_entries();
    let nested = (0..=MAX_CBOR_RECURSION).fold(Value::Null, |value, _| Value::Array(vec![value]));
    let mut package = PackageSpec::default();
    package.extra.push(kv(1024, nested));
    entries[0].bytes = encode(&package.to_value());
    assert!(matches!(
        inspect_entries(&entries),
        Err(InspectError::Malformed)
    ));
}

#[test]
fn rejects_non_zip_container() {
    assert!(matches!(
        inspect(std::io::Cursor::new(b"definitely not a zip".to_vec())),
        Err(InspectError::NotZip)
    ));
    assert!(matches!(
        inspect(std::io::Cursor::new(Vec::new())),
        Err(InspectError::NotZip)
    ));
    assert!(!has_zip_magic(b"nope"));
    assert!(has_zip_magic(&MAGIC));
}

#[test]
fn errors_do_not_leak_package_text() {
    let spec = PackageSpec {
        full_name: Value::Text("SECRET-Package-Name.url".to_owned()),
        content_id: Value::Text("SECRET-CONTENT-ID".to_owned()),
        ..PackageSpec::default()
    };
    let entries = vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&spec.to_value()),
        },
        Entry {
            name: "Chunks/1.cbor",
            bytes: vec![0xff, 0x00],
        },
    ];
    let error = inspect_entries(&entries).expect_err("must fail");
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains("SECRET"), "error leaked package text");
    assert!(!rendered.contains("Morrowind"));
}

#[test]
fn distribution_encryption_follows_the_package_key_list() {
    let plain = || {
        vec![
            Entry {
                name: "XboxPackage.cbor",
                bytes: encode(&PackageSpec::default().to_value()),
            },
            Entry {
                name: "Chunks/1.cbor",
                bytes: encode(&chunk_value(1, vec![logical_file(0, 1, None)])),
            },
        ]
    };
    assert!(
        !inspect_entries(&plain())
            .expect("inspect")
            .distribution_encrypted
    );

    // Label 283 is 1 in both real samples while the payloads are plain, so it must not
    // be read as an encryption flag.
    let mut spec = PackageSpec::default();
    spec.extra.push(kv(283, Value::Integer(1.into())));
    let entries = vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&spec.to_value()),
        },
        Entry {
            name: "Chunks/1.cbor",
            bytes: encode(&chunk_value(1, vec![logical_file(0, 1, None)])),
        },
    ];
    assert!(
        !inspect_entries(&entries)
            .expect("inspect")
            .distribution_encrypted
    );

    // A non-empty package key list (label 262) declares distribution encryption.
    let spec = PackageSpec::default().with_key_list(vec![vec![256, 256]]);
    let entries = vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&spec.to_value()),
        },
        Entry {
            name: "Chunks/1.cbor",
            bytes: encode(&chunk_value(1, vec![logical_file(0, 1, None)])),
        },
    ];
    assert!(
        inspect_entries(&entries)
            .expect("inspect")
            .distribution_encrypted
    );

    // An empty key list declares none.
    let spec = PackageSpec::default().with_key_list(vec![vec![]]);
    let entries = vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&spec.to_value()),
        },
        Entry {
            name: "Chunks/1.cbor",
            bytes: encode(&chunk_value(1, vec![logical_file(0, 1, None)])),
        },
    ];
    assert!(
        !inspect_entries(&entries)
            .expect("inspect")
            .distribution_encrypted
    );
}

#[test]
fn rejects_duplicate_security_relevant_labels() {
    // A repeated file length would make the declared size ambiguous.
    let entries = vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&PackageSpec::default().to_value()),
        },
        Entry {
            name: "Chunks/1.cbor",
            bytes: encode(&chunk_value(
                1,
                vec![Value::Map(vec![
                    kv(2, Value::Integer(10.into())),
                    kv(2, Value::Integer(20.into())),
                ])],
            )),
        },
    ];
    assert!(matches!(
        inspect_entries(&entries),
        Err(InspectError::UnsupportedShape)
    ));

    // A repeated protection flag is ambiguous too.
    let entries = vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&PackageSpec::default().to_value()),
        },
        Entry {
            name: "Chunks/1.cbor",
            bytes: encode(&chunk_value(
                1,
                vec![Value::Map(vec![
                    kv(2, Value::Integer(10.into())),
                    kv(37, Value::Bool(true)),
                    kv(37, Value::Bool(false)),
                ])],
            )),
        },
    ];
    assert!(matches!(
        inspect_entries(&entries),
        Err(InspectError::UnsupportedShape)
    ));
}

#[test]
fn rejects_duplicate_logical_file_list_label() {
    // Two label 28 lists would make the logical file set ambiguous.
    let entries = vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&PackageSpec::default().to_value()),
        },
        Entry {
            name: "Chunks/1.cbor",
            bytes: encode(&tagged(
                CHUNK_TAG,
                Value::Map(vec![
                    kv(24, Value::Integer(1.into())),
                    kv(28, Value::Array(vec![logical_file(0, 10, None)])),
                    kv(28, Value::Array(vec![logical_file(1, 999, None)])),
                ]),
            )),
        },
    ];
    assert!(matches!(
        inspect_entries(&entries),
        Err(InspectError::UnsupportedShape)
    ));
}

#[test]
fn reconciles_package_chunk_refs_with_chunk_files() {
    // References that resolve and cover exactly the chunk files are accepted.
    let spec = PackageSpec::default().with_chunk_refs(&[1000, 1073741827]);
    let mut entries = healthy_entries();
    entries[0].bytes = encode(&spec.to_value());
    let descriptor = inspect_entries(&entries).expect("inspect");
    assert_eq!(descriptor.file_count, 5);

    // A reference naming a chunk that has no file is rejected.
    let spec = PackageSpec::default().with_chunk_refs(&[1000, 999999]);
    let mut entries = healthy_entries();
    entries[0].bytes = encode(&spec.to_value());
    assert!(matches!(
        inspect_entries(&entries),
        Err(InspectError::MissingEntry)
    ));

    // A chunk file the package never references is rejected.
    let spec = PackageSpec::default().with_chunk_refs(&[1000]);
    let mut entries = healthy_entries();
    entries[0].bytes = encode(&spec.to_value());
    assert!(matches!(
        inspect_entries(&entries),
        Err(InspectError::UnsupportedShape)
    ));

    // A repeated reference is ambiguous.
    let spec = PackageSpec::default().with_chunk_refs(&[1000, 1000, 1073741827]);
    let mut entries = healthy_entries();
    entries[0].bytes = encode(&spec.to_value());
    assert!(matches!(
        inspect_entries(&entries),
        Err(InspectError::DuplicateEntry)
    ));
}

#[test]
fn rejects_chunk_name_disagreeing_with_its_declared_id() {
    let entries = vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&PackageSpec::default().to_value()),
        },
        Entry {
            name: "Chunks/1000.cbor",
            bytes: encode(&chunk_value(7, vec![logical_file(0, 1, None)])),
        },
    ];
    assert!(matches!(
        inspect_entries(&entries),
        Err(InspectError::UnsupportedShape)
    ));
}

#[test]
fn absent_external_refs_are_zero() {
    let mut spec = PackageSpec::default();
    spec.refs.clear();
    let entries = vec![
        Entry {
            name: "XboxPackage.cbor",
            bytes: encode(&spec.to_value()),
        },
        Entry {
            name: "Chunks/1.cbor",
            bytes: encode(&chunk_value(1, vec![logical_file(0, 1, None)])),
        },
    ];
    assert_eq!(
        inspect_entries(&entries)
            .expect("inspect")
            .external_box_count,
        0
    );
}

/// Real-fixture regression: requires the descriptor samples on disk.
///
/// Set `MSIXVC2_FIXTURE_DIR` to a directory containing `morrowind.msixvc` and
/// `fuzion.msixvc`. No package bytes are bundled with the repository.
#[test]
#[ignore = "requires real MSIXVC2 descriptor samples via MSIXVC2_FIXTURE_DIR"]
fn real_fixtures_match_independently_derived_values() {
    let Ok(dir) = std::env::var("MSIXVC2_FIXTURE_DIR") else {
        eprintln!("MSIXVC2_FIXTURE_DIR not set; skipping");
        return;
    };
    // Independently derived with Python cbor2/zipfile from the same two containers.
    let cases = [
        (
            "morrowind.msixvc",
            6usize,
            212usize,
            3usize,
            1_273_907_761u64,
            true,
        ),
        (
            "fuzion.msixvc",
            3usize,
            217usize,
            3usize,
            2_302_835_436u64,
            true,
        ),
    ];
    for (file, boxes, files, protected, installed, encrypted) in cases {
        let path = std::path::Path::new(&dir).join(file);
        let handle = std::fs::File::open(&path).expect("open fixture");
        let descriptor = inspect(handle).expect("inspect fixture");
        assert_eq!(descriptor.external_box_count, boxes, "{file} boxes");
        assert_eq!(descriptor.file_count, files, "{file} logical files");
        assert_eq!(
            descriptor.protected_file_count, protected,
            "{file} protected"
        );
        assert_eq!(
            descriptor.installed_bytes, installed,
            "{file} installed bytes"
        );
        assert!(!descriptor.content_id.is_nil());
        assert!(!descriptor.package_full_name.is_empty());
        // Both samples carry a non-empty package key list (label 262).
        assert_eq!(
            descriptor.distribution_encrypted, encrypted,
            "{file} encryption"
        );
        assert!(
            !descriptor.package_full_name.contains(' '),
            "package name must be a single token"
        );
    }
}
