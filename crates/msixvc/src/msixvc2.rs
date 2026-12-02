//! Read-only MSIXVC2 descriptor inspection.
//!
//! This module answers a single question: *what does this MSIXVC2 container declare
//! about itself?* It reads the OPC/ZIP container and the CBOR descriptor records and
//! returns a small, fixed-shape summary. It deliberately does **not** extract files,
//! install anything, decrypt any payload, or perform network access.
//!
//! # Trust model
//!
//! Every value returned here is a *declaration by the package*, not a verified fact.
//! The container carries signatures, hashes and P7X blocks, but nothing in this module
//! validates them and no result should be read as proof of authenticity or integrity.
//! In particular [`Descriptor::distribution_encrypted`] describes a declared packaging
//! characteristic, and [`Descriptor::protected_file_count`] counts files the package
//! marks as read-protected; neither says anything about whether a payload is safe,
//! correct, or decryptable with any key we hold.
//!
//! # Wire layout (inferred from two real descriptor samples, not from any upstream
//! implementation)
//!
//! The container is an OPC ZIP holding:
//!
//! * `XboxPackage.cbor` — CBOR tag [`PACKAGE_TAG`] wrapping a map. Relevant labels:
//!   * `260` — content id as a UUID string (label `279` repeats the same id in both
//!     observed samples).
//!   * `294` — package full name string.
//!   * `264` — external box references; each is a map whose label `25` is a path.
//!   * `265` — segment entries; each has label `24` (chunk id) and a nested `26`.
//! * `Chunks/<id>.cbor` — CBOR tag [`CHUNK_TAG`] wrapping a map with label `24` (the
//!   chunk id) and label `28`, the list of **logical files**. Each logical file is a
//!   map with label `2` (logical length in bytes) and, for files the package marks as
//!   read-protected, label `37` present with the value `true`.
//!
//! Important consequences of that layout, each of which a naive reader gets wrong:
//!
//! * `Files/*.cbor` are *indirect* segment lists, not logical files. `file_count` is
//!   the sum of `len(label 28)` over every `Chunks/*.cbor`, which for the two samples
//!   is 212 and 217 — the `Files/*.cbor` entry counts are 2 and 7.
//! * A chunk exists on disk for every `Chunks/*.cbor`, but not every logical file is
//!   wrapped by a `Files/*.cbor` entry. [`inspect`] therefore never requires that.
//! * Label `37` was observed only as `true`, never `false`. Presence is the signal;
//!   the value must still be a boolean.
//! * Summing every declared length yields the *installed* footprint. It is not the
//!   download size: external box objects are counted separately by the container
//!   (`Chunks/*.cbor` label `27` heads) and the two numbers differ substantially.

#[cfg(feature = "opc-verification")]
pub mod file_payload;
#[cfg(feature = "opc-verification")]
mod name_paths;
#[cfg(feature = "opc-verification")]
pub mod names;
#[cfg(feature = "opc-verification")]
pub mod opc;
#[cfg(feature = "opc-verification")]
mod opc_xml;
pub mod segment;
#[cfg(all(target_os = "linux", feature = "msixvc2-stage"))]
pub mod stage;

use std::collections::HashSet;
use std::io::{Cursor, Read, Seek, SeekFrom};

use ciborium::value::Value;
use uuid::Uuid;

/// CBOR tag wrapping the package descriptor (`XboxPackage.cbor`).
pub const PACKAGE_TAG: u64 = 1_482_048_336;

/// CBOR tag wrapping a chunk descriptor (`Chunks/<id>.cbor`).
pub const CHUNK_TAG: u64 = 1_482_048_323;

/// CBOR self-describe tag (`55799`) wrapping the descriptors in real containers.
pub const SELF_DESCRIBE_TAG: u64 = 55_799;

/// Upper bound on the total descriptor bytes this module will read from the container.
///
/// This is a guard rail, not a policy limit: it exists so a malformed or hostile
/// container cannot make us decompress an unbounded amount of data. Callers that
/// pre-check a file size against this constant get the same bound before ZIP indexing.
pub const MAX_DESCRIPTOR_BYTES: u64 = 16 * 1024 * 1024;

/// Reserved metadata directory for MSIXVC2 stages, recognized even without the stage writer.
/// Its presence excludes legacy launch and updates; it is not proof of a complete stage.
pub const STAGE_METADATA: &str = ".nexus-msixvc2";

/// ZIP local file header signature.
pub const MAGIC: [u8; 4] = *b"PK\x03\x04";

/// ZIP central directory file header signature.
const CENTRAL_MAGIC: [u8; 4] = *b"PK\x01\x02";

/// ZIP end-of-central-directory signature.
const EOCD_MAGIC: [u8; 4] = *b"PK\x05\x06";

/// Largest single CBOR document we will accept, in bytes.
const MAX_CBOR_ENTRY_BYTES: u64 = 4 * 1024 * 1024;

/// Cumulative decompressed budget across every descriptor entry we read.
const MAX_TOTAL_DECOMPRESSED: u64 = 16 * 1024 * 1024;

/// Largest number of CBOR elements we will retain from one list or map.
const MAX_CBOR_ITEMS: usize = 1 << 20;

/// Upper bound on retained string metadata (package full name), in bytes.
const MAX_PACKAGE_FULL_NAME: usize = 256;

/// Upper bound on how many external box references we accept.
const MAX_SANE_LOGICAL_FILES: usize = 1 << 20;

/// Bound on how many `Chunks/*.cbor` entries we will process.
const MAX_CHUNK_ENTRIES: usize = 4096;

/// Bound on the number of entries in a chunk's logical file list.
const MAX_LOGICAL_FILES_PER_CHUNK: usize = 1 << 20;

/// Recursion bound handed to the CBOR decoder.
const MAX_CBOR_RECURSION: usize = 64;

/// A summary of what an MSIXVC2 container declares about itself.
///
/// See the module documentation for the trust model: these are package declarations,
/// not independently verified facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    /// Declared content id (package label `260`).
    pub content_id: Uuid,
    /// Declared package full name (package label `294`).
    pub package_full_name: String,
    /// Number of external box references (package label `264`).
    pub external_box_count: usize,
    /// Number of logical files across all chunk descriptors (sum of label `28` lengths).
    pub file_count: usize,
    /// Logical files the package marks as read-protected (label `37` present).
    pub protected_file_count: usize,
    /// Sum of declared logical file lengths (label `2`). Installed footprint, not
    /// download size.
    pub installed_bytes: u64,
    /// Whether the package declares distribution-level encryption.
    pub distribution_encrypted: bool,
}

/// Errors returned by [`inspect`].
///
/// Messages are deliberately fixed strings: they identify *what* went wrong without
/// echoing any package-provided text (names, paths, URLs, identifiers).
#[derive(Debug, thiserror::Error)]
pub enum InspectError {
    /// The container could not be read at all.
    #[error("msixvc2: container is not readable")]
    Io(#[source] std::io::Error),
    /// The container is not a ZIP archive.
    #[error("msixvc2: container is not a ZIP archive")]
    NotZip,
    /// A required entry is missing.
    #[error("msixvc2: container is missing a required entry")]
    MissingEntry,
    /// A required entry appears more than once.
    #[error("msixvc2: container has a duplicate required entry")]
    DuplicateEntry,
    /// An entry exceeded the descriptor budget.
    #[error("msixvc2: entry exceeds the descriptor size limit")]
    EntryTooLarge,
    /// The CBOR descriptor could not be decoded.
    #[error("msixvc2: descriptor is malformed or truncated")]
    Malformed,
    /// The descriptor has an unexpected CBOR tag.
    #[error("msixvc2: descriptor has an unsupported tag")]
    UnsupportedTag,
    /// A field has the wrong CBOR type or shape.
    #[error("msixvc2: descriptor has an unsupported shape")]
    UnsupportedShape,
    /// A declared count or length is implausible.
    #[error("msixvc2: descriptor declares an unreasonable count")]
    UnreasonableCount,
    /// A size accumulation overflowed.
    #[error("msixvc2: descriptor length arithmetic overflowed")]
    Overflow,
    /// The container's own entry layout is unsupported.
    #[error("msixvc2: container layout is unsupported")]
    UnsupportedContainer,
}

impl From<std::io::Error> for InspectError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Inspects an MSIXVC2 container and returns what it declares about itself.
///
/// The reader is consumed and must be seekable. `impl Read + Seek` is taken by value
/// so any `File`, `Cursor<Vec<u8>>` or BufReader works directly.
///
/// This function is read-only: it reads container metadata only and never writes,
/// extracts, decrypts, or performs network access.
pub fn inspect<R: Read + Seek>(source: R) -> Result<Descriptor, InspectError> {
    let bytes = read_container(source)?;
    let mut archive = open_zip(&bytes)?;
    if archive.index_for_name("XboxPackage.cbor").is_none() {
        return Err(InspectError::MissingEntry);
    }
    let mut budget = MAX_TOTAL_DECOMPRESSED;
    let package_bytes = read_entry(&mut archive, "XboxPackage.cbor", &mut budget)?;
    let package = decode_tagged(&package_bytes, PACKAGE_TAG)?;

    let content_id = read_content_id(&package)?;
    let package_full_name = read_package_full_name(&package)?;
    let external_box_count = read_external_box_count(&package)?;
    let distribution_encrypted = read_distribution_encrypted(&package)?;
    let package_chunk_ids = read_package_chunk_ids(&package)?;

    let chunk_names = chunk_entry_names(&mut archive)?;
    if chunk_names.is_empty() {
        return Err(InspectError::MissingEntry);
    }

    let mut file_count = 0usize;
    let mut protected_file_count = 0usize;
    let mut installed_bytes = 0u64;
    let mut seen_chunk_ids: HashSet<u64> = HashSet::new();

    for name in chunk_names {
        let bytes = read_entry(&mut archive, &name, &mut budget)?;
        let chunk = decode_tagged(&bytes, CHUNK_TAG)?;
        let chunk_map = chunk.as_map().ok_or(InspectError::UnsupportedShape)?;
        let chunk_id = find_exact(chunk_map, 24)?
            .and_then(Value::as_integer)
            .map(u64::try_from)
            .transpose()
            .map_err(|_| InspectError::UnsupportedShape)?
            .ok_or(InspectError::UnsupportedShape)?;
        if !seen_chunk_ids.insert(chunk_id) {
            return Err(InspectError::DuplicateEntry);
        }
        // The chunk file name and its declared label 24 must agree.
        if chunk_file_id(&name) != Some(chunk_id) {
            return Err(InspectError::UnsupportedShape);
        }
        let files = find_exact(chunk_map, 28)?
            .ok_or(InspectError::UnsupportedShape)?
            .as_array()
            .ok_or(InspectError::UnsupportedShape)?;
        if files.len() > MAX_LOGICAL_FILES_PER_CHUNK {
            return Err(InspectError::UnreasonableCount);
        }
        for file in files {
            let map = file.as_map().ok_or(InspectError::UnsupportedShape)?;
            let length = find_exact(map, 2)?
                .and_then(Value::as_integer)
                .map(u64::try_from)
                .transpose()
                .map_err(|_| InspectError::UnsupportedShape)?
                .ok_or(InspectError::UnsupportedShape)?;
            installed_bytes = installed_bytes
                .checked_add(length)
                .ok_or(InspectError::Overflow)?;
            if let Some(flag) = find_exact(map, 37)? {
                // Presence marks a read-protected file; the value must be a boolean.
                // Observed samples only ever carry `true`, so `false` counts as set
                // too: misreading it as unprotected would be the unsafe direction.
                flag.as_bool().ok_or(InspectError::UnsupportedShape)?;
                protected_file_count += 1;
            }
        }
        file_count = file_count
            .checked_add(files.len())
            .ok_or(InspectError::Overflow)?;
    }

    // Package label 265 entries each carry a label 24 that names the chunk they map.
    // Every chunk we read must be referenced, and every reference must resolve.
    reconcile_chunk_ids(&package_chunk_ids, &seen_chunk_ids)?;

    Ok(Descriptor {
        content_id,
        package_full_name,
        external_box_count,
        file_count,
        protected_file_count,
        installed_bytes,
        distribution_encrypted,
    })
}

/// Extracts the numeric id from a `Chunks/<id>.cbor` entry name.
fn chunk_file_id(name: &str) -> Option<u64> {
    name.strip_prefix("Chunks/")?
        .strip_suffix(".cbor")?
        .parse()
        .ok()
}

/// Collects the chunk ids the package references through label `265`.
fn read_package_chunk_ids(package: &Value) -> Result<Vec<u64>, InspectError> {
    let map = package.as_map().ok_or(InspectError::UnsupportedShape)?;
    let Some(entries) = find_exact(map, 265)? else {
        return Ok(Vec::new());
    };
    let entries = entries.as_array().ok_or(InspectError::UnsupportedShape)?;
    if entries.len() > MAX_CBOR_ITEMS {
        return Err(InspectError::UnreasonableCount);
    }
    let mut ids = Vec::with_capacity(entries.len());
    for entry in entries {
        let entry_map = entry.as_map().ok_or(InspectError::UnsupportedShape)?;
        let id = find_exact(entry_map, 24)?
            .and_then(Value::as_integer)
            .map(u64::try_from)
            .transpose()
            .map_err(|_| InspectError::UnsupportedShape)?
            .ok_or(InspectError::UnsupportedShape)?;
        ids.push(id);
    }
    Ok(ids)
}

/// Requires the package's chunk references and the chunk files to describe one set.
fn reconcile_chunk_ids(package_ids: &[u64], file_ids: &HashSet<u64>) -> Result<(), InspectError> {
    if package_ids.is_empty() {
        return Ok(());
    }
    let mut seen = HashSet::with_capacity(package_ids.len());
    for id in package_ids {
        if !seen.insert(*id) {
            return Err(InspectError::DuplicateEntry);
        }
        if !file_ids.contains(id) {
            return Err(InspectError::MissingEntry);
        }
    }
    if seen != *file_ids {
        return Err(InspectError::UnsupportedShape);
    }
    Ok(())
}

fn map_zip_error(error: zip::result::ZipError) -> InspectError {
    match error {
        zip::result::ZipError::Io(error) => InspectError::Io(error),
        zip::result::ZipError::InvalidArchive(_) => InspectError::NotZip,
        zip::result::ZipError::UnsupportedArchive(_) => InspectError::UnsupportedContainer,
        zip::result::ZipError::FileNotFound => InspectError::MissingEntry,
        _ => InspectError::NotZip,
    }
}

fn open_zip(bytes: &[u8]) -> Result<zip::ZipArchive<Cursor<&[u8]>>, InspectError> {
    // Validate the same snapshot used by zip's index. Its index can collapse
    // duplicate effective names and the format supports Unicode Path aliases.
    let central_names = central_directory_names(bytes)?;
    check_no_duplicate_names(&central_names)?;
    let archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(map_zip_error)?;
    if archive.offset() != 0 || !archive.file_names().eq(central_names.iter().copied()) {
        return Err(InspectError::UnsupportedContainer);
    }
    Ok(archive)
}

fn read_container<R: Read + Seek>(mut source: R) -> Result<Vec<u8>, InspectError> {
    let length = source.seek(SeekFrom::End(0))?;
    if length < 22 {
        return Err(InspectError::NotZip);
    }
    if length > MAX_DESCRIPTOR_BYTES {
        return Err(InspectError::EntryTooLarge);
    }
    let mut bytes = vec![0u8; length as usize];
    source.seek(SeekFrom::Start(0))?;
    source.read_exact(&mut bytes)?;
    if !has_zip_magic(&bytes) {
        return Err(InspectError::NotZip);
    }
    Ok(bytes)
}

/// Inspect the ordinary, single-volume central directory before name resolution.
fn central_directory_names(bytes: &[u8]) -> Result<Vec<&str>, InspectError> {
    // Locate the record whose declared comment runs to the end of the snapshot.
    let eocd_min = 22usize;
    let limit = bytes.len().saturating_sub(eocd_min + 65_535);
    let mut eocd = None;
    let mut offset = bytes.len() - eocd_min;
    loop {
        if bytes[offset..offset + 4] == EOCD_MAGIC {
            let comment = u16::from_le_bytes([bytes[offset + 20], bytes[offset + 21]]) as usize;
            if offset + eocd_min + comment == bytes.len() {
                eocd = Some(offset);
                break;
            }
        }
        if offset == limit {
            break;
        }
        offset -= 1;
    }
    let eocd = eocd.ok_or(InspectError::NotZip)?;

    let total = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]) as usize;
    let dir_size = u32::from_le_bytes([
        bytes[eocd + 12],
        bytes[eocd + 13],
        bytes[eocd + 14],
        bytes[eocd + 15],
    ]) as usize;
    let dir_start = u32::from_le_bytes([
        bytes[eocd + 16],
        bytes[eocd + 17],
        bytes[eocd + 18],
        bytes[eocd + 19],
    ]) as usize;
    if bytes[eocd + 4..eocd + 8] != [0; 4]
        || bytes[eocd + 8..eocd + 10] != bytes[eocd + 10..eocd + 12]
        || total == u16::MAX as usize
    {
        return Err(InspectError::UnsupportedContainer);
    }
    let dir_end = dir_start
        .checked_add(dir_size)
        .ok_or(InspectError::Overflow)?;
    if dir_end != eocd {
        return Err(InspectError::UnsupportedContainer);
    }

    let mut names = Vec::with_capacity(total.min(1024));
    let mut position = dir_start;
    for _ in 0..total {
        if position + 46 > dir_end || bytes[position..position + 4] != CENTRAL_MAGIC {
            return Err(InspectError::NotZip);
        }
        let name_len = u16::from_le_bytes([bytes[position + 28], bytes[position + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[position + 30], bytes[position + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[position + 32], bytes[position + 33]]) as usize;
        let name_start = position + 46;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or(InspectError::Overflow)?;
        if name_end > dir_end {
            return Err(InspectError::NotZip);
        }
        let name = std::str::from_utf8(&bytes[name_start..name_end])
            .map_err(|_| InspectError::UnsupportedContainer)?;
        let extra_start = name_end;
        let extra_end = extra_start
            .checked_add(extra_len)
            .ok_or(InspectError::Overflow)?;
        if extra_end > dir_end {
            return Err(InspectError::NotZip);
        }
        // The Info-ZIP Unicode Path field (0x7075) replaces the entry name with a
        // different one. A container could therefore present an entry as
        // `XboxPackage.cbor` while its real name is something else, or alias two
        // entries to the same descriptor name. Descriptor names must be the bytes on
        // disk, so a container that renames its entries this way is not supported.
        if has_unicode_path_field(&bytes[extra_start..extra_end])? {
            return Err(InspectError::UnsupportedContainer);
        }
        names.push(name);
        position = extra_end
            .checked_add(comment_len)
            .ok_or(InspectError::Overflow)?;
    }
    if position != dir_end {
        return Err(InspectError::UnsupportedContainer);
    }
    Ok(names)
}

/// Reports whether a ZIP extra block contains the 0x7075 Unicode Path field.
fn has_unicode_path_field(mut extra: &[u8]) -> Result<bool, InspectError> {
    while !extra.is_empty() {
        if extra.len() < 4 {
            return Err(InspectError::UnsupportedContainer);
        }
        let id = u16::from_le_bytes([extra[0], extra[1]]);
        let size = u16::from_le_bytes([extra[2], extra[3]]) as usize;
        let Some(field) = extra.get(4..4 + size) else {
            return Err(InspectError::UnsupportedContainer);
        };
        if id == 0x7075 {
            return Ok(true);
        }
        extra = &extra[4 + field.len()..];
    }
    Ok(false)
}

/// Rejects a container that repeats a descriptor entry name.
fn check_no_duplicate_names(names: &[&str]) -> Result<(), InspectError> {
    let mut seen: HashSet<&str> = HashSet::new();
    for &name in names {
        if (name == "XboxPackage.cbor" || is_chunk_entry(name)) && !seen.insert(name) {
            return Err(InspectError::DuplicateEntry);
        }
    }
    Ok(())
}

fn is_chunk_entry(name: &str) -> bool {
    name.starts_with("Chunks/") && name.ends_with(".cbor")
}

fn chunk_entry_names<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
) -> Result<Vec<String>, InspectError> {
    let mut names: Vec<String> = archive
        .file_names()
        .filter(|name| is_chunk_entry(name))
        .map(str::to_owned)
        .collect();
    if names.len() > MAX_CHUNK_ENTRIES {
        return Err(InspectError::UnreasonableCount);
    }
    names.sort();
    Ok(names)
}

/// Reads one entry with both a compressed and an uncompressed budget.
///
/// Reading through a bounded wrapper means a "zip bomb" entry is truncated at the
/// budget instead of being inflated into memory. Truncation surfaces as
/// [`InspectError::EntryTooLarge`] rather than as a malformed-CBOR error.
fn read_entry<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    name: &str,
    budget: &mut u64,
) -> Result<Vec<u8>, InspectError> {
    let mut entry = archive.by_name(name).map_err(map_zip_error)?;
    let limit = MAX_CBOR_ENTRY_BYTES.min(*budget);
    if entry.size() > limit {
        return Err(InspectError::EntryTooLarge);
    }
    let mut buffer = Vec::new();
    let mut limited = (&mut entry).take(limit + 1);
    std::io::Read::read_to_end(&mut limited, &mut buffer).map_err(InspectError::Io)?;
    if buffer.len() as u64 > limit {
        return Err(InspectError::EntryTooLarge);
    }
    if buffer.len() as u64 != entry.size() {
        return Err(InspectError::Malformed);
    }
    *budget = budget
        .checked_sub(buffer.len() as u64)
        .ok_or(InspectError::EntryTooLarge)?;
    Ok(buffer)
}

/// Reads a required label exactly once, rejecting repeated security-relevant labels.
///
/// `find` returns the first match; for labels that change a result (lengths, flags) a
/// repeated label is ambiguous, so it is rejected rather than resolved by order.
fn find_exact(map: &[(Value, Value)], key: u64) -> Result<Option<&Value>, InspectError> {
    let mut matches = map.iter().filter(|(k, _)| {
        k.as_integer()
            .is_some_and(|int| u64::try_from(int) == Ok(key))
    });
    let first = matches.next().map(|(_, v)| v);
    if matches.next().is_some() {
        return Err(InspectError::UnsupportedShape);
    }
    Ok(first)
}

/// Decodes a CBOR document that must be wrapped in `expected` tag.
fn decode_tagged(bytes: &[u8], expected: u64) -> Result<Value, InspectError> {
    let mut cursor = std::io::Cursor::new(bytes);
    let value: Value =
        ciborium::de::from_reader_with_recursion_limit(&mut cursor, MAX_CBOR_RECURSION)
            .map_err(|_| InspectError::Malformed)?;
    if (cursor.position() as usize) != bytes.len() {
        return Err(InspectError::Malformed);
    }
    // Real containers wrap the payload in the CBOR self-describe tag (55799) and then in
    // the package/chunk tag, so the self-describe wrapper is unwrapped first. It is
    // optional here because it carries no meaning beyond "this is CBOR".
    let (tag, inner) = match value {
        Value::Tag(SELF_DESCRIBE_TAG, inner) => match *inner {
            Value::Tag(tag, inner) => (tag, *inner),
            _ => return Err(InspectError::UnsupportedTag),
        },
        Value::Tag(tag, inner) => (tag, *inner),
        _ => return Err(InspectError::Malformed),
    };
    if tag != expected {
        return Err(InspectError::UnsupportedTag);
    }
    Ok(inner)
}

fn read_content_id(package: &Value) -> Result<Uuid, InspectError> {
    let map = package.as_map().ok_or(InspectError::UnsupportedShape)?;
    let raw = find_exact(map, 260)?
        .and_then(Value::as_text)
        .ok_or(InspectError::UnsupportedShape)?;
    let uuid = Uuid::parse_str(raw).map_err(|_| InspectError::UnsupportedShape)?;
    if uuid.is_nil() {
        return Err(InspectError::UnsupportedShape);
    }
    Ok(uuid)
}

fn read_package_full_name(package: &Value) -> Result<String, InspectError> {
    let map = package.as_map().ok_or(InspectError::UnsupportedShape)?;
    let raw = find_exact(map, 294)?
        .and_then(Value::as_text)
        .ok_or(InspectError::UnsupportedShape)?;
    if raw.is_empty() || raw.len() > MAX_PACKAGE_FULL_NAME {
        return Err(InspectError::UnreasonableCount);
    }
    // A package full name is a package family name, dotted segments, an underscore
    // separated publisher hash. Anything with separators or control characters is a
    // shape we do not claim to support.
    if !raw
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
    {
        return Err(InspectError::UnsupportedShape);
    }
    Ok(raw.to_owned())
}

fn read_external_box_count(package: &Value) -> Result<usize, InspectError> {
    let map = package.as_map().ok_or(InspectError::UnsupportedShape)?;
    let Some(value) = find_exact(map, 264)? else {
        // A container with no external boxes is a legitimate shape.
        return Ok(0);
    };
    let refs = value.as_array().ok_or(InspectError::UnsupportedShape)?;
    if refs.len() > MAX_CBOR_ITEMS {
        return Err(InspectError::UnreasonableCount);
    }
    let mut absolute = 0usize;
    for entry in refs {
        let entry_map = entry.as_map().ok_or(InspectError::UnsupportedShape)?;
        let path = find_exact(entry_map, 25)?
            .and_then(Value::as_text)
            .ok_or(InspectError::UnsupportedShape)?;
        // Box references are container-absolute paths. Relative entries belong to a
        // different reference kind (observed for in-package user data) and are not
        // external box objects, so only leading-slash refs are counted.
        if path.starts_with('/') {
            absolute = absolute.checked_add(1).ok_or(InspectError::Overflow)?;
        }
    }
    if absolute > MAX_SANE_LOGICAL_FILES {
        return Err(InspectError::UnreasonableCount);
    }
    Ok(absolute)
}

/// Reads whether the package declares distribution-level encryption.
///
/// Both observed descriptors declare a non-empty package key group in label `262`.
/// A wrapped group that is not understood is conservatively considered encrypted.
/// This does not verify the keys or the encryption of any individual segment.
fn read_distribution_encrypted(package: &Value) -> Result<bool, InspectError> {
    let map = package.as_map().ok_or(InspectError::UnsupportedShape)?;
    let Some(value) = find_exact(map, 262)? else {
        return Ok(false);
    };
    // The list holds per-chunk key groups; each group is itself a sequence of keys.
    let groups = value.as_array().ok_or(InspectError::UnsupportedShape)?;
    if groups.len() > MAX_CBOR_ITEMS {
        return Err(InspectError::UnreasonableCount);
    }
    for group in groups {
        match group.as_array() {
            Some(keys) if keys.is_empty() => {}
            // A non-empty key group, or a wrapped form we do not model, declares keys.
            Some(_) | None => return Ok(true),
        }
    }
    Ok(false)
}

/// Reports whether `bytes` starts with a ZIP local file header.
pub fn has_zip_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(&MAGIC)
}

#[cfg(test)]
mod tests;
