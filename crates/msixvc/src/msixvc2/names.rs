//! Read-only name-table plan, scoped to the signed PC MSIXVC2 3.2 profile.
//! No game files are opened here. Read-protected files are listed, never decoded.
use std::collections::HashSet;

use ciborium::value::Value;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::name_paths::validate_paths;
use super::opc::VerifiedOpc;
use super::segment::{
    Compression, PayloadMetadata, SegmentMetadata, decode_inline_transport, decode_ordinary,
};
use super::{CHUNK_TAG, PACKAGE_TAG, decode_tagged, find_exact};

const MAX_TABLE: u32 = 256 * 1024;
const MAX_TABLES: usize = 128;
const MAX_FILES: usize = 100_000;
pub(super) const SPECIAL_CHUNK: u32 = 0x4000_0003;
const SHA384_TAG: u64 = 18_513;

#[cfg(test)]
#[path = "names.tests.rs"]
mod tests;

type Result<T> = std::result::Result<T, NameError>;
pub(super) type Map = [(Value, Value)];

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    #[error("MSIXVC2 descriptor does not match the selected Store package")]
    Identity,
    #[error("the signed MSIXVC2 name-table layout is invalid or unsupported")]
    Metadata,
    #[error("the MSIXVC2 name table has no matching content license key")]
    License,
    #[error("an MSIXVC2 name table could not be decoded and verified")]
    Payload,
    #[error("an MSIXVC2 name table does not match its signed file records")]
    Names,
    #[error("MSIXVC2 contains an unsafe, colliding or unsupported file path")]
    Path,
}

/// One exact signed range. `path` is an origin-relative Xbox BOX object, not
/// an install path or a destination URL. The caller must bind the CDN origin.
pub struct NameRange {
    path: String,
    offset: u64,
    len: u32,
}

impl NameRange {
    pub fn path(&self) -> &str {
        &self.path
    }
    pub fn offset(&self) -> u64 {
        self.offset
    }
    pub fn byte_len(&self) -> u32 {
        self.len
    }
}

/// One verified name bound to a logical file record. Not a permission to write
/// to a destination, or to expose a read-protected file as plaintext.
pub struct FileName {
    pub path: String,
    pub chunk_id: u32,
    pub file_id: u32,
    pub logical_len: u64,
    pub read_protected: bool,
}

struct SignedFile {
    id: u32,
    len: u64,
    protected: bool,
}

struct Table {
    id: u32,
    range: NameRange,
    files: Vec<SignedFile>,
    decoding: Decoding,
}

enum Decoding {
    Inline {
        payload: PayloadMetadata,
        transport_key: Zeroizing<[u8; 32]>,
    },
    Licensed {
        metadata: SegmentMetadata,
        source_id: [u8; 32],
    },
}

/// Opaque plan derived only from authenticated descriptor parts. Encoded
/// ranges must be supplied in the order returned by [`Self::ranges`].
pub struct NamePlan {
    tables: Vec<Table>,
}

impl NamePlan {
    pub fn from_verified(opc: &VerifiedOpc, store_id: &str, content_id: Uuid) -> Result<Self> {
        let package = tagged_part(opc, "XboxPackage.cbor", PACKAGE_TAG)?;
        let package = map(&package)?;
        if content_id.is_nil()
            || store_id.len() != 12
            || !store_id
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            || text(required(package, 282)?)? != store_id
            || [260, 279].into_iter().any(|label| {
                required(package, label)
                    .and_then(text)
                    .ok()
                    .and_then(|s| Uuid::parse_str(s).ok())
                    != Some(content_id)
            })
        {
            return Err(NameError::Identity);
        }
        let format = map(required(package, 256)?)?;
        if number(required(format, 257)?)? != 3
            || number(required(format, 258)?)? != 2
            || number(required(package, 283)?)? != 1
        {
            return Err(NameError::Metadata);
        }
        let mut rolling = u128::from_be_bytes(raw(required(package, 27)?)?);
        let group = array(required(package, 262)?)?;
        let boxes = array(required(package, 264)?)?;
        if boxes.is_empty() || boxes.len() > 4096 {
            return Err(NameError::Metadata);
        }
        let mut seen_boxes = HashSet::with_capacity(boxes.len());
        let boxes: Vec<&str> = boxes
            .iter()
            .map(|value| {
                let path = text(required(map(value)?, 25)?)?;
                if !valid_box_path(path) || !seen_boxes.insert(path) {
                    return Err(NameError::Metadata);
                }
                Ok(path)
            })
            .collect::<Result<_>>()?;
        let chunks = array(required(package, 265)?)?;
        if chunks.is_empty() || chunks.len() > MAX_TABLES {
            return Err(NameError::Metadata);
        }
        let mut seen = HashSet::new();
        let mut total_names = 0usize;
        let mut total_table_bytes = 0u32;
        let mut tables = Vec::with_capacity(chunks.len());
        for chunk_ref in chunks {
            let record = map(chunk_ref)?;
            let id: u32 = int(required(record, 24)?)?;
            if !seen.insert(id)
                || required(record, 33)?.as_bool() != Some(true)
                || optional(record, 36)?.is_some()
            {
                return Err(NameError::Metadata);
            }
            let name_ref = map(required(record, 26)?)?;
            let payload = payload(name_ref)?;
            total_table_bytes = total_table_bytes
                .checked_add(payload.logical_len)
                .filter(|n| *n <= 4 * 1024 * 1024)
                .ok_or(NameError::Metadata)?;
            let index: usize = int(required(name_ref, 9)?)?;
            let offset = number(required(name_ref, 10)?)?;
            offset
                .checked_add(u64::from(payload.stored_len))
                .ok_or(NameError::Metadata)?;
            let range = NameRange {
                path: boxes.get(index).ok_or(NameError::Metadata)?.to_string(),
                offset,
                len: payload.stored_len,
            };
            let decoding = match (
                optional(record, 34)?,
                optional(name_ref, 5)?,
                optional(name_ref, 6)?,
            ) {
                (None, Some(key), None) if id == SPECIAL_CHUNK => Decoding::Inline {
                    payload,
                    transport_key: Zeroizing::new(raw(key)?),
                },
                (Some(index), None, Some(wrapped)) if id != SPECIAL_CHUNK => {
                    let group_index: usize = int(index)?;
                    let key_group = array(group.get(group_index).ok_or(NameError::Metadata)?)?;
                    let source = content_source(key_group)?;
                    let metadata = SegmentMetadata {
                        read_protected: false,
                        compression: payload.compression,
                        stored_len: payload.stored_len,
                        compressed_len: payload.compressed_len,
                        logical_len: payload.logical_len,
                        stored_sha384: payload.stored_sha384,
                        logical_sha384: payload.logical_sha384,
                        key_context: raw(required(source, 286)?)?,
                        package_iv: raw(required(source, 7)?)?,
                        package_wrapped: raw(required(source, 6)?)?,
                        wrap_iv: rolling.to_be_bytes(),
                        segment_wrapped: raw(wrapped)?,
                    };
                    rolling = rolling.checked_add(1).ok_or(NameError::Metadata)?;
                    Decoding::Licensed {
                        metadata,
                        source_id: key_id(text(required(source, 288)?)?)?,
                    }
                }
                _ => return Err(NameError::Metadata),
            };
            let part = tagged_part(opc, &format!("Chunks/{id}.cbor"), CHUNK_TAG)?;
            let chunk = map(&part)?;
            if number(required(chunk, 24)?)? != u64::from(id) {
                return Err(NameError::Metadata);
            }
            let files = array(required(chunk, 28)?)?;
            total_names = total_names
                .checked_add(files.len())
                .filter(|n| *n <= MAX_FILES)
                .ok_or(NameError::Metadata)?;
            let files = file_records(files, number(required(record, 2)?)?)?;
            tables.push(Table {
                id,
                range,
                files,
                decoding,
            });
        }
        if !tables
            .iter()
            .any(|table| matches!(table.decoding, Decoding::Licensed { .. }))
            || opc
                .part_names()
                .filter(|n| n.starts_with("Chunks/"))
                .count()
                != tables.len()
        {
            return Err(NameError::Metadata);
        }
        Ok(Self { tables })
    }

    pub fn ranges(&self) -> impl ExactSizeIterator<Item = &NameRange> {
        self.tables.iter().map(|table| &table.range)
    }

    /// Full identifiers for the licensed tables. Inline transport keys are not
    /// exposed, and the caller must still check Store entitlement for the title.
    pub fn required_keys(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.tables
            .iter()
            .filter_map(|table| match &table.decoding {
                Decoding::Licensed { source_id, .. } => Some(source_id),
                Decoding::Inline { .. } => None,
            })
    }

    /// Validates all tables and all paths before exposing anything to the caller.
    pub fn inventory<'k>(
        &self,
        ciphertext: &[&[u8]],
        mut lookup: impl FnMut(&[u8; 32]) -> Option<&'k [u8; 32]>,
    ) -> Result<Vec<FileName>> {
        if ciphertext.len() != self.tables.len() {
            return Err(NameError::Payload);
        }
        let mut raw_names = Vec::new();
        for (table, data) in self.tables.iter().zip(ciphertext) {
            let decoded = match &table.decoding {
                Decoding::Inline {
                    transport_key,
                    payload,
                } => decode_inline_transport(data, payload, transport_key),
                Decoding::Licensed {
                    metadata,
                    source_id,
                } => decode_ordinary(data, metadata, lookup(source_id).ok_or(NameError::License)?),
            }
            .map_err(|_| NameError::Payload)?;
            raw_names.extend(table_names(&decoded, table.id, table.files.len())?);
        }
        let paths = validate_paths(&raw_names).map_err(|_| NameError::Path)?;
        if paths.len() != raw_names.len() {
            return Err(NameError::Path);
        }
        Ok(self
            .tables
            .iter()
            .flat_map(|table| table.files.iter().map(move |file| (table.id, file)))
            .zip(paths)
            .map(|((chunk_id, file), path)| FileName {
                path,
                chunk_id,
                file_id: file.id,
                logical_len: file.len,
                read_protected: file.protected,
            })
            .collect())
    }
}

pub(super) fn tagged_part(opc: &VerifiedOpc, name: &str, tag: u64) -> Result<Value> {
    decode_tagged(opc.part(name).ok_or(NameError::Metadata)?, tag).map_err(|_| NameError::Metadata)
}

pub(super) fn map(value: &Value) -> Result<&Map> {
    value.as_map().map(Vec::as_slice).ok_or(NameError::Metadata)
}
pub(super) fn array(value: &Value) -> Result<&[Value]> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or(NameError::Metadata)
}
pub(super) fn text(value: &Value) -> Result<&str> {
    value.as_text().ok_or(NameError::Metadata)
}
pub(super) fn optional(map: &Map, label: u64) -> Result<Option<&Value>> {
    find_exact(map, label).map_err(|_| NameError::Metadata)
}
pub(super) fn required(map: &Map, label: u64) -> Result<&Value> {
    optional(map, label)?.ok_or(NameError::Metadata)
}
pub(super) fn number(value: &Value) -> Result<u64> {
    value
        .as_integer()
        .and_then(|n| n.try_into().ok())
        .ok_or(NameError::Metadata)
}
pub(super) fn int<T: TryFrom<u64>>(value: &Value) -> Result<T> {
    number(value)?.try_into().map_err(|_| NameError::Metadata)
}
pub(super) fn raw<const N: usize>(value: &Value) -> Result<[u8; N]> {
    value
        .as_bytes()
        .and_then(|v| v.as_slice().try_into().ok())
        .ok_or(NameError::Metadata)
}

pub(super) fn tagged_hash(value: &Value) -> Result<[u8; 48]> {
    match value {
        Value::Tag(SHA384_TAG, value) => raw(value),
        _ => Err(NameError::Metadata),
    }
}

fn payload(reference: &Map) -> Result<PayloadMetadata> {
    if optional(reference, 7)?.is_some() || optional(reference, 12)?.is_some() {
        return Err(NameError::Metadata);
    }
    let stored_len: u32 = int(required(reference, 11)?)?;
    let logical_len = int(required(reference, 2)?)?;
    let compressed_len: u32 = int(required(reference, 4)?)?;
    if number(required(reference, 3)?)? != 2
        || logical_len == 0
        || logical_len > MAX_TABLE
        || compressed_len == 0
        || compressed_len > stored_len
        || stored_len > MAX_TABLE
        || !stored_len.is_multiple_of(16)
    {
        return Err(NameError::Metadata);
    }
    Ok(PayloadMetadata {
        compression: Compression::Brotli,
        stored_len,
        compressed_len,
        logical_len,
        stored_sha384: tagged_hash(required(reference, 8)?)?,
        logical_sha384: tagged_hash(required(reference, 1)?)?,
    })
}

pub(super) fn content_source(group: &[Value]) -> Result<&Map> {
    if group.len() > 16 {
        return Err(NameError::Metadata);
    }
    let mut result = None;
    for value in group {
        let source = map(value)?;
        if number(required(source, 287)?)? == 0 && result.replace(source).is_some() {
            return Err(NameError::Metadata);
        }
    }
    let source = result.ok_or(NameError::Metadata)?;
    if number(required(source, 284)?)? != 1024
        || number(required(source, 285)?)? != 256
        || number(required(source, 259)?)? != 256
    {
        return Err(NameError::Metadata);
    }
    Ok(source)
}

pub(super) fn key_id(hex: &str) -> Result<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(NameError::Metadata);
    }
    let mut bytes = [0; 32];
    for (out, pair) in bytes.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        *out = u8::from_str_radix(
            std::str::from_utf8(pair).map_err(|_| NameError::Metadata)?,
            16,
        )
        .map_err(|_| NameError::Metadata)?;
    }
    Ok(bytes)
}

pub(super) fn valid_box_path(path: &str) -> bool {
    let mut parts = path.split('/');
    let (Some(""), Some(bucket), Some(package), Some(box_name), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    fn canonical_uuid(value: &str) -> bool {
        Uuid::parse_str(value).is_ok_and(|id| !id.is_nil() && id.to_string() == value)
    }
    !bucket.is_empty()
        && bucket.len() <= 3
        && bucket.bytes().all(|b| b.is_ascii_digit())
        && canonical_uuid(package)
        && box_name.strip_suffix(".box").is_some_and(canonical_uuid)
}

fn file_records(files: &[Value], expected_len: u64) -> Result<Vec<SignedFile>> {
    let mut ids = HashSet::with_capacity(files.len());
    let mut total_len = 0u64;
    let out = files
        .iter()
        .map(|value| {
            let file = map(value)?;
            let id = int(required(file, 24)?)?;
            let len = number(required(file, 2)?)?;
            let protected = match optional(file, 37)? {
                None => false,
                Some(Value::Bool(true)) => true,
                Some(_) => return Err(NameError::Metadata),
            };
            if !ids.insert(id) {
                return Err(NameError::Metadata);
            }
            total_len = total_len.checked_add(len).ok_or(NameError::Metadata)?;
            Ok(SignedFile { id, len, protected })
        })
        .collect::<Result<_>>()?;
    if total_len != expected_len {
        return Err(NameError::Metadata);
    }
    Ok(out)
}

fn table_names(bytes: &[u8], id: u32, count: usize) -> Result<Vec<String>> {
    let decode = || {
        let body = decode_tagged(bytes, CHUNK_TAG).map_err(|_| NameError::Metadata)?;
        let table = map(&body)?;
        if table.len() != 2 || number(required(table, 24)?)? != u64::from(id) {
            return Err(NameError::Metadata);
        }
        let names = array(required(table, 28)?)?;
        if names.len() != count {
            return Err(NameError::Metadata);
        }
        names
            .iter()
            .map(|name| {
                let entry = map(name)?;
                if entry.len() != 1 {
                    return Err(NameError::Metadata);
                }
                Ok(text(required(entry, 25)?)?.to_owned())
            })
            .collect()
    };
    decode().map_err(|_| NameError::Names)
}
