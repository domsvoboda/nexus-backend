//! Parse only the signed retail PC segment layouts that this reader supports.
use std::{
    collections::{HashMap, HashSet},
    io::Cursor,
    sync::Arc,
};

use ciborium::value::Value;
use zeroize::Zeroizing;

use super::super::{
    CHUNK_TAG, PACKAGE_TAG,
    names::{
        Map, SPECIAL_CHUNK, array, content_source, int, key_id, map, number, optional, raw,
        required, tagged_hash, tagged_part, text, valid_box_path,
    },
    opc::VerifiedOpc,
    segment::{Compression, MAX_LOGICAL_BYTES, PayloadMetadata},
};
use super::{BoxRange, PayloadError as Error, PayloadSegment, Result, SegmentKey, WireFile};

const MAX_SEGMENTS: usize = 262_144;
const MAX_FILES: usize = 100_000;

pub(super) fn parse(opc: &VerifiedOpc) -> Result<Vec<WireFile>> {
    let package = tagged_part(opc, "XboxPackage.cbor", PACKAGE_TAG)?;
    let package = map(&package)?;
    let boxes = array(required(package, 264)?)?;
    let groups = array(required(package, 262)?)?;
    let refs = array(required(package, 265)?)?;
    if !(1..=4096).contains(&boxes.len()) || !(1..=128).contains(&refs.len()) {
        return Err(Error::Metadata);
    }
    let mut box_ids = HashSet::new();
    let paths = boxes
        .iter()
        .map(|b| {
            let path = text(required(map(b)?, 25)?)?;
            if !valid_box_path(path) || !box_ids.insert(path) {
                return Err(Error::Metadata);
            }
            Ok(Arc::<str>::from(path))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut indirect = HashMap::new();
    for name in opc.part_names().filter(|n| n.starts_with("Files/")) {
        let id = name
            .strip_prefix("Files/")
            .and_then(|n| n.strip_suffix(".cbor"))
            .ok_or(Error::Metadata)?;
        let parsed: u32 = id.parse().map_err(|_| Error::Metadata)?;
        if parsed.to_string() != id
            || indirect
                .insert(parsed, opc.part(name).ok_or(Error::Metadata)?)
                .is_some()
        {
            return Err(Error::Metadata);
        }
    }
    let mut chunks_seen = HashSet::new();
    let mut segments_left = MAX_SEGMENTS;
    let mut output = Vec::new();
    for record in refs {
        let record = map(record)?;
        let chunk_id: u32 = int(required(record, 24)?)?;
        if !chunks_seen.insert(chunk_id) {
            return Err(Error::Metadata);
        }
        let part = tagged_part(opc, &format!("Chunks/{chunk_id}.cbor"), CHUNK_TAG)?;
        let chunk = map(&part)?;
        labels(chunk, &[24, 27, 28])?;
        if number(required(chunk, 24)?)? != u64::from(chunk_id) {
            return Err(Error::Metadata);
        }
        let mut rolling = u128::from_be_bytes(raw(required(chunk, 27)?)?);
        let source = match (chunk_id == SPECIAL_CHUNK, optional(record, 34)?) {
            (true, None) => None,
            (false, Some(index)) => {
                let index: usize = int(index)?;
                Some(Source::read(content_source(array(
                    groups.get(index).ok_or(Error::Metadata)?,
                )?)?)?)
            }
            _ => return Err(Error::Metadata),
        };
        let files = array(required(chunk, 28)?)?;
        if files.len() > MAX_FILES - output.len() {
            return Err(Error::Unsupported);
        }
        let mut file_ids = HashSet::with_capacity(files.len());
        let mut total = 0u64;
        for value in files {
            let file = map(value)?;
            labels(file, &[1, 2, 24, 29, 37])?;
            let identity = file_identity(file)?;
            let (file_id, logical_len, logical_hash, protected) = identity;
            if !file_ids.insert(file_id) || (protected && source.is_none()) {
                return Err(Error::Metadata);
            }
            total = total.checked_add(logical_len).ok_or(Error::Metadata)?;
            let direct = optional(file, 29)?;
            let indirect = indirect.remove(&file_id);
            let decode_segments =
                |entries: &[Value], iv: &mut u128, left: &mut usize| -> Result<_> {
                    *left = left.checked_sub(entries.len()).ok_or(Error::Unsupported)?;
                    let mut computed = 0u64;
                    let segments = entries
                        .iter()
                        .map(|node| {
                            let segment = read_segment(map(node)?, &paths, source.as_ref(), iv)?;
                            computed = computed
                                .checked_add(u64::from(segment.payload.logical_len))
                                .ok_or(Error::Metadata)?;
                            Ok(segment)
                        })
                        .collect::<Result<Vec<_>>>()?;
                    if computed != logical_len {
                        return Err(Error::Metadata);
                    }
                    Ok(segments)
                };
            let segments = match (direct, indirect) {
                (Some(segments), None) => {
                    decode_segments(array(segments)?, &mut rolling, &mut segments_left)?
                }
                (None, Some(bytes)) if source.is_some() => {
                    let twin = untagged(bytes)?;
                    let twin = map(&twin)?;
                    labels(twin, &[1, 2, 24, 27, 29, 35, 37])?;
                    if file_identity(twin)? != identity
                        || number(required(twin, 35)?)? != u64::from(chunk_id)
                    {
                        return Err(Error::Metadata);
                    }
                    let mut iv = u128::from_be_bytes(raw(required(twin, 27)?)?);
                    decode_segments(array(required(twin, 29)?)?, &mut iv, &mut segments_left)?
                }
                (None, None) if logical_len == 0 => Vec::new(),
                _ => return Err(Error::Metadata),
            };
            output.push(WireFile {
                chunk_id,
                file_id,
                logical_len,
                logical_hash,
                protected,
                segments,
            });
        }
        if total != number(required(record, 2)?)? {
            return Err(Error::Metadata);
        }
    }
    if !indirect.is_empty()
        || opc
            .part_names()
            .filter(|n| n.starts_with("Chunks/"))
            .count()
            != chunks_seen.len()
    {
        return Err(Error::Metadata);
    }
    Ok(output)
}

fn untagged(bytes: &[u8]) -> Result<Value> {
    let mut reader = Cursor::new(bytes);
    let value = ciborium::de::from_reader_with_recursion_limit(&mut reader, 32)
        .map_err(|_| Error::Metadata)?;
    if reader.position() != bytes.len() as u64 {
        return Err(Error::Metadata);
    }
    Ok(value)
}

fn labels(map: &Map, allowed: &[u64]) -> Result<()> {
    let mut seen = 0u16;
    for (key, _) in map {
        let key = number(key)?;
        let index = allowed
            .iter()
            .position(|v| *v == key)
            .ok_or(Error::Unsupported)?;
        let bit = 1u16 << index;
        if seen & bit != 0 {
            return Err(Error::Metadata);
        }
        seen |= bit;
    }
    Ok(())
}

fn file_identity(file: &Map) -> Result<(u32, u64, [u8; 48], bool)> {
    let protected = flag(file, 37)?;
    Ok((
        int(required(file, 24)?)?,
        number(required(file, 2)?)?,
        tagged_hash(required(file, 1)?)?,
        protected,
    ))
}

fn flag(map: &Map, label: u64) -> Result<bool> {
    match optional(map, label)? {
        None => Ok(false),
        Some(Value::Bool(true)) => Ok(true),
        _ => Err(Error::Metadata),
    }
}

struct Source {
    key_context: [u8; 32],
    package_iv: [u8; 16],
    package_wrapped: [u8; 32],
    source_id: [u8; 32],
}
impl Source {
    fn read(value: &Map) -> Result<Self> {
        Ok(Self {
            key_context: raw(required(value, 286)?)?,
            package_iv: raw(required(value, 7)?)?,
            package_wrapped: raw(required(value, 6)?)?,
            source_id: key_id(text(required(value, 288)?)?)?,
        })
    }
}

fn read_segment(
    node: &Map,
    paths: &[Arc<str>],
    source: Option<&Source>,
    iv: &mut u128,
) -> Result<PayloadSegment> {
    labels(node, &[1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12])?;
    let logical_len: u32 = int(required(node, 2)?)?;
    let stored_len: u32 = int(required(node, 11)?)?;
    let (compression, compressed_len) =
        match optional(node, 3)?.map(number).transpose()?.unwrap_or(0) {
            0 if optional(node, 4)?.is_none() => (Compression::None, logical_len),
            2 => (Compression::Brotli, int(required(node, 4)?)?),
            _ => return Err(Error::Unsupported),
        };
    if logical_len == 0
        || logical_len as usize > MAX_LOGICAL_BYTES
        || compressed_len == 0
        || stored_len as usize > MAX_LOGICAL_BYTES
        || compressed_len.checked_add(15).map(|p| p & !15) != Some(stored_len)
    {
        return Err(Error::Metadata);
    }
    let index: usize = int(required(node, 9)?)?;
    let path = paths.get(index).ok_or(Error::Metadata)?.clone();
    let offset = number(required(node, 10)?)?;
    offset
        .checked_add(u64::from(stored_len))
        .ok_or(Error::Metadata)?;
    let key = match (source, optional(node, 5)?, optional(node, 6)?) {
        (None, Some(transport), None) => SegmentKey::Inline(Zeroizing::new(raw(transport)?)),
        (Some(source), None, Some(wrapped)) => {
            let wrap_iv = iv.to_be_bytes();
            *iv = iv.checked_add(1).ok_or(Error::Metadata)?;
            SegmentKey::Licensed {
                key_context: source.key_context,
                package_iv: source.package_iv,
                package_wrapped: source.package_wrapped,
                source_id: source.source_id,
                wrap_iv,
                segment_wrapped: raw(wrapped)?,
            }
        }
        _ => return Err(Error::Metadata),
    };
    Ok(PayloadSegment {
        range: BoxRange {
            path,
            offset,
            len: stored_len,
        },
        payload: PayloadMetadata {
            compression,
            stored_len,
            compressed_len,
            logical_len,
            stored_sha384: tagged_hash(required(node, 8)?)?,
            logical_sha384: tagged_hash(required(node, 1)?)?,
        },
        key,
        secondary: flag(node, 12)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(n: u64) -> Value {
        Value::Integer(n.into())
    }

    fn reference() -> Vec<(Value, Value)> {
        let digest = || Value::Tag(18_513, Box::new(Value::Bytes(vec![4; 48])));
        vec![
            (v(1), digest()),
            (v(2), v(23)),
            (v(6), Value::Bytes(vec![1; 32])),
            (v(8), digest()),
            (v(9), v(0)),
            (v(10), v(23)),
            (v(11), v(32)),
        ]
    }

    #[test]
    fn wire_segment_checks_mode_lengths_and_counter_boundary() {
        let source = Source {
            key_context: [0; 32],
            package_iv: [0; 16],
            package_wrapped: [0; 32],
            source_id: [0; 32],
        };
        let paths = [Arc::from("box")];
        let mut iv = 41u128;
        let segment = read_segment(&reference(), &paths, Some(&source), &mut iv).unwrap();
        assert_eq!(iv, 42);
        assert!(
            matches!(segment.key, SegmentKey::Licensed { wrap_iv, .. } if u128::from_be_bytes(wrap_iv) == 41)
        );
        let mut overflow = u128::MAX;
        assert!(read_segment(&reference(), &paths, Some(&source), &mut overflow).is_err());
        assert!(read_segment(&reference(), &paths, None, &mut iv).is_err());
        let mut mixed = reference();
        mixed.push((v(5), Value::Bytes(vec![1; 32])));
        assert!(read_segment(&mixed, &paths, Some(&source), &mut iv).is_err());
        let mut bad = reference();
        bad.last_mut().unwrap().1 = v(48);
        assert!(read_segment(&bad, &paths, Some(&source), &mut iv).is_err());
    }
}
