//! Verified read-only file and segment plan for the supported MSIXVC2 profile.
//!
//! Protected files never enter the ordinary decoder. Their signed ciphertext can
//! be verified for a future protection-preserving storage path, not launched here.
use std::{collections::BTreeMap, sync::Arc};

use sha2::{Digest, Sha384};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::names::{FileName, NameError, NamePlan, NameRange};
use super::opc::VerifiedOpc;
use super::segment::{PayloadMetadata, SegmentMetadata, decode_inline_transport, decode_ordinary};

mod wire;

type Result<T> = std::result::Result<T, PayloadError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PayloadError {
    #[error("the signed MSIXVC2 payload layout is invalid")]
    Metadata,
    #[error("the signed MSIXVC2 payload layout uses an unsupported feature")]
    Unsupported,
    #[error("the MSIXVC2 name and payload records do not agree")]
    NameBinding,
    #[error("the MSIXVC2 payload has no matching content license key")]
    License,
    #[error("the MSIXVC2 segment bytes did not match their signed descriptor")]
    Payload,
    #[error("MSIXVC2 read-protected files cannot be decoded by the installer")]
    Protected,
}

impl From<NameError> for PayloadError {
    fn from(error: NameError) -> Self {
        match error {
            NameError::License => Self::License,
            NameError::Payload => Self::Payload,
            _ => Self::Metadata,
        }
    }
}

/// One exact signed range of an origin-relative Xbox BOX object.
pub struct BoxRange {
    path: Arc<str>,
    offset: u64,
    len: u32,
}

impl BoxRange {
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

struct WireFile {
    chunk_id: u32,
    file_id: u32,
    logical_len: u64,
    logical_hash: [u8; 48],
    protected: bool,
    segments: Vec<PayloadSegment>,
}

struct PayloadSegment {
    range: BoxRange,
    payload: PayloadMetadata,
    key: SegmentKey,
    secondary: bool,
}

enum SegmentKey {
    Inline(Zeroizing<[u8; 32]>),
    Licensed {
        key_context: [u8; 32],
        package_iv: [u8; 16],
        package_wrapped: [u8; 32],
        source_id: [u8; 32],
        wrap_iv: [u8; 16],
        segment_wrapped: [u8; 32],
    },
}

/// All signed file records from one immutable verified descriptor. No game
/// file names are exposed before the authenticated name tables are decoded.
pub struct FilePayloadPlan {
    names: NamePlan,
    files: Vec<WireFile>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadStats {
    pub file_count: usize,
    pub segment_references: usize,
    pub unique_ranges: usize,
    pub protected_files: usize,
    pub logical_bytes: u64,
}

impl FilePayloadPlan {
    pub fn from_verified(opc: &VerifiedOpc, store_id: &str, content_id: Uuid) -> Result<Self> {
        let names = NamePlan::from_verified(opc, store_id, content_id)?;
        let files = wire::parse(opc)?;
        checked_ranges(&files, names.ranges())?;
        Ok(Self { names, files })
    }

    pub fn stats(&self) -> PayloadStats {
        let segment_references = self.files.iter().map(|f| f.segments.len()).sum();
        let unique_ranges = self
            .files
            .iter()
            .flat_map(|f| &f.segments)
            .filter(|s| !s.secondary)
            .count();
        PayloadStats {
            file_count: self.files.len(),
            segment_references,
            unique_ranges,
            logical_bytes: self.files.iter().map(|f| f.logical_len).sum(),
            protected_files: self.files.iter().filter(|f| f.protected).count(),
        }
    }

    pub fn name_ranges(&self) -> impl ExactSizeIterator<Item = &NameRange> {
        self.names.ranges()
    }

    pub fn required_keys(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.names.required_keys()
    }

    #[cfg(feature = "msixvc2-stage")]
    pub(super) fn protected_encoded_bytes(&self) -> u64 {
        self.files
            .iter()
            .filter(|file| file.protected)
            .flat_map(|file| &file.segments)
            .map(|segment| u64::from(segment.range.len))
            .sum()
    }

    /// Each distinct signed payload range, including protected ciphertext.
    pub fn payload_ranges(&self) -> impl Iterator<Item = &BoxRange> {
        self.files
            .iter()
            .flat_map(|file| &file.segments)
            .filter(|segment| !segment.secondary)
            .map(|segment| &segment.range)
    }

    pub fn bind_names<'plan, 'key>(
        &'plan self,
        name_ciphertext: &[&[u8]],
        lookup: impl FnMut(&[u8; 32]) -> Option<&'key [u8; 32]>,
    ) -> Result<Vec<PayloadFile<'plan>>> {
        let names = self.names.inventory(name_ciphertext, lookup)?;
        if names.len() != self.files.len() {
            return Err(PayloadError::NameBinding);
        }
        names
            .into_iter()
            .zip(&self.files)
            .map(|(name, wire)| {
                if (
                    name.chunk_id,
                    name.file_id,
                    name.logical_len,
                    name.read_protected,
                ) != (
                    wire.chunk_id,
                    wire.file_id,
                    wire.logical_len,
                    wire.protected,
                ) {
                    return Err(PayloadError::NameBinding);
                }
                Ok(PayloadFile { name, wire })
            })
            .collect()
    }
}

/// File name and payload bound to the same signed logical file record.
pub struct PayloadFile<'a> {
    name: FileName,
    wire: &'a WireFile,
}

impl PayloadFile<'_> {
    pub fn name(&self) -> &FileName {
        &self.name
    }
    pub fn logical_sha384(&self) -> &[u8; 48] {
        &self.wire.logical_hash
    }
    pub fn ranges(&self) -> impl ExactSizeIterator<Item = &BoxRange> {
        self.wire.segments.iter().map(|s| &s.range)
    }

    /// Check only stored size and hash, without opening protected plaintext.
    pub fn verify_stored(&self, index: usize, bytes: &[u8]) -> Result<()> {
        let segment = self
            .wire
            .segments
            .get(index)
            .ok_or(PayloadError::Metadata)?;
        let expected = segment.payload.stored_sha384;
        if bytes.len() == segment.range.len as usize
            && <[u8; 48]>::from(Sha384::digest(bytes)) == expected
        {
            Ok(())
        } else {
            Err(PayloadError::Payload)
        }
    }

    /// Verify ordered segments and the complete logical file without writing it.
    pub fn verify_ordinary<'bytes, 'key>(
        &self,
        parts: impl ExactSizeIterator<Item = &'bytes [u8]>,
        mut lookup: impl FnMut(&[u8; 32]) -> Option<&'key [u8; 32]>,
    ) -> Result<()> {
        if self.wire.protected {
            return Err(PayloadError::Protected);
        }
        if parts.len() != self.wire.segments.len() {
            return Err(PayloadError::Payload);
        }
        let mut hash = Sha384::new();
        let mut logical_len = 0u64;
        let mut count = 0;
        for (index, bytes) in parts.enumerate() {
            let decoded = self.decode_ordinary(index, bytes, &mut lookup)?;
            logical_len = logical_len
                .checked_add(decoded.len() as u64)
                .ok_or(PayloadError::Payload)?;
            hash.update(&*decoded);
            count += 1;
        }
        if count == self.wire.segments.len()
            && logical_len == self.wire.logical_len
            && <[u8; 48]>::from(hash.finalize()) == self.wire.logical_hash
        {
            Ok(())
        } else {
            Err(PayloadError::Payload)
        }
    }

    pub fn decode_ordinary<'key>(
        &self,
        index: usize,
        bytes: &[u8],
        lookup: impl FnOnce(&[u8; 32]) -> Option<&'key [u8; 32]>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if self.wire.protected {
            return Err(PayloadError::Protected);
        }
        let segment = self
            .wire
            .segments
            .get(index)
            .ok_or(PayloadError::Metadata)?;
        let m = &segment.payload;
        match &segment.key {
            SegmentKey::Inline(transport_key) => decode_inline_transport(bytes, m, transport_key),
            SegmentKey::Licensed {
                key_context,
                package_iv,
                package_wrapped,
                source_id,
                wrap_iv,
                segment_wrapped,
            } => {
                let m = SegmentMetadata {
                    read_protected: false,
                    compression: m.compression,
                    stored_len: m.stored_len,
                    compressed_len: m.compressed_len,
                    logical_len: m.logical_len,
                    stored_sha384: m.stored_sha384,
                    logical_sha384: m.logical_sha384,
                    key_context: *key_context,
                    package_iv: *package_iv,
                    package_wrapped: *package_wrapped,
                    wrap_iv: *wrap_iv,
                    segment_wrapped: *segment_wrapped,
                };
                decode_ordinary(bytes, &m, lookup(source_id).ok_or(PayloadError::License)?)
            }
        }
        .map_err(|_| PayloadError::Payload)
    }
}

fn same_payload(a: &PayloadSegment, b: &PayloadSegment) -> bool {
    let (a_p, b_p) = (&a.payload, &b.payload);
    a_p.compression == b_p.compression
        && a_p.compressed_len == b_p.compressed_len
        && a_p.logical_len == b_p.logical_len
        && a_p.logical_sha384 == b_p.logical_sha384
        && a_p.stored_sha384 == b_p.stored_sha384
        && match (&a.key, &b.key) {
            (SegmentKey::Inline(a), SegmentKey::Inline(b)) => **a == **b,
            (
                SegmentKey::Licensed { source_id: a, .. },
                SegmentKey::Licensed { source_id: b, .. },
            ) => a == b,
            _ => false,
        }
}

fn checked_ranges<'a>(
    files: &[WireFile],
    tables: impl Iterator<Item = &'a NameRange>,
) -> Result<()> {
    use std::collections::btree_map::Entry;
    struct Seen<'a> {
        len: u32,
        payload: Option<(&'a PayloadSegment, bool)>,
        primary: bool,
    }
    let mut ranges: BTreeMap<(&str, u64), Seen<'_>> = BTreeMap::new();
    for table in tables {
        let seen = Seen {
            len: table.byte_len(),
            payload: None,
            primary: true,
        };
        if ranges
            .insert((table.path(), table.offset()), seen)
            .is_some()
        {
            return Err(PayloadError::Metadata);
        }
    }
    let mut logical_bytes = 0u64;
    for file in files {
        logical_bytes = logical_bytes
            .checked_add(file.logical_len)
            .ok_or(PayloadError::Metadata)?;
        for seg in &file.segments {
            match ranges.entry((&seg.range.path, seg.range.offset)) {
                Entry::Vacant(slot) => {
                    slot.insert(Seen {
                        len: seg.range.len,
                        payload: Some((seg, file.protected)),
                        primary: !seg.secondary,
                    });
                }
                Entry::Occupied(mut slot) => {
                    let seen = slot.get_mut();
                    let Some((prior, protected)) = seen.payload else {
                        return Err(PayloadError::Metadata);
                    };
                    if seen.len != seg.range.len
                        || protected != file.protected
                        || !same_payload(prior, seg)
                        || (seen.primary && !seg.secondary)
                    {
                        return Err(PayloadError::Metadata);
                    }
                    seen.primary |= !seg.secondary;
                }
            }
        }
    }
    let mut previous = None;
    for ((path, offset), range) in ranges {
        if !range.primary
            || previous.is_some_and(|(prev_path, end)| prev_path == path && end > offset)
        {
            return Err(PayloadError::Metadata);
        }
        let end = offset
            .checked_add(u64::from(range.len))
            .ok_or(PayloadError::Metadata)?;
        previous = Some((path, end));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
