//! Bounded EXBH/EXPH interpretation. No authorization, delivery trust or readiness.
//!
//! Layout evidence: tuxuser/eappx-rs e392228 and WalkingCat's UnpEax.cs.
//! DEFLATE wraps the stored (possibly XTS-encrypted) bytes. Payload/footer
//! offsets are container-relative; footprint descriptors may address outer-file
//! gaps. Accept an address only if its interpretation is unique and disjoint.
use crate::{bundle_operation::Cancellation, uwp_package::Result};
use base64::{Engine, prelude::BASE64_STANDARD};
use eappx::{
    crypto::{create_cipher, get_tweak_for_file},
    keys::{KeyCollection, KeyId},
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
};

const MAX_FILES: u64 = crate::package_limits::MAX_FILES as u64;
use crate::package_limits::{MAX_ARCHIVE as MAX_FILE, MAX_CONTENT as MAX_TOTAL};
const MAX_METADATA: u64 = 32 * 1024 * 1024;
// Blockmaps contain one hash per 64-KiB payload block. Their size and XML
// event count must cover game-sized inputs, independently of small manifests
// and signature footprints. Spool verified metadata and parse it as a stream.
const MAX_BLOCKMAP: u64 = 1024 * 1024 * 1024;
const MAX_BLOCKMAP_EVENTS: usize = (2 * (MAX_TOTAL / 65536 + MAX_FILES * 4) + 16) as usize;
const HASH_ALGORITHM: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const FOOTPRINTS: [&str; 3] = [
    "AppxBlockMap.xml",
    "AppxSignature.p7x",
    "AppxMetadata/CodeIntegrity.cat",
];

/// Hashes of the exact bytes written into an exclusively owned prepared layout.
/// Returned only after payload verification and successful layout publication.
#[derive(Debug)]
pub(crate) struct PreparedFile {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
}

type Span = (u64, u64); // absolute start, exclusive end
fn span(start: u64, length: u64, limit: u64) -> Result<Span> {
    let end = start
        .checked_add(length)
        .ok_or("container range overflow")?;
    if end > limit {
        return Err("container range outside archive".into());
    }
    Ok((start, end))
}
fn disjoint(a: Span, b: Span) -> bool {
    a.0 == a.1 || b.0 == b.1 || a.1 <= b.0 || b.1 <= a.0
}
// Reserved nonempty spans are disjoint, so only the two adjacent spans can
// overlap a candidate. Large footer tables stay bounded to O(n log n) checks.
fn overlaps(ranges: &BTreeSet<Span>, value: Span) -> bool {
    let start = (value.0, 0);
    value.0 != value.1
        && (ranges.range(..start).next_back().is_some_and(|&r| !disjoint(r, value))
            || ranges.range(start..).next().is_some_and(|&r| !disjoint(r, value)))
}
fn reserve(ranges: &mut BTreeSet<Span>, value: Span) -> Result<()> {
    if overlaps(ranges, value) {
        return Err("container ranges overlap".into());
    }
    if value.0 != value.1 {
        ranges.insert(value);
    }
    Ok(())
}

/// Read-at avoids shared seek positions between independently bounded views.
pub(crate) struct Window {
    file: File,
    start: u64,
    len: u64,
    pos: u64,
    control: Cancellation,
}
impl Window {
    pub(crate) fn new(file: &File, start: u64, len: u64, control: &Cancellation) -> Result<Self> {
        span(start, len, file.metadata()?.len())?;
        Ok(Self {
            file: file.try_clone()?,
            start,
            len,
            pos: 0,
            control: control.clone(),
        })
    }
}
impl Read for Window {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.control.check().map_err(io::Error::other)?;
        let count = (bytes.len() as u64).min(self.len - self.pos).min(65536) as usize;
        let count = self
            .file
            .read_at(&mut bytes[..count], self.start + self.pos)?;
        self.pos += count as u64;
        Ok(count)
    }
}
impl Seek for Window {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let pos = match from {
            SeekFrom::Start(n) => i128::from(n),
            SeekFrom::Current(n) => i128::from(self.pos) + i128::from(n),
            SeekFrom::End(n) => i128::from(self.len) + i128::from(n),
        };
        if pos < 0 || pos > i128::from(self.len) {
            return Err(io::Error::other("seek outside container range"));
        }
        self.pos = pos as u64;
        Ok(self.pos)
    }
}

struct Fields<'a>(&'a [u8]);
impl<'a> Fields<'a> {
    fn bytes(&mut self, size: usize) -> Result<&'a [u8]> {
        let data = self.0.get(..size).ok_or("truncated container field")?;
        self.0 = &self.0[size..];
        Ok(data)
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.bytes(2)?.try_into()?))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.bytes(8)?.try_into()?))
    }
    fn text(&mut self) -> Result<String> {
        let size = self.u16()? as usize;
        if size > 4096 || size % 2 != 0 {
            return Err("container string length invalid".into());
        }
        let bytes = self.bytes(size)?;
        let units: Vec<_> = bytes
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect();
        let text = String::from_utf16(&units)?;
        if text.contains('\0') {
            return Err("container string contains NUL".into());
        }
        Ok(text)
    }
}
#[derive(Clone)]
struct Payload {
    range: Span, // validated absolute outer-file range
    expanded: u64,
    key: u16,
    compression: u16,
}
// Raw offsets have not yet chosen a coordinate system. Keep them out of Payload
// until their range and interpretation have been validated.
struct PayloadDescriptor {
    offset: u64,
    expanded: u64,
    stored: u64,
    key: u16,
    compression: u16,
}
impl PayloadDescriptor {
    fn bind(self, range: Span) -> Payload {
        Payload {
            range,
            expanded: self.expanded,
            key: self.key,
            compression: self.compression,
        }
    }
    fn descriptor(fields: &mut Fields<'_>) -> Result<Self> {
        let offset = fields.u64()?;
        let compression = fields.u16()?;
        let expanded = u64::from(fields.u32()?);
        let stored = u64::from(fields.u32()?);
        Ok(Self {
            offset,
            expanded,
            stored,
            key: 0xffff,
            compression,
        })
    }
    fn stored_size(&self, bundle: bool) -> Result<u64> {
        if self.expanded > MAX_FILE || self.stored > MAX_FILE || self.compression > 1 {
            return Err("unsupported container payload bounds or compression".into());
        }
        if self.compression == 0 {
            if self.stored != self.expanded {
                return Err("stored payload size mismatch".into());
            }
            if self.key != 0xffff && !bundle {
                return Ok(self.stored.checked_add(511).ok_or("sector size overflow")? / 512 * 512);
            }
        }
        Ok(self.stored)
    }
}
#[derive(Clone)]
struct Output {
    name: String,
    payload: Payload,
    hash: Option<[u8; 32]>,
    blocks: Vec<[u8; 32]>,
}
struct Encrypted {
    bundle: bool,
    name: String,
    publisher: String,
    keys: Vec<[u8; 32]>,
    footers: BTreeMap<u64, Payload>,
    files: Vec<Output>,
    footprints: Vec<Output>,
    reserved: BTreeSet<Span>,
}
fn attr<'a>(attrs: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str> {
    attrs
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("missing container metadata attribute: {name}").into())
}
fn hash_value(text: &str) -> Result<[u8; 32]> {
    Ok(BASE64_STANDARD
        .decode(text)?
        .try_into()
        .map_err(|_| "invalid SHA-256 length")?)
}
pub(crate) fn safe_name(name: &str) -> Result<PathBuf> {
    let name = name.replace('\\', "/");
    if name.is_empty()
        || name.len() > 4096
        || !name.is_ascii()
        || name.chars().any(char::is_control)
        || name.contains(':')
        || name.split('/').any(|p| {
            p.is_empty()
                || p == "."
                || p == ".."
                || p.ends_with(['.', ' '])
                || matches!(
                    p.split('.')
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .as_str(),
                    "con"
                        | "prn"
                        | "aux"
                        | "nul"
                        | "com1"
                        | "com2"
                        | "com3"
                        | "com4"
                        | "com5"
                        | "com6"
                        | "com7"
                        | "com8"
                        | "com9"
                        | "lpt1"
                        | "lpt2"
                        | "lpt3"
                        | "lpt4"
                        | "lpt5"
                        | "lpt6"
                        | "lpt7"
                        | "lpt8"
                        | "lpt9"
                )
        })
    {
        return Err("unsafe container path".into());
    }
    Ok(name.into())
}
fn validate_names<'a>(names: impl Iterator<Item = &'a str>, reserved: bool) -> Result<()> {
    let mut files = BTreeSet::new();
    if reserved {
        files.extend(FOOTPRINTS.map(|s| s.to_ascii_lowercase()));
        files.insert("codeintegrity.cat".into());
    }
    for name in names {
        let normalized = safe_name(name)?.to_string_lossy().to_ascii_lowercase();
        if !files.insert(normalized) {
            return Err("container path collision".into());
        }
    }
    // Borrow each prefix from its path so deeply nested names cannot inflate
    // the directory check's memory use.
    for name in &files {
        if name.match_indices('/').any(|(i, _)| files.contains(&name[..i])) {
            return Err("container file/directory conflict".into());
        }
    }
    Ok(())
}

impl Encrypted {
    fn open(
        file: &File,
        base: u64,
        len: u64,
        mut enclosing: Option<&mut BTreeSet<Span>>,
        keys: &KeyCollection,
        control: &Cancellation,
    ) -> Result<Self> {
        control.check()?;
        if len > MAX_FILE {
            return Err("container exceeds size limit".into());
        }
        let mut view = Window::new(file, base, len, control)?;
        let mut prefix = [0; 6];
        view.read_exact(&mut prefix)?;
        let bundle = match &prefix[..4] {
            b"EXBH" => true,
            b"EXPH" => false,
            _ => return Err("unsupported container magic".into()),
        };
        let header_size = u64::from(u16::from_le_bytes(prefix[4..].try_into()?));
        if header_size < 100 || header_size > len {
            return Err("container header size invalid".into());
        }
        let mut header = vec![0; header_size as usize];
        header[..6].copy_from_slice(&prefix);
        view.read_exact(&mut header[6..])?;
        let mut h = Fields(&header[6..]);
        if h.u64()? != 1 << 48 {
            return Err("unsupported container version".into());
        }
        let footer_offset = h.u64()?;
        let footer_length = h.u64()?;
        let count = h.u64()?;
        if count == 0 || count > MAX_FILES || footer_length != count * 40 {
            return Err("container footer count invalid".into());
        }
        let signature = PayloadDescriptor::descriptor(&mut h)?;
        let integrity = PayloadDescriptor::descriptor(&mut h)?;
        let blockmap_id = h.u64()?;
        if h.u32()? != 32 {
            return Err("unsupported content key length".into());
        }
        let key_count = h.u16()? as usize;
        if key_count > 64 {
            return Err("container key count exceeds limit".into());
        }
        let mut selected_keys = Vec::new();
        let mut ids = BTreeSet::new();
        for _ in 0..key_count {
            let raw = h.bytes(32)?;
            if !ids.insert(raw.to_vec()) {
                return Err("duplicate content key identifier".into());
            }
            let id = KeyId::Guid((
                uuid::Uuid::from_bytes_le(raw[..16].try_into()?),
                uuid::Uuid::from_bytes_le(raw[16..].try_into()?),
            ));
            selected_keys.push(
                keys.keys
                    .get(&id)
                    .ok_or("complete exact content key missing")?
                    .as_slice()
                    .try_into()
                    .map_err(|_| "malformed content key")?,
            );
        }
        let characters = h.u16()? as usize;
        let full_name = h.text()?;
        if full_name.encode_utf16().count() != characters {
            return Err("package name length mismatch".into());
        }
        let parts: Vec<_> = full_name.split('_').collect();
        if parts.len() != 5 || parts[0].is_empty() || parts[4].is_empty() {
            return Err("invalid container package identity".into());
        }
        let name = parts[0].to_owned();
        let publisher = parts[4].to_owned();
        if h.text()? != "XTS-AES" || h.u16()? != 0 || h.text()? != HASH_ALGORITHM || h.u16()? != 32
        {
            return Err("unsupported container crypto or integrity algorithm".into());
        }
        let blockmap_hash: [u8; 32] = h.bytes(32)?.try_into()?;
        if !h.0.is_empty() {
            return Err("unsupported container header extension".into());
        }
        let mut reserved = BTreeSet::from([span(base, header_size, file.metadata()?.len())?]);
        let footer_relative = span(footer_offset, footer_length, len)?;
        reserve(
            &mut reserved,
            (base + footer_relative.0, base + footer_relative.1),
        )?;
        view.seek(SeekFrom::Start(footer_offset))?;
        let mut footers = BTreeMap::new();
        for _ in 0..count {
            let mut raw = [0; 40];
            view.read_exact(&mut raw)?;
            let mut f = Fields(&raw);
            if f.u16()? != 0x4645 || f.u16()? != 40 {
                return Err("invalid container footer record".into());
            }
            let key = f.u16()?;
            let compression = f.u16()?;
            let id = f.u64()?;
            let offset = f.u64()?;
            let expanded = f.u64()?;
            let stored = f.u64()?;
            if key != 0xffff && key as usize >= key_count {
                return Err("container key index invalid".into());
            }
            let descriptor = PayloadDescriptor {
                offset,
                expanded,
                stored,
                key,
                compression,
            };
            let range = span(offset, descriptor.stored_size(bundle)?, len)?;
            let payload = descriptor.bind((base + range.0, base + range.1));
            reserve(&mut reserved, payload.range)?;
            if footers.insert(id, payload).is_some() {
                return Err("duplicate container footer identifier".into());
            }
        }
        let blockmap = footers
            .get(&blockmap_id)
            .ok_or("blockmap footer reference invalid")?
            .clone();
        if blockmap.key != 0xffff {
            return Err("encrypted blockmap unsupported".into());
        }
        if blockmap.expanded > MAX_BLOCKMAP {
            return Err("blockmap exceeds size limit".into());
        }
        let mut result = Self {
            bundle,
            name,
            publisher,
            keys: selected_keys,
            footers,
            files: Vec::new(),
            footprints: Vec::new(),
            reserved,
        };
        let blockmap_output = Output {
            name: FOOTPRINTS[0].into(),
            payload: blockmap,
            hash: Some(blockmap_hash),
            blocks: Vec::new(),
        };
        // Verify the original metadata digest and exact decoded length before
        // parsing it, without holding the expanded XML in memory.
        let mut blockmap_file = tempfile::tempfile()?;
        result.emit(file, &blockmap_output, &mut blockmap_file, control)?;
        blockmap_file.rewind()?;

        let mut file_ids = BTreeSet::new();
        let mut total = 0u64;
        walk_blockmap(BufReader::new(blockmap_file), control, |path, attrs| {
            match path.as_str() {
                "BlockMap" => {
                    if attr(&attrs, "HashMethod")? != HASH_ALGORITHM {
                        return Err("unsupported blockmap hash algorithm".into());
                    }
                }
                "BlockMap/File" => {
                    if result.files.len() as u64 >= MAX_FILES {
                        return Err("blockmap file count exceeds limit".into());
                    }
                    let id = u64::from_str_radix(attr(&attrs, "Id")?, 16)?;
                    if id == blockmap_id || !file_ids.insert(id) {
                        return Err("invalid blockmap file identifier".into());
                    }
                    let payload = result
                        .footers
                        .get(&id)
                        .ok_or("file footer reference missing")?
                        .clone();
                    let size: u64 = attr(&attrs, "Size")?.parse()?;
                    if size != payload.expanded {
                        return Err("blockmap plaintext size mismatch".into());
                    }
                    let encrypted = match attr(&attrs, "Encrypted")? {
                        "true" => true,
                        "false" => false,
                        _ => return Err("invalid blockmap protection".into()),
                    };
                    if encrypted != (payload.key != 0xffff && !bundle) {
                        return Err("blockmap protection mismatch".into());
                    }
                    total = total.checked_add(size).ok_or("expanded output overflow")?;
                    if total > MAX_TOTAL {
                        return Err("expanded output limit exceeded".into());
                    }
                    result.files.push(Output {
                        name: attr(&attrs, "Name")?.into(),
                        payload,
                        hash: None,
                        blocks: Vec::new(),
                    });
                }
                "BlockMap/File/FileHash" => {
                    let output = result.files.last_mut().ok_or("file hash without file")?;
                    if output
                        .hash
                        .replace(hash_value(attr(&attrs, "Hash")?)?)
                        .is_some()
                    {
                        return Err("duplicate file integrity hash".into());
                    }
                }
                "BlockMap/File/Block" => {
                    let output = result.files.last_mut().ok_or("block hash without file")?;
                    let raw = if output.payload.key != 0xffff && !bundle {
                        output.payload.expanded.div_ceil(512) * 512
                    } else {
                        output.payload.expanded
                    };
                    if output.blocks.len() as u64 >= raw.div_ceil(65536) {
                        return Err("original block integrity evidence excessive".into());
                    }
                    output.blocks.push(hash_value(attr(&attrs, "Hash")?)?);
                }
                _ => return Err("unsupported blockmap element".into()),
            }
            Ok(())
        })?;
        // Zero-length files may omit FileHash. Their only valid plaintext is
        // empty; emit still verifies exact stream length and this known digest.
        for output in &mut result.files {
            if output.hash.is_none() && output.payload.expanded == 0 {
                output.hash = Some(Sha256::digest([]).into());
            }
        }
        if result.files.is_empty() || result.files.iter().any(|f| f.hash.is_none()) {
            return Err("plaintext integrity evidence missing".into());
        }
        for output in &result.files {
            let raw = if output.payload.key != 0xffff && !bundle {
                output.payload.expanded.div_ceil(512) * 512
            } else {
                output.payload.expanded
            };
            if output.blocks.len() as u64 != raw.div_ceil(65536) {
                return Err("original block integrity evidence missing or excessive".into());
            }
        }
        if !bundle && result.footers.len() != result.files.len() + 1 {
            return Err("unreferenced application footer".into());
        }
        validate_names(result.files.iter().map(|f| f.name.as_str()), true)?;
        if !bundle
            && !result
                .files
                .iter()
                .any(|f| safe_name(&f.name).is_ok_and(|p| p == Path::new("AppxManifest.xml")))
        {
            return Err("original application manifest missing".into());
        }
        if result.files.iter().any(|f| {
            safe_name(&f.name).is_ok_and(|p| p == Path::new("AppxManifest.xml"))
                && f.payload.expanded > 1024 * 1024
        }) {
            return Err("application manifest exceeds size limit".into());
        }
        result.footprints.push(blockmap_output);
        for (name, descriptor) in [(FOOTPRINTS[1], signature), (FOOTPRINTS[2], integrity)] {
            if descriptor.offset == 0 && descriptor.stored == 0 && descriptor.expanded == 0 {
                continue;
            }
            if descriptor.offset == 0
                || descriptor.stored == 0
                || descriptor.expanded == 0
                || descriptor.expanded > MAX_METADATA
            {
                return Err("invalid footprint descriptor".into());
            }
            let size = descriptor.stored_size(false)?;
            let mut candidates = Vec::new();
            if let Ok(relative) = span(descriptor.offset, size, len) {
                let absolute = (base + relative.0, base + relative.1);
                if !overlaps(&result.reserved, absolute) {
                    candidates.push(absolute);
                }
            }
            if base != 0 {
                if let Some(parent) = enclosing.as_ref() {
                    if let Ok(absolute) = span(descriptor.offset, size, file.metadata()?.len()) {
                        if !overlaps(parent, absolute)
                            && !candidates.contains(&absolute)
                        {
                            candidates.push(absolute);
                        }
                    }
                }
            }
            if candidates.len() != 1 {
                return Err("ambiguous or overlapping footprint address".into());
            }
            let payload = descriptor.bind(candidates[0]);
            if payload.range.0 >= base && payload.range.1 <= base + len {
                reserve(&mut result.reserved, payload.range)?;
            } else {
                reserve(
                    enclosing
                        .as_mut()
                        .ok_or("external footprint without enclosing container")?,
                    payload.range,
                )?;
            }
            result.footprints.push(Output {
                name: name.into(),
                payload,
                hash: None,
                blocks: Vec::new(),
            });
        }
        Ok(result)
    }

    fn read_metadata(
        &self,
        file: &File,
        output: &Output,
        control: &Cancellation,
    ) -> Result<Vec<u8>> {
        if output.payload.expanded > MAX_METADATA {
            return Err("container metadata exceeds limit".into());
        }
        let mut bytes = Vec::new();
        self.emit(file, output, &mut bytes, control)?;
        Ok(bytes)
    }

    /// Decode complete sectors into a fixed buffer, retaining only logical bytes.
    /// Hash ciphertext blocks before decrypting; hash every emitted plaintext byte.
    fn emit(
        &self,
        file: &File,
        output: &Output,
        writer: &mut impl Write,
        control: &Cancellation,
    ) -> Result<String> {
        let p = &output.payload;
        let encrypted = p.key != 0xffff && !self.bundle;
        let input = BufReader::new(Window::new(
            file,
            p.range.0,
            p.range.1 - p.range.0,
            control,
        )?);
        let mut source = if p.compression == 1 {
            Source::Deflated(flate2::bufread::DeflateDecoder::new(input))
        } else {
            Source::Stored(input)
        };
        let raw_length = if encrypted {
            p.expanded.checked_add(511).ok_or("sector size overflow")? / 512 * 512
        } else {
            p.expanded
        };
        let cipher = if encrypted {
            Some(create_cipher(
                self.keys
                    .get(p.key as usize)
                    .ok_or("exact content key missing")?,
            ))
        } else {
            None
        };
        let tweak = get_tweak_for_file(&self.name, &self.publisher, &output.name);
        let mut buffer = [0u8; 65536];
        let mut pos = 0;
        let mut hash = Sha256::new();
        let mut block = 0;
        while pos < raw_length {
            control.check()?;
            let count = (raw_length - pos).min(buffer.len() as u64) as usize;
            source.read_exact(&mut buffer[..count])?;
            if !output.blocks.is_empty()
                && output
                    .blocks
                    .get(block)
                    .is_none_or(|expected| Sha256::digest(&buffer[..count]).as_slice() != expected)
            {
                return Err("original block hash mismatch".into());
            }
            if let Some(cipher) = &cipher {
                for (index, sector) in buffer[..count].chunks_exact_mut(512).enumerate() {
                    cipher.0.decrypt_sector(
                        sector,
                        (tweak + u128::from(pos / 512) + index as u128).to_le_bytes(),
                    );
                }
            }
            let plain_count = (p.expanded.saturating_sub(pos)).min(count as u64) as usize;
            control.check()?;
            writer.write_all(&buffer[..plain_count])?;
            hash.update(&buffer[..plain_count]);
            control.advance(plain_count as u64);
            pos += count as u64;
            block += 1;
        }
        let mut excess = [0];
        if source.read(&mut excess)? != 0 {
            return Err("expanded payload exceeds declared length".into());
        }
        if !source.complete(p.range.1 - p.range.0) {
            return Err("compressed payload truncated or trailing bytes".into());
        }
        if !output.blocks.is_empty() && block != output.blocks.len() {
            return Err("original block count mismatch".into());
        }
        control.check()?;
        let digest = hash.finalize();
        if output
            .hash
            .is_some_and(|expected| digest.as_slice() != expected)
        {
            return Err("plaintext integrity hash mismatch".into());
        }
        writer.flush()?;
        control.check()?;
        Ok(format!("{digest:x}"))
    }

    fn expanded_size(&self) -> Result<u64> {
        let mut total = 0u64;
        for f in self.files.iter().chain(&self.footprints) {
            total = total
                .checked_add(f.payload.expanded)
                .ok_or("container expanded size overflow")?;
            if total > MAX_TOTAL {
                return Err("container expanded output limit exceeded".into());
            }
        }
        Ok(total)
    }
    fn prepare(
        &self,
        file: &File,
        destination: &Path,
        control: &Cancellation,
    ) -> Result<Vec<PreparedFile>> {
        if self.bundle {
            return Err("expected application package".into());
        }
        control.stage("decrypting", Some(self.expanded_size()?));
        let mut files = Vec::new();
        prepare_owned(destination, control, |root| {
            for output in self.files.iter().chain(&self.footprints) {
                control.check()?;
                let path = root.join(safe_name(&output.name)?);
                fs::create_dir_all(path.parent().ok_or("output parent missing")?)?;
                let mut writer = File::options().write(true).create_new(true).open(path)?;
                let sha256 = self.emit(file, output, &mut writer, control)?;
                if writer.metadata()?.len() != output.payload.expanded {
                    return Err("plaintext size mismatch".into());
                }
                files.push(PreparedFile {
                    path: safe_name(&output.name)?,
                    size: output.payload.expanded,
                    sha256,
                });
            }
            Ok(())
        })?;
        Ok(files)
    }
}
enum Source {
    Stored(BufReader<Window>),
    Deflated(flate2::bufread::DeflateDecoder<BufReader<Window>>),
}
impl Read for Source {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Stored(r) => r.read(bytes),
            Self::Deflated(r) => r.read(bytes),
        }
    }
}
impl Source {
    fn complete(&self, stored: u64) -> bool {
        match self {
            Self::Stored(r) => r.get_ref().pos == stored && r.buffer().is_empty(),
            Self::Deflated(r) => r.total_in() == stored,
        }
    }
}
fn prepare_owned(
    destination: &Path,
    control: &Cancellation,
    prepare: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    if destination.symlink_metadata().is_ok() {
        return Err("destination exists".into());
    }
    let parent = destination.parent().ok_or("destination parent missing")?;
    // Canonical parent is supplied by the preparation owner. New private staging
    // has no attacker-controlled ancestors or symlinks beneath it.
    let stage = tempfile::Builder::new()
        .prefix(".encrypted-layout-")
        .tempdir_in(parent)?;
    prepare(stage.path())?;
    control.check()?;
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        stage.path(),
        rustix::fs::CWD,
        destination,
        rustix::fs::RenameFlags::NOREPLACE,
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "encrypted_container_tests.rs"]
mod tests;

/// Stream bounded XML events instead of allocating one object per block. Real
/// packages can contain hundreds of thousands of block hashes but few files.
fn walk_blockmap(
    input: impl BufRead,
    control: &Cancellation,
    visit: impl FnMut(String, BTreeMap<String, String>) -> Result<()>,
) -> Result<()> {
    walk_xml(input, "BlockMap", 3, MAX_BLOCKMAP_EVENTS, control, visit)
}
fn walk_xml(
    input: impl BufRead,
    root: &str,
    max_depth: usize,
    max_events: usize,
    control: &Cancellation,
    mut visit: impl FnMut(String, BTreeMap<String, String>) -> Result<()>,
) -> Result<()> {
    use quick_xml::{Reader, events::Event};
    let mut reader = Reader::from_reader(input);
    reader.config_mut().expand_empty_elements = true;
    let mut stack = Vec::new();
    let mut roots = 0;
    let mut events = 0;
    let mut buffer = Vec::new();
    loop {
        control.check()?;
        events += 1;
        if events > max_events {
            return Err("container XML event limit exceeded".into());
        }
        buffer.clear();
        match reader.read_event_into(&mut buffer)? {
            Event::Start(element) => {
                let local = element.local_name();
                let name = local.as_ref();
                if name.len() > 128 {
                    return Err("XML element name exceeds limit".into());
                }
                if stack.is_empty() {
                    roots += 1;
                    if name != root {
                        return Err("unexpected container XML root".into());
                    }
                }
                if stack.len() >= max_depth {
                    return Err("container XML nesting exceeds limit".into());
                }
                stack.push(name.to_owned());
                let mut attrs = BTreeMap::new();
                for attribute in element.attributes() {
                    let attribute = attribute?;
                    if attrs.len() >= 64
                        || attribute.key.as_ref().len() > 128
                        || attribute.value.as_ref().len() > 4096
                    {
                        return Err("container XML attribute exceeds limit".into());
                    }
                    let key = attribute.key.as_ref().to_owned();
                    let value = attribute
                        .normalized_value(quick_xml::XmlVersion::Implicit1_0)?
                        .into_owned();
                    if attrs.insert(key, value).is_some() {
                        return Err("duplicate blockmap attribute".into());
                    }
                }
                visit(stack.join("/"), attrs)?;
            }
            Event::End(_) => {
                stack.pop().ok_or("malformed blockmap")?;
            }
            Event::DocType(_) | Event::GeneralRef(_) => {
                return Err("blockmap entities unsupported".into());
            }
            Event::Text(text) if !text.as_ref().trim_ascii().is_empty() => {
                return Err("unexpected blockmap text".into());
            }
            Event::CData(_) => return Err("unexpected blockmap CDATA".into()),
            Event::Eof => break,
            _ => (),
        }
    }
    if roots != 1 || !stack.is_empty() {
        return Err("malformed blockmap root".into());
    }
    Ok(())
}

/// Prepare an original standalone EXPH through the same bounded block/hash reader
/// used for encrypted bundle members. Return its header family for delivery binding
/// and the installation inventory hashes collected while writing the layout.
pub(crate) fn prepare_application(
    input: &Path, destination: &Path, keys: &KeyCollection, control: &Cancellation,
) -> Result<(String, String, Vec<PreparedFile>)> {
    let file = File::open(input)?;
    let package = Encrypted::open(&file, 0, file.metadata()?.len(), None, keys, control)?;
    let files = package.prepare(&file, destination, control)?;
    Ok((package.name, package.publisher, files))
}

pub(crate) struct Member {
    pub name: String,
    pub typ: String,
    pub architecture: String,
    range: Span,
}
/// The caller selects members using original manifest declarations. This layer
/// binds them to disjoint stored ranges and detects each selected format by bytes.
pub(crate) struct Bundle {
    file: File,
    outer: Encrypted,
    keys: KeyCollection,
    prepared_expanded: u64,
    pub manifest: Vec<u8>,
    pub identity: BTreeMap<String, String>,
    pub members: Vec<Member>,
}
impl Bundle {
    pub(crate) fn open(path: &Path, keys: &KeyCollection, control: &Cancellation) -> Result<Self> {
        let file = File::open(path)?;
        let outer = Encrypted::open(&file, 0, file.metadata()?.len(), None, keys, control)?;
        if !outer.bundle {
            return Err("expected encrypted package bundle".into());
        }
        let manifests: Vec<_> = outer
            .files
            .iter()
            .filter(|f| {
                safe_name(&f.name)
                    .is_ok_and(|p| p == Path::new("AppxMetadata/AppxBundleManifest.xml"))
            })
            .collect();
        if manifests.len() != 1 {
            return Err("bundle manifest missing or ambiguous".into());
        }
        let manifest = outer.read_metadata(&file, manifests[0], control)?;
        let mut stored_ranges = BTreeMap::new();
        for footer in outer.footers.values() {
            control.check()?;
            if footer.compression == 0 && footer.expanded == footer.range.1 - footer.range.0 {
                *stored_ranges.entry(footer.range).or_insert(0usize) += 1;
            }
        }
        let metadata_ranges: BTreeSet<_> = outer.files.iter().chain(&outer.footprints)
            .map(|entry| entry.payload.range)
            .filter(|(start, end)| start != end)
            .collect();
        let mut members = Vec::new();
        let mut member_ranges = BTreeSet::new();
        let mut identity = None;
        walk_xml(&manifest[..], "Bundle", 32, 100_000, control, |path, attrs| {
            if path == "Bundle/Identity" {
                if identity.replace(attrs).is_some() {
                    return Err("ambiguous bundle identity".into());
                }
                return Ok(());
            }
            if path != "Bundle/Packages/Package" {
                return Ok(());
            }
            if members.len() as u64 >= MAX_FILES {
                return Err("bundle member count exceeds limit".into());
            }
            let offset: u64 = attr(&attrs, "Offset")?.parse()?;
            let length: u64 = attr(&attrs, "Size")?.parse()?;
            let range = span(offset, length, file.metadata()?.len())?;
            if stored_ranges.get(&range) != Some(&1)
                || !member_ranges.insert(range)
                || overlaps(&metadata_ranges, range)
            {
                return Err("bundle member does not match a unique original stored range".into());
            }
            let typ = attr(&attrs, "Type")?;
            // Bundle resource declarations default to neutral when Architecture
            // is absent. Application packages still require explicit evidence.
            let architecture = if typ == "resource" {
                attrs.get("Architecture").map(String::as_str).unwrap_or("neutral")
            } else {
                attr(&attrs, "Architecture")?
            };
            members.push(Member {
                name: attr(&attrs, "FileName")?.into(),
                typ: typ.into(),
                architecture: architecture.into(),
                range,
            });
            Ok(())
        })?;
        let identity = identity.ok_or("bundle identity missing")?;
        if members.is_empty() {
            return Err("bundle members missing".into());
        }
        validate_names(members.iter().map(|m| m.name.as_str()), true)?;
        if outer.footers.len() != outer.files.len() + members.len() + 1 {
            return Err("unreferenced bundle footer".into());
        }
        Ok(Self {
            file,
            outer,
            keys: KeyCollection::new(&keys.keys),
            prepared_expanded: 0,
            manifest,
            identity,
            members,
        })
    }
    pub(crate) fn member_sha256(&self, index: usize, control: &Cancellation) -> Result<String> {
        let member = self.members.get(index).ok_or("bundle member index invalid")?;
        let mut input = Window::new(
            &self.file,
            member.range.0,
            member.range.1 - member.range.0,
            control,
        )?;
        let mut digest = Sha256::new();
        let mut buffer = [0; 256 * 1024];
        loop {
            let count = input.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            digest.update(&buffer[..count]);
        }
        Ok(format!("{:x}", digest.finalize()))
    }

    pub(crate) fn prepare_member(
        &mut self,
        index: usize,
        destination: &Path,
        control: &Cancellation,
    ) -> Result<Vec<PreparedFile>> {
        let member = self.members.get(index).ok_or("bundle member index invalid")?;
        let mut input = Window::new(
            &self.file,
            member.range.0,
            member.range.1 - member.range.0,
            control,
        )?;
        let mut magic = [0; 4];
        input.read_exact(&mut magic)?;
        match &magic {
            b"EXPH" => {
                // Reserve external footprints transactionally. A failed attempt
                // cannot poison retries or allow two selected members to alias.
                let mut reserved = self.outer.reserved.clone();
                let package = Encrypted::open(
                    &self.file,
                    member.range.0,
                    member.range.1 - member.range.0,
                    Some(&mut reserved),
                    &self.keys,
                    control,
                )?;
                let expanded = package.expanded_size()?;
                let combined = self
                    .prepared_expanded
                    .checked_add(expanded)
                    .ok_or("selected member expanded size overflow")?;
                if combined > MAX_TOTAL {
                    return Err("selected member expanded output limit exceeded".into());
                }
                let files = package.prepare(&self.file, destination, control)?;
                self.prepared_expanded = combined;
                self.outer.reserved = reserved;
                Ok(files)
            }
            b"PK\x03\x04" => {
                input.rewind()?;
                let (expanded, files) = prepare_plain(
                    input,
                    destination,
                    control,
                    MAX_TOTAL - self.prepared_expanded,
                )?;
                self.prepared_expanded += expanded;
                Ok(files)
            }
            _ => Err("unsupported selected member contents".into()),
        }
    }
}

/// Original plaintext ZIP members retain their original block map and footprint
/// bytes. CRC alone is not sufficient: verify each applicable SHA-256 block.
fn prepare_plain(
    mut input: Window,
    destination: &Path,
    control: &Cancellation,
    budget: u64,
) -> Result<(u64, Vec<PreparedFile>)> {
    validate_zip_directory(&mut input)?;
    input.rewind()?;
    let mut zip = zip::ZipArchive::new(input)?;
    if zip.len() as u64 > MAX_FILES {
        return Err("plaintext member file count exceeds limit".into());
    }
    let mut names = Vec::new();
    let mut total = 0u64;
    for i in 0..zip.len() {
        control.check()?;
        let f = zip.by_index(i)?;
        if f.encrypted()
            || f.is_dir()
            || f.unix_mode()
                .is_some_and(|m| m & 0o170000 != 0 && m & 0o170000 != 0o100000)
        {
            return Err("unsupported plaintext member entry".into());
        }
        total = total
            .checked_add(f.size())
            .ok_or("plaintext member size overflow")?;
        if total > budget || f.size() > MAX_FILE {
            return Err("plaintext member output exceeds limit".into());
        }
        names.push(f.name().to_owned());
    }
    validate_names(names.iter().map(String::as_str), false)?;
    let index = names
        .iter()
        .position(|n| n == FOOTPRINTS[0])
        .ok_or("original plaintext blockmap missing")?;
    let blockmap = zip.by_index(index)?;
    if blockmap.size() > MAX_BLOCKMAP {
        return Err("plaintext blockmap exceeds limit".into());
    }
    let mut blockmap = BufReader::new(blockmap.take(MAX_BLOCKMAP + 1));
    let mut files: Vec<(String, u64, Vec<[u8; 32]>)> = Vec::new();
    let mut file_hashes = BTreeMap::new();
    walk_blockmap(&mut blockmap, control, |path, attrs| {
        match path.as_str() {
            "BlockMap" => {
                if attr(&attrs, "HashMethod")? != HASH_ALGORITHM {
                    return Err("unsupported plaintext block hash algorithm".into());
                }
            }
            "BlockMap/File" => {
                if files.len() as u64 >= MAX_FILES {
                    return Err("plaintext blockmap file count exceeds limit".into());
                }
                files.push((
                    attr(&attrs, "Name")?.into(),
                    attr(&attrs, "Size")?.parse()?,
                    Vec::new(),
                ));
            }
            "BlockMap/File/Block" => files
                .last_mut()
                .ok_or("block without file")?
                .2
                .push(hash_value(attr(&attrs, "Hash")?)?),
            "BlockMap/File/FileHash" => {
                let name = &files.last().ok_or("hash without file")?.0;
                if file_hashes
                    .insert(name.clone(), hash_value(attr(&attrs, "Hash")?)?)
                    .is_some()
                {
                    return Err("duplicate plaintext file hash".into());
                }
            }
            _ => return Err("unsupported plaintext blockmap element".into()),
        }
        Ok(())
    })?;
    if blockmap.get_ref().limit() == 0 {
        return Err("plaintext blockmap exceeds limit".into());
    }
    drop(blockmap);
    validate_names(files.iter().map(|f| f.0.as_str()), true)?;
    let mapped: BTreeSet<_> = files
        .iter()
        .map(|f| safe_name(&f.0))
        .collect::<Result<_>>()?;
    if !mapped.contains(Path::new("AppxManifest.xml"))
        || names
            .iter()
            .any(|n| !FOOTPRINTS.contains(&n.as_str()) && !mapped.contains(Path::new(n)))
    {
        return Err("plaintext member integrity coverage incomplete".into());
    }
    for (name, size, blocks) in &files {
        control.check()?;
        if *size > MAX_FILE || blocks.len() as u64 != size.div_ceil(65536) {
            return Err("plaintext integrity block count mismatch".into());
        }
        let normalized = safe_name(name)?;
        let i = names
            .iter()
            .position(|n| Path::new(n) == normalized)
            .ok_or("plaintext blockmap file missing")?;
        let mut entry = zip.by_index(i)?;
        if entry.size() != *size {
            return Err("plaintext blockmap size mismatch".into());
        }
        let mut hash = Sha256::new();
        let mut remaining = *size;
        let mut buffer = [0; 65536];
        for expected in blocks {
            control.check()?;
            let count = remaining.min(buffer.len() as u64) as usize;
            entry.read_exact(&mut buffer[..count])?;
            if Sha256::digest(&buffer[..count]).as_slice() != expected {
                return Err("plaintext original block hash mismatch".into());
            }
            hash.update(&buffer[..count]);
            remaining -= count as u64;
        }
        let mut excess = [0];
        if entry.read(&mut excess)? != 0
            || file_hashes
                .get(name)
                .is_some_and(|h| hash.finalize().as_slice() != h)
        {
            return Err("plaintext original file hash mismatch".into());
        }
    }
    let mut prepared = Vec::new();
    prepare_owned(destination, control, |root| {
        for (i, name) in names.iter().enumerate() {
            control.check()?;
            let mut entry = zip.by_index(i)?;
            let path = root.join(safe_name(name)?);
            fs::create_dir_all(path.parent().ok_or("plaintext member parent missing")?)?;
            let mut output = File::options().write(true).create_new(true).open(path)?;
            let length = entry.size();
            let mut writer = HashingWriter {
                inner: &mut output,
                hash: Sha256::new(),
            };
            if control.copy(&mut (&mut entry).take(length + 1), &mut writer)? != length {
                return Err("plaintext member length mismatch".into());
            }
            writer.flush()?;
            prepared.push(PreparedFile {
                path: safe_name(name)?,
                size: length,
                sha256: format!("{:x}", writer.hash.finalize()),
            });
        }
        Ok(())
    })?;
    Ok((total, prepared))
}

/// Hash only bytes accepted by the destination, including short writes.
struct HashingWriter<W> {
    inner: W,
    hash: Sha256,
}
impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = self.inner.write(bytes)?;
        self.hash.update(&bytes[..count]);
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Bound ZIP32 metadata and every local record before the ZIP library allocates
/// directory entries. ZIP64, split archives and data descriptors are explicitly
/// unsupported here; the ordinary APPX adapter retains its existing contracts.
fn validate_zip_directory(input: &mut Window) -> Result<()> {
    let tail_len = input.len.min(65557);
    input.seek(SeekFrom::End(-(tail_len as i64)))?;
    let mut tail = vec![0; tail_len as usize];
    input.read_exact(&mut tail)?;
    let end = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&i| {
            &tail[i..i + 4] == b"PK\x05\x06"
                && i + 22 + u16::from_le_bytes([tail[i + 20], tail[i + 21]]) as usize == tail.len()
        })
        .ok_or("plaintext ZIP end record missing")?;
    let mut f = Fields(&tail[end + 4..]);
    let disk = f.u16()?;
    let directory_disk = f.u16()?;
    let disk_count = f.u16()?;
    let count = f.u16()?;
    let length = u64::from(f.u32()?);
    let offset = u64::from(f.u32()?);
    if disk != 0
        || directory_disk != 0
        || disk_count != count
        || count == 0xffff
        || length == u32::MAX as u64
        || offset == u32::MAX as u64
    {
        return Err("unsupported ZIP64 or multipart plaintext member".into());
    }
    if count as u64 > MAX_FILES
        || length > MAX_METADATA
        || offset.checked_add(length) != Some(input.len - tail_len + end as u64)
    {
        return Err("plaintext ZIP directory bounds invalid".into());
    }
    let mut ranges = BTreeSet::from([span(offset, input.len - offset, input.len)?]);
    input.seek(SeekFrom::Start(offset))?;
    let mut directory = vec![0; length as usize];
    input.read_exact(&mut directory)?;
    let mut fields = Fields(&directory);
    let mut total = 0u64;
    for _ in 0..count {
        input.control.check()?;
        if fields.bytes(4)? != b"PK\x01\x02" {
            return Err("plaintext ZIP directory record invalid".into());
        }
        fields.bytes(4)?; // creator/extractor versions
        let flags = fields.u16()?;
        let method = fields.u16()?;
        fields.bytes(8)?; // timestamp, CRC (the ZIP reader checks the latter)
        let stored = u64::from(fields.u32()?);
        let expanded = u64::from(fields.u32()?);
        let name_length = fields.u16()? as usize;
        let extra_length = fields.u16()? as usize;
        let comment_length = fields.u16()? as usize;
        let disk = fields.u16()?;
        fields.bytes(6)?; // internal/external attributes, checked again by ZIP
        let local = u64::from(fields.u32()?);
        if flags & !0x806 != 0
            || ![0, 8].contains(&method)
            || disk != 0
            || stored == u32::MAX as u64
            || expanded == u32::MAX as u64
            || local == u32::MAX as u64
        {
            return Err("unsupported plaintext ZIP protection, compression or descriptor".into());
        }
        if name_length == 0 || name_length > 4096 || expanded > MAX_FILE || stored > MAX_FILE {
            return Err("plaintext ZIP record bounds invalid".into());
        }
        if method == 0 && stored != expanded {
            return Err("plaintext ZIP stored size mismatch".into());
        }
        total = total
            .checked_add(expanded)
            .ok_or("plaintext ZIP expanded size overflow")?;
        if total > MAX_TOTAL {
            return Err("plaintext ZIP expanded limit exceeded".into());
        }
        let name = fields.bytes(name_length)?;
        validate_zip_extras(fields.bytes(extra_length)?)?;
        fields.bytes(comment_length)?;
        input.seek(SeekFrom::Start(local))?;
        let mut header = [0; 30];
        input.read_exact(&mut header)?;
        let mut h = Fields(&header);
        if h.bytes(4)? != b"PK\x03\x04" {
            return Err("plaintext ZIP local record invalid".into());
        }
        h.bytes(2)?;
        if h.u16()? != flags || h.u16()? != method {
            return Err("plaintext ZIP local protection mismatch".into());
        }
        h.bytes(8)?;
        if u64::from(h.u32()?) != stored || u64::from(h.u32()?) != expanded {
            return Err("plaintext ZIP local size mismatch".into());
        }
        let local_name = h.u16()? as usize;
        let local_extra = h.u16()? as u64;
        if local_name != name_length {
            return Err("plaintext ZIP local name length mismatch".into());
        }
        let mut local_bytes = vec![0; local_name];
        input.read_exact(&mut local_bytes)?;
        if local_bytes != name {
            return Err("plaintext ZIP local name mismatch".into());
        }
        let mut extra = vec![0; local_extra as usize];
        input.read_exact(&mut extra)?;
        validate_zip_extras(&extra)?;
        reserve(
            &mut ranges,
            span(local, 30 + local_name as u64 + local_extra + stored, offset)?,
        )?;
    }
    if !fields.0.is_empty() {
        return Err("plaintext ZIP directory count mismatch".into());
    }
    Ok(())
}

// Only non-semantic padding is supported. Reject metadata which a downstream
// reader could use to reinterpret preflighted sizes, names, offsets or codecs.
fn validate_zip_extras(bytes: &[u8]) -> Result<()> {
    let mut fields = Fields(bytes);
    let mut count = 0;
    while !fields.0.is_empty() {
        count += 1;
        if count > 64 {
            return Err("plaintext ZIP extra field count exceeds limit".into());
        }
        let kind = fields.u16()?;
        let len = fields.u16()? as usize;
        if kind != 0xa220 {
            return Err("unsupported plaintext ZIP extra field".into());
        }
        fields.bytes(len)?;
    }
    Ok(())
}
