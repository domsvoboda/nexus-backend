//! Narrow reader for the shipping config in a legacy Unreal Engine PAK.
//!
//! This is not a general PAK extractor. The caller supplies a package-verified
//! reader; the archive's own SHA-1 fields check structure, not provenance.

use std::io::{self, Cursor, Read, Seek, SeekFrom};

use flate2::bufread::ZlibDecoder;
use sha1::{Digest, Sha1};

const FOOTER: u64 = 221; // GUID, encryption flag, v11 marker/index and five codecs.
const INDEX_LIMIT: u64 = 8 * 1024 * 1024;
const ENTRY_LIMIT: u64 = 256 * 1024;
const MAX_INDEX_ENTRIES: u32 = 200_000;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid WinGDK PAK metadata")
}

fn bytes<const N: usize>(r: &mut impl Read) -> io::Result<[u8; N]> {
    let mut b = [0; N];
    r.read_exact(&mut b)?;
    Ok(b)
}

fn u32(r: &mut impl Read) -> io::Result<u32> {
    Ok(u32::from_le_bytes(bytes(r)?))
}

fn u64(r: &mut impl Read) -> io::Result<u64> {
    Ok(u64::from_le_bytes(bytes(r)?))
}

fn bounded_end(offset: u64, length: u64, limit: u64, cap: u64) -> io::Result<u64> {
    offset
        .checked_add(length)
        .filter(|end| *end <= limit && length <= cap)
        .ok_or_else(invalid)
}

fn read_range(
    r: &mut (impl Read + Seek),
    offset: u64,
    length: u64,
    limit: u64,
    cap: u64,
) -> io::Result<Vec<u8>> {
    bounded_end(offset, length, limit, cap)?;
    r.seek(SeekFrom::Start(offset))?;
    let mut data = vec![0; usize::try_from(length).map_err(|_| invalid())?];
    r.read_exact(&mut data)?;
    Ok(data)
}

fn fstring(r: &mut impl Read) -> io::Result<String> {
    let count = i32::from_le_bytes(bytes(r)?);
    if count == 0 {
        return Ok(String::new());
    }
    let n = usize::try_from(count.unsigned_abs()).map_err(|_| invalid())?;
    if n > 4096 {
        return Err(invalid());
    }
    if count < 0 {
        let mut units: Vec<u16> = (0..n)
            .map(|_| bytes(r).map(u16::from_le_bytes))
            .collect::<io::Result<_>>()?;
        if units.pop() != Some(0) || units.contains(&0) {
            return Err(invalid());
        }
        String::from_utf16(&units).map_err(|_| invalid())
    } else {
        let mut raw = vec![0; n];
        r.read_exact(&mut raw)?;
        if raw.pop() != Some(0) || raw.contains(&0) {
            return Err(invalid());
        }
        String::from_utf8(raw).map_err(|_| invalid())
    }
}

fn index(
    r: &mut (impl Read + Seek),
    offset: u64,
    length: u64,
    expected: &[u8; 20],
    limit: u64,
) -> io::Result<Vec<u8>> {
    let data = read_range(r, offset, length, limit, INDEX_LIMIT)?;
    if Sha1::digest(&data)[..] != expected[..] {
        return Err(invalid());
    }
    Ok(data)
}

fn config_text(data: Vec<u8>) -> io::Result<String> {
    if let Some(utf16) = data.strip_prefix(&[0xff, 0xfe]) {
        if utf16.len() % 2 != 0 {
            return Err(invalid());
        }
        let units: Vec<_> = utf16
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect();
        return String::from_utf16(&units).map_err(|_| invalid());
    }
    let data = data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&data);
    std::str::from_utf8(data)
        .map(str::to_owned)
        .map_err(|_| invalid())
}

fn payload(
    r: &mut (impl Read + Seek),
    offset: u64,
    limit: u64,
    codecs: &[u8; 160],
) -> io::Result<String> {
    bounded_end(offset, 53, limit, ENTRY_LIMIT)?;
    r.seek(SeekFrom::Start(offset))?;
    let _offset_in_archive_record = u64(r)?;
    let stored = u64(r)?;
    let size = u64(r)?;
    let codec = usize::try_from(u32(r)?).map_err(|_| invalid())?;
    let hash_target = bytes::<20>(r)?;
    if size == 0 || size > ENTRY_LIMIT || stored == 0 || stored > ENTRY_LIMIT {
        return Err(invalid());
    }
    let mut blocks = Vec::new();
    if codec != 0 {
        if codec > 5
            || codecs[(codec - 1) * 32..codec * 32]
                .split(|b| *b == 0)
                .next()
                != Some(b"Zlib")
        {
            return Err(invalid());
        }
        let count = u32(r)?;
        if count == 0 || count > 64 {
            return Err(invalid());
        }
        bounded_end(offset, 57 + 16 * u64::from(count), limit, ENTRY_LIMIT)?;
        for _ in 0..count {
            blocks.push((u64(r)?, u64(r)?));
        }
    }
    if bytes::<1>(r)? != [0] {
        return Err(invalid()); // encrypted or deleted
    }
    let _block_size = u32(r)?;
    let data_offset = r.stream_position()?;
    let raw = read_range(r, data_offset, stored, limit, ENTRY_LIMIT)?;
    let hash_raw = Sha1::digest(&raw);
    if codec == 0 {
        if stored != size || hash_raw[..] != hash_target[..] {
            return Err(invalid());
        }
        return config_text(raw);
    }
    let mut previous = data_offset.checked_sub(offset).ok_or_else(invalid)?;
    let start = previous;
    let mut plain = Vec::with_capacity(size as usize);
    for (lo, hi) in blocks {
        if lo != previous || hi <= lo || hi - start > stored {
            return Err(invalid());
        }
        let block = &raw[((lo - start) as usize)..((hi - start) as usize)];
        let mut decoder = ZlibDecoder::new(block);
        let cap = size.checked_sub(plain.len() as u64).ok_or_else(invalid)?;
        (&mut decoder).take(cap + 1).read_to_end(&mut plain)?;
        if plain.len() as u64 > size || decoder.total_in() != block.len() as u64 {
            return Err(invalid());
        }
        previous = hi;
    }
    if previous - start != stored
        || plain.len() as u64 != size
        || (hash_raw[..] != hash_target[..] && Sha1::digest(&plain)[..] != hash_target[..])
    {
        return Err(invalid());
    }
    config_text(plain)
}

pub(super) fn project_config(
    r: &mut (impl Read + Seek),
    size: u64,
    project: &str,
) -> io::Result<Option<String>> {
    if project.is_empty()
        || project.len() > 128
        || !project
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(invalid());
    }
    let footer_at = size.checked_sub(FOOTER).ok_or_else(invalid)?;
    r.seek(SeekFrom::Start(footer_at))?;
    let _encryption_guid = bytes::<16>(r)?;
    if bytes::<1>(r)? != [0] || u32(r)? != 0x5a6f12e1 || u32(r)? != 11 {
        return Err(invalid());
    }
    let start = u64(r)?;
    let length = u64(r)?;
    let checksum = bytes::<20>(r)?;
    let codecs = bytes::<160>(r)?;
    let header = index(r, start, length, &checksum, footer_at)?;
    let mut header = Cursor::new(header);
    let mount = fstring(&mut header)?;
    if mount != "../../../" {
        return Err(invalid());
    }
    let entries = u32(&mut header)?;
    if entries > MAX_INDEX_ENTRIES {
        return Err(invalid());
    }
    let _seed = u64(&mut header)?;
    match u32(&mut header)? {
        0 => (),
        1 => {
            let _ = bytes::<36>(&mut header)?;
        }
        _ => return Err(invalid()),
    }
    if u32(&mut header)? != 1 {
        return Err(invalid());
    }
    let dir = u64(&mut header)?;
    let dir_len = u64(&mut header)?;
    let dir_hash = bytes::<20>(&mut header)?;
    if dir < start.checked_add(length).ok_or_else(invalid)? {
        return Err(invalid());
    }
    let directory = index(r, dir, dir_len, &dir_hash, footer_at)?;
    let encoded = u64::from(u32(&mut header)?);
    let begin = header.position();
    let end = bounded_end(begin, encoded, header.get_ref().len() as u64, INDEX_LIMIT)?;
    let old = format!("{project}/Config/WinGDK/");
    let new = format!("{project}/Platforms/WinGDK/Config/");
    let mut directory = Cursor::new(directory);
    let folders = u32(&mut directory)?;
    if u64::from(folders) * 8 > dir_len {
        return Err(invalid());
    }
    let mut seen_entries = 0u32;
    let mut config = None;
    for _ in 0..folders {
        let folder = fstring(&mut directory)?;
        let folder = folder.strip_prefix('/').unwrap_or(&folder);
        let candidate = folder.eq_ignore_ascii_case(&old) || folder.eq_ignore_ascii_case(&new);
        let count = u32(&mut directory)?;
        seen_entries = seen_entries
            .checked_add(count)
            .filter(|n| *n <= entries)
            .ok_or_else(invalid)?;
        for _ in 0..count {
            let file = fstring(&mut directory)?;
            let entry = i32::from_le_bytes(bytes(&mut directory)?);
            if candidate && file.eq_ignore_ascii_case("WinGDKEngine.ini") {
                if entry < 0 || config.replace(entry as u64).is_some() {
                    return Err(invalid());
                }
            }
        }
    }
    if directory.position() != dir_len || seen_entries != entries {
        return Err(invalid());
    }
    let Some(entry) = config else {
        return Ok(None);
    };
    let pos = bounded_end(begin, entry, end, INDEX_LIMIT)?;
    let mut encoded = Cursor::new(&header.get_ref()[pos as usize..end as usize]);
    let flags = u32(&mut encoded)?;
    if flags & 0x3f == 0x3f {
        let _ = u32(&mut encoded)?;
    }
    let offset = if flags & 0x80000000 != 0 {
        u64::from(u32(&mut encoded)?)
    } else {
        u64(&mut encoded)?
    };
    payload(r, offset, start, &codecs).map(Some)
}

#[cfg(test)]
#[path = "pak_tests.rs"]
mod tests;
