use super::*;
use flate2::{Compression, write::ZlibEncoder};
use std::io::Write;

const CONFIG: &str = "[/Script/WinGDKPlatformEditor.WinGDKTargetSettings]\n+CustomChunkMapping=(Pattern=\"Project\\Content\\Paks\\pakchunk36-WinGDK.*\", ChunkId=0)\n";

fn s(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&((value.len() + 1) as u32).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
    out.push(0);
}

fn fixture(folders: &[&str], data: &[u8], compress: bool, declared_size: Option<u64>) -> Vec<u8> {
    let mut out = vec![];
    let mut stored = data.to_vec();
    if compress {
        let mut encoder = ZlibEncoder::new(vec![], Compression::default());
        encoder.write_all(data).unwrap();
        stored = encoder.finish().unwrap();
    }
    let stored_len = stored.len() as u64;
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&stored_len.to_le_bytes());
    out.extend_from_slice(&declared_size.unwrap_or(data.len() as u64).to_le_bytes());
    out.extend_from_slice(&u32::from(compress).to_le_bytes());
    out.extend_from_slice(&Sha1::digest(&stored));
    if compress {
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&73u64.to_le_bytes());
        out.extend_from_slice(&(73 + stored_len).to_le_bytes());
    }
    out.extend_from_slice(&[0; 5]);
    out.extend_from_slice(&stored);
    let primary_at = out.len() as u64;

    let mut dir = (folders.len() as u32).to_le_bytes().to_vec();
    for folder in folders {
        s(&mut dir, folder);
        dir.extend_from_slice(&1u32.to_le_bytes());
        s(&mut dir, "WinGDKEngine.ini");
        dir.extend_from_slice(&0i32.to_le_bytes());
    }
    let mut index = vec![];
    s(&mut index, "../../../");
    index.extend_from_slice(&(folders.len() as u32).to_le_bytes());
    index.extend_from_slice(&0u64.to_le_bytes());
    index.extend_from_slice(&0u32.to_le_bytes()); // no path hash index
    index.extend_from_slice(&1u32.to_le_bytes()); // full directory index
    let primary_size = (index.len() + 36 + 4 + 8 + 4) as u64;
    index.extend_from_slice(&(primary_at + primary_size).to_le_bytes());
    index.extend_from_slice(&(dir.len() as u64).to_le_bytes());
    index.extend_from_slice(&Sha1::digest(&dir));
    index.extend_from_slice(&8u32.to_le_bytes());
    index.extend_from_slice(&0x80000000u32.to_le_bytes()); // 32-bit file offset
    index.extend_from_slice(&0u32.to_le_bytes());
    index.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&index);
    out.extend_from_slice(&dir);
    out.extend_from_slice(&[0; 17]);
    out.extend_from_slice(&0x5a6f12e1u32.to_le_bytes());
    out.extend_from_slice(&11u32.to_le_bytes());
    out.extend_from_slice(&primary_at.to_le_bytes());
    out.extend_from_slice(&primary_size.to_le_bytes());
    out.extend_from_slice(&Sha1::digest(index));
    let mut codecs = [0; 160];
    codecs[..4].copy_from_slice(b"Zlib");
    out.extend_from_slice(&codecs);
    out
}

fn read(data: &[u8]) -> io::Result<Option<String>> {
    project_config(&mut Cursor::new(data), data.len() as u64, "Project")
}

#[test]
fn reads_only_the_project_config_in_the_supported_archive() {
    let legacy = fixture(&["/Project/Config/WinGDK/"], CONFIG.as_bytes(), false, None);
    let platform = fixture(
        &["/Project/Platforms/WinGDK/Config/"],
        CONFIG.as_bytes(),
        true,
        None,
    );
    assert_eq!(read(&legacy).unwrap().as_deref(), Some(CONFIG));
    assert_eq!(read(&platform).unwrap().as_deref(), Some(CONFIG));
    let engine = fixture(
        &["/Engine/Platforms/WinGDK/Config/"],
        CONFIG.as_bytes(),
        true,
        None,
    );
    assert!(read(&engine).unwrap().is_none());
    let duplicate = fixture(
        &[
            "/Project/Config/WinGDK/",
            "/Project/Platforms/WinGDK/Config/",
        ],
        CONFIG.as_bytes(),
        false,
        None,
    );
    assert!(read(&duplicate).is_err());
}

#[test]
fn corrupt_or_unsupported_archives_fail_without_a_config() {
    let data = fixture(&["/Project/Config/WinGDK/"], CONFIG.as_bytes(), false, None);
    let footer = data.len() - FOOTER as usize;
    let primary = u64::from_le_bytes(data[footer + 25..footer + 33].try_into().unwrap()) as usize;
    for offset in [
        footer + 16,
        footer + 21,
        footer + 25,
        footer + 33,
        primary,
        footer - 1,
        53,
    ] {
        let mut bad = data.clone();
        bad[offset] ^= 1;
        assert!(read(&bad).is_err(), "changed offset {offset}");
    }
    assert!(read(&data[..data.len() - 1]).is_err());
    let oversize = fixture(
        &["/Project/Config/WinGDK/"],
        CONFIG.as_bytes(),
        true,
        Some(ENTRY_LIMIT + 1),
    );
    assert!(read(&oversize).is_err());
    let expands = fixture(
        &["/Project/Config/WinGDK/"],
        CONFIG.as_bytes(),
        true,
        Some(1),
    );
    assert!(read(&expands).is_err());
}
