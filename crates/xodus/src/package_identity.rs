//! Windows package identities used by MSA, independent of any game title.
use sha2::{Digest, Sha256};

/// DeriveAppContainerSidFromAppContainerName: SHA-256 of lowercase UTF-16LE,
/// interpreted as seven little-endian subauthorities after S-1-15-2.
pub fn package_client(family: &str) -> Option<String> {
    let (name, publisher) = family.rsplit_once('_')?;
    if name.is_empty()
        || family.len() > 256
        || publisher.len() != 13
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        || !publisher
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return None;
    }
    let bytes: Vec<u8> = family
        .to_ascii_lowercase()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let digest = Sha256::digest(bytes);
    let mut sid = String::from("S-1-15-2");
    for chunk in digest[..28].chunks_exact(4) {
        sid.push_str(&format!("-{}", u32::from_le_bytes(chunk.try_into().ok()?)));
    }
    Some(sid)
}
