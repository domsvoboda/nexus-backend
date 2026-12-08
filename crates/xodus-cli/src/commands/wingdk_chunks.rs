//! Host-produced numeric chunk hints for the private legacy WinGDK launch view.

mod mapping;
mod pak;
mod verified_reader;

use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use msixvc::layout::PAGE_SIZE;
use msixvc::xvd::{SegmentFile, XvdFile};
use verified_reader::VerifiedReader;

pub(super) const LAYOUT_ENV: &str = "NEXUS_WINGDK_CHUNK_LAYOUT";
const ALIAS_FILE: &str = ".nexus-wingdk-chunks.xml";
const LAYOUT_LIMIT: u64 = 8 * 1024 * 1024;

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "unverified WinGDK projection target",
    )
}

fn win_name(name: &str) -> String {
    name.trim_start_matches(['\\', '/'])
        .replace('\\', "/")
        .to_ascii_lowercase()
}

fn project(entry: &str) -> Option<&str> {
    let mut segments = entry.split(['\\', '/']);
    let name = segments.next()?;
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        || !segments.next()?.eq_ignore_ascii_case("Binaries")
        || !segments.next()?.eq_ignore_ascii_case("WinGDK")
    {
        return None;
    }
    let executable = segments.next()?;
    (segments.next().is_none() && executable.to_ascii_lowercase().ends_with(".exe")).then_some(name)
}

fn regular(root: &Path, name: &str) -> io::Result<File> {
    let resolved = super::run::resolve_package_file(root, name)?;
    let path = root.join(resolved);
    if path.canonicalize()? != path {
        return Err(invalid());
    }
    let input = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    if !input.metadata()?.is_file() {
        return Err(invalid());
    }
    Ok(input)
}

fn sidecar(aliases: BTreeMap<u32, Vec<mapping::Member>>) -> String {
    let mut output = format!("<Aliases xmlns=\"{}\">\n", mapping::NAMESPACE);
    for (id, members) in aliases {
        use std::fmt::Write as _;
        writeln!(output, "<Alias Id=\"{id}\">").unwrap();
        for member in members {
            // Paths come from the ASCII project name and the strict archive
            // grammar only. In particular no XML metacharacters are accepted.
            writeln!(
                output,
                "<Ref Group=\"{}\" Index=\"{}\" Path=\"{}\" Bytes=\"{}\"/>",
                member.group, member.ordinal, member.path, member.length
            )
            .unwrap();
        }
        output.push_str("</Alias>\n");
    }
    output.push_str("</Aliases>\n");
    output
}

pub(super) fn prepare(
    source: &Path,
    view: &Path,
    entry: &str,
    files: &HashMap<String, SegmentFile>,
    xvd: &XvdFile,
    key: [u8; 32],
) -> io::Result<Option<String>> {
    let (Some(project), Some(identity)) = (project(entry), xvd.installation_layout_id()) else {
        return Ok(None);
    };
    let directory = format!("{}/content/paks/", project.to_ascii_lowercase());
    let mut declared = BTreeMap::new();
    for (name, file) in files {
        let normalized = win_name(name);
        if normalized.starts_with(&directory) && declared.insert(normalized, (name, file)).is_some()
        {
            return Err(invalid());
        }
    }
    let Some(&(pak_name, pak_metadata)) = declared.get(&format!("{directory}pakchunk0-wingdk.pak"))
    else {
        return Ok(None);
    };
    if pak_metadata.keep_encrypted || xvd.installation_region(pak_metadata).is_none() {
        return Ok(None);
    }
    let file = regular(source, pak_name)?;
    if file.metadata()?.len() != pak_metadata.length {
        return Err(invalid());
    }
    let verifier = xvd.stored_page_verifier(pak_metadata, key);
    let mut reader = VerifiedReader::new(
        file,
        pak_metadata.length,
        |index, page: &[u8; PAGE_SIZE]| verifier.matches(index, page),
    );
    let Some(config) = pak::project_config(&mut reader, pak_metadata.length, project)? else {
        return Ok(None);
    };

    let layout = format!("layout_{identity}.xml");
    let source_xml = regular(source, &layout)?;
    let mut xml = String::new();
    source_xml.take(LAYOUT_LIMIT + 1).read_to_string(&mut xml)?;
    if xml.len() as u64 > LAYOUT_LIMIT {
        return Err(invalid());
    }
    let aliases = mapping::project_aliases(
        &config,
        &xml,
        project,
        declared.keys().map(String::as_str),
        |name| {
            let (_, file) = declared.get(name)?;
            (!file.keep_encrypted).then_some((xvd.installation_region(file)?, file.length))
        },
    )?;
    if aliases.is_empty() {
        return Ok(None);
    }

    // The existing private executable view already points to this exact layout.
    // Do not change the layout symlink or attach hints to another package.
    let expected_layout = source.join(&layout);
    let view_layout = view.join(&layout);
    if !view_layout.symlink_metadata()?.file_type().is_symlink()
        || view_layout.canonicalize()? != expected_layout
    {
        return Err(invalid());
    }
    let windows = view_layout.to_str().ok_or_else(invalid)?;
    let xml = sidecar(aliases);
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(view.join(ALIAS_FILE))?;
    output.write_all(xml.as_bytes())?;
    Ok(Some(format!("Z:{}", windows.replace('/', "\\"))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_to_a_real_wingdk_entry() {
        assert_eq!(
            project("Project\\Binaries\\WinGDK\\Game.exe"),
            Some("Project")
        );
        for name in [
            "Game.exe",
            "..\\Binaries\\WinGDK\\Game.exe",
            "Project/Binaries/Win64/Game.exe",
            "P/Binaries/WinGDK/Other/Game.exe",
            "P/Binaries/WinGDK/Game.dll",
        ] {
            assert!(project(name).is_none(), "{name}");
        }
    }

    #[test]
    fn sidecar_records_physical_member_identity_and_length() {
        let data = sidecar(BTreeMap::from([(
            38,
            vec![mapping::Member {
                group: 2,
                ordinal: 7,
                path: "test/content/paks/pakchunk36-wingdk.pak".into(),
                length: 4097,
            }],
        )]));
        let doc = roxmltree::Document::parse(&data).unwrap();
        let root = doc.root_element();
        assert_eq!(root.tag_name().namespace(), Some(mapping::NAMESPACE));
        let entry = root
            .descendants()
            .find(|n| n.has_tag_name((mapping::NAMESPACE, "Ref")))
            .unwrap();
        assert_eq!(entry.attribute("Bytes"), Some("4097"));
        assert_eq!(entry.attribute("Index"), Some("7"));
    }
}
