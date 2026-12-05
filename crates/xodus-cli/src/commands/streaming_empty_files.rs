//! Publish explicitly empty NTFS files without inventing ranges or checkpoints.
use msixvc::xvd::SegmentFile;
use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags},
    io::Errno,
};
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io,
    path::{Component, Path},
};

fn windows_key(name: &str) -> String {
    name.split(['/', '\\'])
        .filter(|part| !part.is_empty() && *part != ".")
        .map(|part| part.trim_end_matches([' ', '.']).to_lowercase())
        .collect::<Vec<_>>()
        .join("/")
}

pub(super) fn materialize(
    root: &File,
    segments: &HashMap<String, SegmentFile>,
    names: &[String],
) -> io::Result<()> {
    if names.is_empty() {
        return Ok(());
    }
    let segments: HashSet<_> = segments.keys().map(|name| windows_key(name)).collect();
    let mut seen = HashSet::new();
    for name in names {
        let key = windows_key(name);
        // A backed segment wins regardless of Windows path spelling.
        if segments.contains(&key) {
            continue;
        }
        if !seen.insert(key) {
            return Err(io::Error::other("ambiguous empty package filename"));
        }
        let relative = name.replace('\\', "/");
        let parts: Vec<_> = Path::new(&relative)
            .components()
            .map(|part| match part {
                Component::Normal(name) => name
                    .to_str()
                    .filter(|name| !name.ends_with([' ', '.']) && !name.contains(':'))
                    .ok_or_else(unsafe_name),
                _ => Err(unsafe_name()),
            })
            .collect::<io::Result<_>>()?;
        let (leaf, parents) = parts.split_last().ok_or_else(unsafe_name)?;
        let top = parts[0].to_ascii_lowercase();
        if top.starts_with(".nexus-") || top.starts_with(".xodus-") {
            return Err(unsafe_name());
        }
        let mut dir = root.try_clone()?;
        for parent in parents {
            let next = match fs::openat(&dir, *parent, directory_flags(), Mode::empty()) {
                Err(Errno::NOENT) => {
                    let mode = Mode::RWXU | Mode::RGRP | Mode::XGRP | Mode::ROTH | Mode::XOTH;
                    match fs::mkdirat(&dir, *parent, mode) {
                        Ok(()) => (),
                        Err(Errno::EXIST) => (),
                        Err(error) => return Err(error.into()),
                    }
                    fs::openat(&dir, *parent, directory_flags(), Mode::empty())?
                }
                result => result?,
            };
            // An earlier attempt may have created this entry but failed its
            // directory sync. Retry the sync even if the entry already exists.
            fs::fsync(&dir)?;
            dir = next.into();
        }
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        match fs::openat(
            &dir,
            *leaf,
            flags,
            Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH,
        ) {
            Ok(file) => {
                fs::fsync(&file)?;
            }
            Err(Errno::EXIST) => {
                // This may be a generated game file, not package output. Do
                // not overwrite it or fail an otherwise complete update.
                let info = fs::statat(&dir, *leaf, AtFlags::SYMLINK_NOFOLLOW)?;
                if FileType::from_raw_mode(info.st_mode) != FileType::RegularFile
                    || info.st_nlink != 1
                {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "empty package file conflicts with existing output",
                    ));
                }
                if info.st_size == 0 {
                    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
                    let file = fs::openat(&dir, *leaf, flags, Mode::empty())?;
                    let held = fs::fstat(&file)?;
                    if FileType::from_raw_mode(held.st_mode) != FileType::RegularFile
                        || held.st_nlink != 1 || (info.st_dev, info.st_ino) != (held.st_dev, held.st_ino)
                    {
                        return Err(io::Error::other("empty package filename changed"));
                    }
                    fs::fsync(&file)?;
                }
            }
            Err(error) => return Err(error.into()),
        }
        fs::fsync(&dir)?;
    }
    Ok(())
}

fn directory_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn unsafe_name() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "unsafe empty package filename")
}
