//! Inventory-owned VFS DLL search paths for the existing Wine WoW64 contract.
use super::*;
use std::io::SeekFrom;

// Wine/NT path casing uses non-expanding BMP mappings, excluding linguistic-only
// mappings that do not round-trip. Keep the pinned Rust Unicode tables and cover
// the simple Greek uppercase mappings hidden by Rust's full-case expansions.
pub(super) fn case_key(text: &str) -> String {
    text.chars()
        .map(|original| {
            if original as u32 > 0xffff {
                return original;
            }
            let simple = match original as u32 {
                0x1f80..=0x1f87 | 0x1f90..=0x1f97 | 0x1fa0..=0x1fa7 => {
                    char::from_u32(original as u32 + 8).unwrap_or(original)
                }
                0x1fb3 => '\u{1fbc}',
                0x1fc3 => '\u{1fcc}',
                0x1ff3 => '\u{1ffc}',
                _ => {
                    let mut upper = original.to_uppercase();
                    let first = upper.next().unwrap_or(original);
                    if upper.next().is_none() {
                        first
                    } else {
                        original
                    }
                }
            };
            let mut lower = simple.to_lowercase();
            if lower.next() == Some(original) && lower.next().is_none() {
                simple
            } else {
                original
            }
        })
        .collect()
}

fn system_directory(executable: &Path) -> Result<&'static str> {
    // Read only the DOS header and PE/COFF prefix, even for game-sized files.
    let mut file = File::open(executable)?;
    let mut dos = [0; 64];
    file.read_exact(&mut dos)?;
    if &dos[..2] != b"MZ" {
        return Err("VFS runtime paths require a supported PE executable".into());
    }
    let offset = u32::from_le_bytes(dos[60..64].try_into()?);
    if offset < 64 || u64::from(offset) + 26 > file.metadata()?.len() {
        return Err("invalid PE header for VFS runtime paths".into());
    }
    file.seek(SeekFrom::Start(u64::from(offset)))?;
    let mut pe = [0; 26];
    file.read_exact(&mut pe)?;
    if &pe[..4] != b"PE\0\0" || u16::from_le_bytes(pe[20..22].try_into()?) < 2 {
        return Err("invalid PE header for VFS runtime paths".into());
    }
    match (
        u16::from_le_bytes(pe[4..6].try_into()?),
        u16::from_le_bytes(pe[24..26].try_into()?),
    ) {
        (0x014c, 0x010b) => Ok("SystemX86"),
        (0x8664, 0x020b) => Ok("SystemX64"),
        _ => Err("unsupported PE architecture for VFS runtime paths".into()),
    }
}

fn vfs_directories(files: &[InstalledFile]) -> Result<BTreeMap<String, String>> {
    let mut directories = BTreeMap::new();
    for file in files {
        let path = safe_path(&file.path)?;
        let parts: Vec<_> = path.iter().collect();
        if parts.len() < 3 || !parts[0].to_string_lossy().eq_ignore_ascii_case("VFS") {
            continue;
        }
        let system = parts[1].to_string_lossy();
        if !["SystemX86", "SystemX64"]
            .iter()
            .any(|name| system.eq_ignore_ascii_case(name))
        {
            continue;
        }
        let directory = Path::new(parts[0])
            .join(parts[1])
            .to_string_lossy()
            .into_owned();
        if directories
            .insert(system.to_ascii_lowercase(), directory.clone())
            .is_some_and(|previous| previous != directory)
        {
            return Err("ambiguous package VFS runtime directory".into());
        }
    }
    Ok(directories)
}

// Wine also resolves directory components case-insensitively. Require one exact
// inventoried spelling at every component, with no links or host aliases.
fn owned_path(root: &Path, relative: &str, directory: bool) -> Result<PathBuf> {
    let relative = safe_path(relative)?;
    let mut path = root.to_owned();
    let mut visited = 0;
    for component in relative.components() {
        let wanted = component
            .as_os_str()
            .to_str()
            .ok_or("non-UTF-8 package path")?;
        let mut matches = 0;
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            visited += 1;
            if visited > MAX_FILES * 2 {
                return Err("package path traversal limit exceeded".into());
            }
            if case_key(&entry.file_name().to_string_lossy()) == case_key(wanted) {
                matches += 1;
            }
        }
        if matches != 1 {
            return Err("missing or ambiguous package runtime path".into());
        }
        path.push(component);
        let kind = fs::symlink_metadata(&path)?.file_type();
        if kind.is_symlink() || (!kind.is_file() && !kind.is_dir()) {
            return Err("unsafe package runtime path".into());
        }
    }
    let kind = fs::symlink_metadata(&path)?;
    if (directory && !kind.is_dir()) || (!directory && !kind.is_file()) {
        return Err("invalid package runtime path type".into());
    }
    Ok(path)
}

pub(super) fn executable(root: &Path, relative: &str) -> Result<PathBuf> {
    owned_path(root, relative, false)
}

fn validate_directory(root: &Path, relative: &str, files: &[InstalledFile]) -> Result<PathBuf> {
    let directory = owned_path(root, relative, true)?;
    // A directory search exposes every file to Wine, so reject additions as well
    // as missing/changed inventory files (already hashed by the shared validator).
    let owned: HashSet<_> = files.iter().map(|file| file.path.as_str()).collect();
    let mut pending = vec![directory.clone()];
    let mut visited = 0;
    while let Some(path) = pending.pop() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            visited += 1;
            if visited > MAX_FILES * 2 {
                return Err("VFS runtime directory traversal limit exceeded".into());
            }
            let path = entry.path();
            let kind = entry.file_type()?;
            if kind.is_dir() {
                pending.push(path);
            } else if !kind.is_file()
                || !path
                    .strip_prefix(root)?
                    .to_str()
                    .is_some_and(|name| owned.contains(name))
            {
                return Err("VFS runtime path is not an owned package file".into());
            }
        }
    }
    Ok(directory)
}

// Discover omissions without granting search paths to uninventoried directories.
// This check must run even when metadata claims that no VFS files exist.
fn validate_vfs_inventory(root: &Path, files: &[InstalledFile]) -> Result<()> {
    let mut visited = 0;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        visited += 1;
        if visited > MAX_FILES * 2 {
            return Err("VFS runtime directory traversal limit exceeded".into());
        }
        if !entry
            .file_name()
            .to_string_lossy()
            .eq_ignore_ascii_case("VFS")
        {
            continue;
        }
        let kind = entry.file_type()?;
        if kind.is_file() {
            continue;
        }
        if !kind.is_dir() {
            return Err("unsafe package VFS directory".into());
        }
        for system in fs::read_dir(entry.path())? {
            let system = system?;
            visited += 1;
            if visited > MAX_FILES * 2 {
                return Err("VFS runtime directory traversal limit exceeded".into());
            }
            if system.file_type()?.is_file() {
                continue;
            }
            let name = system.file_name();
            if ["SystemX86", "SystemX64"]
                .iter()
                .any(|expected| name.to_string_lossy().eq_ignore_ascii_case(expected))
            {
                let relative = system
                    .path()
                    .strip_prefix(root)?
                    .to_str()
                    .ok_or("non-UTF-8 VFS runtime path")?
                    .to_owned();
                validate_directory(root, &relative, files)?;
            }
        }
    }
    Ok(())
}

pub(super) fn windows_path(path: &Path) -> Result<String> {
    let unix = path.to_str().ok_or("non-UTF-8 runtime path")?;
    if unix.contains([';', ':', '\\']) || unix.chars().any(char::is_control) {
        return Err("unsupported runtime path".into());
    }
    Ok(format!("Z:{}", unix.replace('/', "\\")))
}

pub(super) fn vfs_paths(state: &Installed, base: &Path) -> Result<Vec<String>> {
    let layouts: Vec<_> = std::iter::once(("app", state.files.as_slice()))
        .chain(
            state
                .frameworks
                .iter()
                .map(|framework| (framework.layout.as_str(), framework.files.as_slice())),
        )
        .map(|(layout, files)| {
            validate_vfs_inventory(&base.join(layout), files)?;
            Ok((layout, files, vfs_directories(files)?))
        })
        .collect::<Result<_>>()?;
    if layouts
        .iter()
        .all(|(_, _, directories)| directories.is_empty())
    {
        return Ok(Vec::new());
    }
    let system = system_directory(&base.join("app").join(&state.executable))?.to_ascii_lowercase();
    let mut paths = Vec::new();
    for (layout, files, directories) in layouts {
        if let Some(relative) = directories.get(&system) {
            let root = base.join(layout);
            let directory = validate_directory(&root, relative, files)?;
            paths.push(windows_path(&directory)?);
        }
    }
    Ok(paths)
}
