//! Interpret supported local containers before converging on the prepared layout.
use super::*;
use zip::ZipArchive;

pub(super) enum PackageArchive {
    Bundle(bundle_archive::BundleArchive),
    Application { file: File, expanded: u64 },
}

impl PackageArchive {
    pub(super) fn open(
        snapshot: &tempfile::NamedTempFile,
        hash: &str,
        work: &Path,
        embedded_resources_only: bool,
        store: Option<&crate::store_delivery::Binding>,
        control: &Cancellation,
        accept_appx: bool,
    ) -> Result<Self> {
        let mut archive = ZipArchive::new(snapshot.reopen()?)?;
        // Interpret archive contents, never the caller's filename extension.
        let standalone = accept_appx
            && archive.file_names().any(|name| {
                archive_path(name).is_ok_and(|path| path == Path::new("AppxManifest.xml"))
            });
        if standalone {
            let expanded = validate_layout_archive(&mut archive, control)?;
            if archive.file_names().any(|name| {
                archive_path(name)
                    .is_ok_and(|path| path == Path::new("AppxMetadata/AppxBundleManifest.xml"))
            }) {
                return Err("ambiguous application and bundle archive".into());
            }
            validate_standalone_manifest(&read_entry(
                &mut archive,
                "AppxManifest.xml",
                MAX_MANIFEST,
            )?)?;
            if embedded_resources_only {
                return Err(
                    "standalone APPX does not accept resource fallback options".into(),
                );
            }
            if let Some(binding) = store {
                let manifest = xml_elements(&read_entry(&mut archive, "AppxManifest.xml", MAX_MANIFEST)?, "Package")?;
                let ids: Vec<_> = manifest.iter().filter(|(path, _)| path == "Package/Identity").collect();
                if ids.len() != 1 { return Err("ambiguous application identity".into()); }
                let id = &ids[0].1;
                let parts: Vec<_> = binding.provenance.package_full_name.split('_').collect();
                if parts.len() != 5 || !parts[3].is_empty()
                    || id.get("ResourceId").is_some_and(|value| !value.is_empty())
                    || required(id, "Name")? != binding.name
                    || required(id, "Version")? != binding.version
                    || required(id, "ProcessorArchitecture")? != parts[2]
                    || crate::store_delivery::publisher_id(required(id, "Publisher")?) != binding.publisher_id
                    || hash != binding.provenance.sha256 {
                    return Err("package-identity-mismatch".into());
                }
            }
            Ok(Self::Application {
                file: snapshot.reopen()?,
                expanded,
            })
        } else {
            Ok(Self::Bundle(bundle_archive::BundleArchive::open(
                snapshot,
                hash,
                work,
                embedded_resources_only,
                store,
                control,
            )?))
        }
    }

    pub(super) fn format(&self) -> PackageFormat {
        match self {
            Self::Bundle(_) => PackageFormat::AppxBundle,
            Self::Application { .. } => PackageFormat::Appx,
        }
    }

    pub(super) fn application_size(&self) -> u64 {
        match self {
            Self::Bundle(bundle) => bundle.application_size,
            Self::Application { expanded, .. } => *expanded,
        }
    }

    fn application(&self) -> Result<ZipArchive<File>> {
        match self {
            Self::Bundle(bundle) => bundle.application(),
            Self::Application { file, .. } => Ok(ZipArchive::new(file.try_clone()?)?),
        }
    }

    pub(super) fn application_identity(&self) -> Option<&ApplicationIdentity> {
        match self {
            Self::Bundle(bundle) => Some(&bundle.application_identity),
            Self::Application { .. } => None,
        }
    }

    pub(super) fn verify(
        &self,
        snapshot: &Path,
        parent: &Path,
        work: &Path,
        tool: Option<&str>,
        control: &Cancellation,
    ) -> Result<()> {
        match self {
            Self::Bundle(bundle) => bundle.verify(snapshot, parent, work, tool, control),
            Self::Application { expanded, .. } => {
                require_space(parent, *expanded)?;
                let output = work.join("output");
                let status = control.verify(
                    Command::new(verifier_path(tool))
                        .args(["unpack", "-p"])
                        .arg(snapshot)
                        .arg("-d")
                        .arg(&output),
                )?;
                if !status.success() {
                    return Err("Microsoft makemsix rejected application verification".into());
                }
                if output.exists() {
                    fs::remove_dir_all(output)?;
                }
                Ok(())
            }
        }
    }

    pub(super) fn manifest(&self) -> Result<Vec<u8>> {
        read_entry(&mut self.application()?, "AppxManifest.xml", MAX_MANIFEST)
    }

    pub(super) fn extract_application(
        &self,
        root: &Path,
        control: &Cancellation,
    ) -> Result<PreparedLayout> {
        extract_layout(&mut self.application()?, root, control)
    }

    pub(super) fn resource_bundle(&self) -> Option<&[u8]> {
        match self {
            Self::Bundle(bundle) => Some(bundle.resource_bundle()),
            Self::Application { .. } => None,
        }
    }

    pub(super) fn extract_resource(
        &mut self,
        member: &str,
        root: &Path,
        work: &Path,
        control: &Cancellation,
    ) -> Result<(PreparedLayout, String)> {
        match self {
            Self::Bundle(bundle) => bundle.extract_resource(member, root, work, control),
            Self::Application { .. } => Err("standalone APPX has no resource members".into()),
        }
    }
}

pub(super) fn validate_standalone_manifest(bytes: &[u8]) -> Result<()> {
    let manifest = xml_elements(bytes, "Package")?;
    if framework_property(bytes)? || package_property(bytes, "ResourcePackage")? {
        return Err(
            "standalone input must be an application APPX, not a framework or resource package"
                .into(),
        );
    }
    if manifest.iter().any(|(path, _)| {
        path.starts_with("Package/Dependencies/")
            && !matches!(
                path.as_str(),
                "Package/Dependencies/PackageDependency"
                    | "Package/Dependencies/TargetDeviceFamily"
            )
    }) {
        return Err(
            "standalone APPX external resource or package requirements are unsupported".into(),
        );
    }
    Ok(())
}

/// Archive adapter for the shared layout boundary. Only validated archives may
/// enter here; retain entry order and package-relative spelling in the inventory.
pub(super) fn extract_layout<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    root: &Path,
    control: &Cancellation,
) -> Result<PreparedLayout> {
    fs::create_dir_all(root)?;
    let total = (0..archive.len()).try_fold(0u64, |sum, i| -> Result<u64> {
        let entry = archive.by_index_raw(i)?;
        sum.checked_add(if entry.is_dir() { 0 } else { entry.size() }).ok_or_else(|| "archive size overflow".into())
    })?;
    control.stage("extracting", Some(total));
    let mut files = Vec::new();
    for i in 0..archive.len() {
        control.check()?;
        let mut entry = archive.by_index(i)?;
        let relative = archive_path(entry.name().trim_end_matches('/'))?;
        let path = root.join(&relative);
        if entry.is_dir() {
            fs::create_dir_all(path)?;
            continue;
        }
        fs::create_dir_all(path.parent().ok_or("invalid package path")?)?;
        let mut out = File::options().write(true).create_new(true).open(&path)?;
        let expected = entry.size();
        let (copied, hash) = control.copy_hashed(&mut (&mut entry).take(expected + 1), &mut out)?;
        if copied != expected {
            return Err("archive entry size does not match its declared size".into());
        }
        out.flush()?;
        files.push(InstalledFile {
            path: relative.to_string_lossy().into_owned(),
            size: expected,
            sha256: hash,
        });
    }
    Ok(PreparedLayout {
        root: root.into(),
        files,
    })
}

/// Unencrypted framework input adapter; framework identity/dependency policy is
/// applied by the caller, independently of the original archive's verification.
pub(super) struct FrameworkArchive {
    snapshot: tempfile::NamedTempFile,
    archive: ZipArchive<File>,
    pub(super) expanded: u64,
    pub(super) sha256: String,
}

impl FrameworkArchive {
    pub(super) fn open(
        input: &Path,
        work: &Path,
        reserved: u64,
        control: &Cancellation,
    ) -> Result<Self> {
        let (snapshot, sha256) = snapshot_archive(input, work, reserved, control)?;
        let mut magic = [0; 4];
        snapshot.reopen()?.read_exact(&mut magic)?;
        if &magic == b"EXPH" || &magic == b"EXBH" {
            return Err("encrypted external frameworks are unsupported".into());
        }
        let mut archive = ZipArchive::new(snapshot.reopen()?)?;
        let expanded = validate_layout_archive(&mut archive, control)?;
        Ok(Self { snapshot, archive, expanded, sha256 })
    }

    pub(super) fn manifest(&mut self) -> Result<Vec<u8>> {
        read_entry(&mut self.archive, "AppxManifest.xml", MAX_MANIFEST)
    }

    pub(super) fn verify(&self, work: &Path, tool: Option<&str>, control: &Cancellation) -> Result<()> {
        let status = control.verify(Command::new(verifier_path(tool))
            .args(["unpack", "-p"])
            .arg(self.snapshot.path())
            .arg("-d")
            .arg(work.join("output")))?;
        if !status.success() {
            return Err("Microsoft makemsix rejected framework verification".into());
        }
        Ok(())
    }

    pub(super) fn extract(&mut self, root: &Path, control: &Cancellation) -> Result<PreparedLayout> {
        extract_layout(&mut self.archive, root, control)
    }
}

pub(super) fn archive_path(name: &str) -> Result<PathBuf> {
    let mut decoded = Vec::with_capacity(name.len());
    let mut bytes = name.as_bytes().iter().copied();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = bytes.next().and_then(|b| (b as char).to_digit(16));
            let low = bytes.next().and_then(|b| (b as char).to_digit(16));
            let (Some(high), Some(low)) = (high, low) else {
                return Err("malformed OPC archive path".into());
            };
            let value = (high * 16 + low) as u8;
            if matches!(value, b'/' | b'\\') {
                return Err("encoded archive path separator".into());
            }
            decoded.push(value);
        } else {
            decoded.push(byte);
        }
    }
    let name = String::from_utf8(decoded)?;
    if name.chars().any(char::is_control) {
        return Err("control character in archive path".into());
    }
    safe_path(&name)
}

pub(super) fn archive_member<R: Read + Seek>(archive: &ZipArchive<R>, name: &str) -> Result<usize> {
    let wanted = safe_path(name)?;
    let mut selected = None;
    for (index, member) in archive.file_names().enumerate() {
        if archive_path(member.trim_end_matches('/'))? == wanted {
            if selected.replace(index).is_some() {
                return Err("duplicate archive path".into());
            }
        }
    }
    selected.ok_or_else(|| "specified file not found in archive".into())
}

// Every selected layout entry is consumed to EOF with size/CRC validation by
// extract_layout before publication. Avoid decompressing it once just to discard
// the result. Outer bundles retain eager payload checks for unselected members.
fn validate_layout_archive<R: Read + Seek>(zip: &mut ZipArchive<R>, control: &Cancellation) -> Result<u64> {
    validate_archive_inner(zip, control, false)
}

pub(super) fn validate_archive<R: Read + std::io::Seek>(zip: &mut ZipArchive<R>, control: &Cancellation) -> Result<u64> {
    validate_archive_inner(zip, control, true)
}
fn validate_archive_inner<R: Read + Seek>(zip: &mut ZipArchive<R>, control: &Cancellation, payloads: bool) -> Result<u64> {
    if zip.len() > MAX_FILES {
        return Err("archive exceeds file count limit".into());
    }
    let expanded = (0..zip.len()).try_fold(0u64, |sum, i| -> Result<u64> {
        sum.checked_add(zip.by_index_raw(i)?.size()).ok_or_else(|| "archive size overflow".into())
    })?;
    control.stage("checking", payloads.then_some(expanded));
    let mut total = 0u64;
    let mut names = HashSet::new();
    for i in 0..zip.len() {
        if zip.by_index_raw(i)?.encrypted() {
            return Err("encrypted archive entry is unsupported".into());
        }
        let mut f = zip.by_index(i)?;
        let n = f.name().trim_end_matches('/');
        let path = archive_path(n)?;
        if !names.insert(runtime::case_key(&path.to_string_lossy())) {
            return Err("duplicate archive path".into());
        }
        if f.unix_mode().is_some_and(|m| {
            m & 0o170000 != 0 && m & 0o170000 != 0o100000 && m & 0o170000 != 0o040000
        }) {
            return Err("archive links or special files are unsupported".into());
        }
        total = total.checked_add(f.size()).ok_or("archive size overflow")?;
        if total > MAX_CONTENT || f.size() > MAX_ARCHIVE {
            return Err("archive exceeds size limit".into());
        }
        if (path.to_string_lossy().eq_ignore_ascii_case("AppxManifest.xml")
            || path
                .to_string_lossy()
                .eq_ignore_ascii_case("AppxMetadata/AppxBundleManifest.xml"))
            && f.size() > MAX_MANIFEST
        {
            return Err("manifest exceeds size limit".into());
        }
        let expected = f.size();
        if payloads || f.is_dir() {
            let copied = control.copy(&mut (&mut f).take(expected + 1), &mut std::io::sink())?;
            if copied != expected {
                return Err("archive entry size does not match its declared size".into());
            }
        }
        control.check()?;
    }
    Ok(total)
}

pub(super) fn read_entry<R: Read + std::io::Seek>(
    zip: &mut ZipArchive<R>,
    name: &str,
    limit: u64,
) -> Result<Vec<u8>> {
    let index = archive_member(zip, name)?;
    let f = zip.by_index(index)?;
    if f.size() > limit {
        return Err("archive entry exceeds size limit".into());
    }
    let mut out = Vec::new();
    f.take(limit + 1).read_to_end(&mut out)?;
    if out.len() as u64 > limit {
        return Err("archive entry exceeds size limit".into());
    }
    Ok(out)
}

pub(super) fn copy_member<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    name: &str,
    work: &Path,
    control: &Cancellation,
) -> Result<tempfile::NamedTempFile> {
    let index = archive_member(archive, name)?;
    let mut entry = archive.by_index(index)?;
    let expected = entry.size();
    if expected > MAX_ARCHIVE {
        return Err("archive entry exceeds size limit".into());
    }
    require_space(work, expected)?;
    let mut copy = tempfile::NamedTempFile::new_in(work)?;
    let copied = control.copy(&mut (&mut entry).take(expected + 1), &mut copy)?;
    if copied != expected {
        return Err("archive entry size does not match its declared size".into());
    }
    copy.flush()?;
    copy.rewind()?;
    Ok(copy)
}

#[cfg(test)]
mod finalization_tests {
    use super::*;
    #[test]
    fn selected_layout_still_rejects_crc_corruption_during_extraction() {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        writer.start_file("payload.bin", zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)).unwrap();
        writer.write_all(b"original payload").unwrap();
        let mut bytes = writer.finish().unwrap().into_inner();
        let offset = ZipArchive::new(std::io::Cursor::new(&bytes)).unwrap()
            .by_index(0).unwrap().data_start() as usize;
        bytes[offset] ^= 1;
        let mut archive = ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
        let control = Cancellation::default();
        assert_eq!(validate_layout_archive(&mut archive, &control).unwrap(), 16);
        let destination = tempfile::tempdir().unwrap();
        assert!(extract_layout(&mut archive, destination.path(), &control).is_err());
    }
}
