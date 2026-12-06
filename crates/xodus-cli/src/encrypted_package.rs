//! Encrypted adapter: original plaintext layouts enter shared readiness policy.
use super::*;

pub(crate) fn prepare_encrypted(
    input: tempfile::TempPath,
    dest: &Path,
    binding: &crate::store_delivery::Binding,
    keys: &eappx::keys::KeyCollection,
    control: &Cancellation,
) -> Result<PreparedPackage> {
    if dest.symlink_metadata().is_ok() {
        return Err("installation destination already exists".into());
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // Acquisition owns this private download/local snapshot. Consume it instead
    // of copying a second archive; verification and extraction retain those same
    // bytes, while the original local source remains independently snapshotted.
    let hash = hash_file_controlled(&input, control)?;
    if hash != binding.provenance.sha256 || input.metadata()?.len() != binding.provenance.size {
        return Err("delivery-binding-mismatch".into());
    }
    if binding.provenance.package_full_name.split('_').nth(3) == Some("") {
        return prepare_standalone(&input, dest, binding, keys, hash, control);
    }
    control.stage("decrypting", None);
    let mut bundle = crate::encrypted_container::Bundle::open(&input, keys, control)?;
    if required(&bundle.identity, "Name")? != binding.name
        || required(&bundle.identity, "Version")? != binding.version
        || crate::store_delivery::publisher_id(required(&bundle.identity, "Publisher")?)
            != binding.publisher_id
    {
        return Err("package-identity-mismatch".into());
    }
    if bundle
        .members
        .iter()
        .any(|m| !matches!(m.typ.as_str(), "application" | "resource"))
    {
        return Err("unsupported encrypted bundle member type".into());
    }
    let rank = |arch: &str| match arch {
        "x64" => 2,
        "neutral" => 1,
        _ => 0,
    };
    let best = bundle
        .members
        .iter()
        .filter(|m| m.typ == "application")
        .map(|m| rank(&m.architecture))
        .max()
        .unwrap_or(0);
    let selected: Vec<_> = bundle
        .members
        .iter()
        .enumerate()
        .filter(|(_, m)| m.typ == "application" && best > 0 && rank(&m.architecture) == best)
        .map(|(i, _)| i)
        .collect();
    if selected.len() != 1 {
        return Err("application selection missing or ambiguous".into());
    }
    let index = selected[0];
    let member_name = bundle.members[index].name.clone();
    let architecture = bundle.members[index].architecture.clone();
    let declarations = xml_elements(&bundle.manifest, "Bundle")?;
    let declared = declarations
        .iter()
        .find(|(p, a)| p == "Bundle/Packages/Package" && a.get("FileName") == Some(&member_name))
        .ok_or("application declaration missing")?;
    let version = required(&declared.1, "Version")?.to_owned();
    let stage = tempfile::Builder::new()
        .prefix(".xodus-bundle-staging-")
        .tempdir_in(parent)?;
    let root = stage.path().join("app");
    let emitted = bundle.prepare_member(index, &root, control)?;
    let mut state = application_state(&root, binding, hash, PackageFormat::EAppxBundle)?;
    validate_version(&version)?;
    if state.name != binding.name
        || state.publisher != required(&bundle_identity(&declarations)?, "Publisher")?
        || state.version != version
    {
        return Err("bundle and application identities differ".into());
    }
    if !state.architecture.eq_ignore_ascii_case(&architecture) {
        return Err("application architecture mismatch".into());
    }
    let exe = state.executable.clone();
    let files = inventory(&root, emitted, control)?;
    state.resources = resources::prepare(&declarations, stage.path(), &state, |member, root| {
        control.check()?;
        fs::create_dir_all(root.parent().ok_or("resource layout parent missing")?)?;
        let index = bundle
            .members
            .iter()
            .position(|m| m.name == member)
            .ok_or("resource declaration missing from container")?;
        let hash = bundle.member_sha256(index, control)?;
        let emitted = bundle.prepare_member(index, root, control)?;
        Ok((
            PreparedLayout {
                root: root.into(),
                files: inventory(root, emitted, control)?,
            },
            hash,
        ))
    })?;
    if !state.resources.is_empty() {
        state.schema = 6;
        fs::write(stage.path().join("resource-bundle.xml"), &bundle.manifest)?;
        state.resource_bundle_sha256 = Some(format!("{:x}", Sha256::digest(&bundle.manifest)));
    }
    finish_layout(stage, PreparedLayout { root, files }, state, &exe, control)
}
fn bundle_identity(
    declarations: &[(String, BTreeMap<String, String>)],
) -> Result<BTreeMap<String, String>> {
    Ok(declarations
        .iter()
        .find(|(p, _)| p == "Bundle/Identity")
        .ok_or("bundle identity missing")?
        .1
        .clone())
}
fn inventory(
    root: &Path,
    emitted: Vec<crate::encrypted_container::PreparedFile>,
    control: &Cancellation,
) -> Result<Vec<InstalledFile>> {
    let mut hashes = BTreeMap::new();
    for file in emitted {
        control.check()?;
        if hashes.insert(file.path, (file.size, file.sha256)).is_some() {
            return Err("duplicate prepared inventory path".into());
        }
    }
    fn walk(
        root: &Path,
        at: &Path,
        files: &mut Vec<InstalledFile>,
        control: &Cancellation,
    ) -> Result<()> {
        control.check()?;
        for entry in fs::read_dir(at)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                walk(root, &path, files, control)?;
            } else if entry.file_type()?.is_file() {
                let name = path
                    .strip_prefix(root)?
                    .to_str()
                    .ok_or("invalid prepared path")?
                    .to_owned();
                safe_path(&name)?;
                if files.len() >= MAX_FILES {
                    return Err("prepared inventory exceeds limit".into());
                }
                files.push(InstalledFile {
                    path: name,
                    size: entry.metadata()?.len(),
                    sha256: String::new(),
                });
            } else {
                return Err("unsafe prepared file".into());
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(root, root, &mut files, control)?;
    files.sort_by(|a, b| a.path.cmp(&b.path));
    // Reconcile the actual layout with the bytes hashed while writing it. Keep
    // structural checks, but avoid reopening every payload for a second hash.
    for file in &mut files {
        control.check()?;
        let (size, sha256) = hashes
            .remove(Path::new(&file.path))
            .ok_or("prepared inventory file was not emitted")?;
        if size != file.size {
            return Err("prepared inventory size mismatch".into());
        }
        file.sha256 = sha256;
    }
    if !hashes.is_empty() {
        return Err("prepared inventory file missing".into());
    }
    Ok(files)
}

fn prepare_standalone(
    input: &Path,
    dest: &Path,
    binding: &crate::store_delivery::Binding,
    keys: &eappx::keys::KeyCollection,
    hash: String,
    control: &Cancellation,
) -> Result<PreparedPackage> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let stage = tempfile::Builder::new()
        .prefix(".xodus-package-staging-")
        .tempdir_in(parent)?;
    let root = stage.path().join("app");
    let (name, publisher_id, emitted) =
        crate::encrypted_container::prepare_application(input, &root, keys, control)?;
    if name != binding.name || publisher_id != binding.publisher_id {
        return Err("package-identity-mismatch".into());
    }
    let state = application_state(&root, binding, hash, PackageFormat::EAppx)?;
    let full_name = format!(
        "{}_{}_{}__{}",
        state.name,
        state.version,
        state.architecture,
        crate::store_delivery::publisher_id(&state.publisher)
    );
    if full_name != binding.provenance.package_full_name {
        return Err("package-identity-mismatch".into());
    }
    let exe = state.executable.clone();
    let files = inventory(&root, emitted, control)?;
    finish_layout(stage, PreparedLayout { root, files }, state, &exe, control)
}

fn application_state(
    root: &Path,
    binding: &crate::store_delivery::Binding,
    hash: String,
    format: PackageFormat,
) -> Result<Installed> {
    let bytes = read_manifest(&root.join("AppxManifest.xml"))?;
    package_archive::validate_standalone_manifest(&bytes)?;
    let manifest = xml_elements(&bytes, "Package")?;
    let ids: Vec<_> = manifest
        .iter()
        .filter(|(p, _)| p == "Package/Identity")
        .collect();
    let apps: Vec<_> = manifest
        .iter()
        .filter(|(p, _)| p == "Package/Applications/Application")
        .collect();
    if ids.len() != 1 || apps.len() != 1 {
        return Err("manifest must contain one identity and application".into());
    }
    let id = &ids[0].1;
    let exe = required(&apps[0].1, "Executable")?;
    Ok(Installed {
        schema: 5,
        package_format: Some(format),
        store: Some(binding.provenance.clone()),
        verification_policy: Some("microsoft-delivery".into()),
        previous_installation_id: None,
        finalized: false,
        name: required(id, "Name")?.into(),
        publisher: required(id, "Publisher")?.into(),
        version: required(id, "Version")?.into(),
        architecture: required(id, "ProcessorArchitecture")?.into(),
        application: required(&apps[0].1, "Id")?.into(),
        executable: safe_path(exe)?.to_string_lossy().into_owned(),
        layout: "app".into(),
        source_sha256: hash,
        unsigned_development: false,
        verification_tool: None,
        files: Vec::new(),
        frameworks: Vec::new(),
        embedded_resources_only: false,
        resources: Vec::new(),
        resource_bundle_sha256: None,
    })
}

#[cfg(test)]
mod inventory_tests {
    use super::*;
    use crate::encrypted_container::PreparedFile;

    fn emitted(path: &str, bytes: &[u8]) -> PreparedFile {
        PreparedFile {
            path: path.into(),
            size: bytes.len() as u64,
            sha256: format!("{:x}", Sha256::digest(bytes)),
        }
    }

    #[test]
    fn inventory_reconciles_streamed_hashes_and_sorts_paths() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("Assets")).unwrap();
        fs::write(root.path().join("Assets/data"), b"payload").unwrap();
        fs::write(root.path().join("empty"), b"").unwrap();
        let files = inventory(
            root.path(),
            vec![emitted("empty", b""), emitted("Assets/data", b"payload")],
            &Cancellation::default(),
        )
        .unwrap();
        assert_eq!(
            files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(),
            ["Assets/data", "empty"]
        );
        assert_eq!(files[0].sha256, format!("{:x}", Sha256::digest(b"payload")));
        assert_eq!(files[1].sha256, format!("{:x}", Sha256::digest(b"")));
    }

    #[test]
    fn inventory_refuses_incomplete_duplicate_or_changed_layouts() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("data"), b"payload").unwrap();
        for files in [
            vec![],
            vec![emitted("data", b"wrong size")],
            vec![emitted("data", b"payload"), emitted("missing", b"")],
            vec![emitted("data", b"payload"), emitted("data", b"payload")],
        ] {
            assert!(inventory(root.path(), files, &Cancellation::default()).is_err());
        }
        fs::remove_file(root.path().join("data")).unwrap();
        assert!(
            inventory(
                root.path(),
                vec![emitted("data", b"payload")],
                &Cancellation::default()
            )
            .is_err()
        );
        std::os::unix::fs::symlink("elsewhere", root.path().join("data")).unwrap();
        assert!(
            inventory(
                root.path(),
                vec![emitted("data", b"payload")],
                &Cancellation::default()
            )
            .is_err()
        );
    }
}
