//! Installation-owned resource packages; no flattening or implicit embedded fallback.
use super::*;
type Elements = [(String, BTreeMap<String, String>)];
const MAX_RESOURCES: usize = 128;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InstalledResource {
    name: String,
    publisher: String,
    version: String,
    architecture: String,
    resource_id: String,
    member: String,
    source_sha256: String,
    layout: String,
    qualifiers: Vec<BTreeMap<String, String>>,
    pub(super) files: Vec<InstalledFile>,
}

fn qualifiers(elements: &Elements, path: &str) -> Result<Vec<BTreeMap<String, String>>> {
    let mut result = Vec::new();
    for (_, attributes) in elements.iter().filter(|(n, _)| n == path) {
        if attributes.is_empty() || attributes.len() != 1 {
            return Err("unsupported resource qualifier arrangement".into());
        }
        for (key, value) in attributes {
            let valid = match key.as_str() {
                "Language" => {
                    !value.is_empty()
                        && value.len() <= 85
                        && value
                            .split('-')
                            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric()))
                }
                "Scale" => value.parse::<u16>().is_ok_and(|v| (50..=1000).contains(&v)),
                "DXFeatureLevel" => matches!(value.as_str(), "DX9" | "DX10" | "DX11"),
                _ => false,
            };
            if !valid {
                return Err("unsupported resource qualifier".into());
            }
        }
        let mut attributes = attributes.clone();
        if let Some(language) = attributes.get_mut("Language") {
            *language = language.to_ascii_lowercase();
        }
        if let Some(scale) = attributes.get_mut("Scale") {
            *scale = scale.parse::<u16>()?.to_string();
        }
        if result.contains(&attributes) {
            return Err("duplicate resource qualifier".into());
        }
        result.push(attributes);
    }
    if result.is_empty() {
        return Err("missing resource qualifiers".into());
    }
    result.sort();
    Ok(result)
}
fn validate_manifest(bytes: &[u8], resource: &InstalledResource, app: &Installed) -> Result<()> {
    let elements = xml_elements(bytes, "Package")?;
    let ids: Vec<_> = elements
        .iter()
        .filter(|(n, _)| n == "Package/Identity")
        .collect();
    if ids.len() != 1
        || !package_property(bytes, "ResourcePackage")?
        || framework_property(bytes)?
        || elements
            .iter()
            .filter(|(n, _)| n == "Package/Properties/ResourcePackage")
            .count()
            != 1
        || elements
            .iter()
            .filter(|(n, _)| n == "Package/Properties/Framework")
            .count()
            > 1
        || elements.iter().any(|(n, _)| {
            n.starts_with("Package/Applications/")
                || (n.starts_with("Package/Dependencies/")
                    && n != "Package/Dependencies/TargetDeviceFamily")
        })
    {
        return Err("unsupported resource manifest arrangement".into());
    }
    let families: Vec<_> = elements
        .iter()
        .filter(|(n, _)| n == "Package/Dependencies/TargetDeviceFamily")
        .collect();
    if families.len() > 1 {
        return Err("unsupported resource device families".into());
    }
    for (_, attributes) in families {
        if attributes.len() != 3
            || !matches!(
                required(attributes, "Name")?,
                "Windows.Desktop" | "Windows.Universal"
            )
            || version_tuple(required(attributes, "MaxVersionTested")?)?
                < version_tuple(required(attributes, "MinVersion")?)?
        {
            return Err("unsupported resource device family".into());
        }
    }
    let id = &ids[0].1;
    if required(id, "Name")? != app.name
        || required(id, "Name")? != resource.name
        || required(id, "Publisher")? != app.publisher
        || required(id, "Publisher")? != resource.publisher
        || required(id, "Version")? != app.version
        || required(id, "Version")? != resource.version
        || id
            .get("ProcessorArchitecture")
            .map(String::as_str)
            .unwrap_or("neutral")
            != resource.architecture
        || required(id, "ResourceId")? != resource.resource_id
        || qualifiers(&elements, "Package/Resources/Resource")? != resource.qualifiers
    {
        return Err("resource identity or qualifiers mismatch".into());
    }
    Ok(())
}

fn declarations(bundle: &Elements, app: &Installed) -> Result<Vec<InstalledResource>> {
    let mut result = Vec::new();
    let mut identities = HashSet::new();
    let mut members = HashSet::new();
    let mut selections = HashSet::new();
    for (index, (path, declaration)) in bundle.iter().enumerate() {
        if path != "Bundle/Packages/Package" {
            continue;
        }
        let member = required(declaration, "FileName")?;
        if !members.insert(member.to_lowercase()) {
            return Err("duplicate bundle package member".into());
        }
        if !required(declaration, "Type")?.eq_ignore_ascii_case("resource") {
            continue;
        }
        let arch = declaration
            .get("Architecture")
            .map(String::as_str)
            .unwrap_or("neutral");
        if !matches!(arch, "neutral" | "x64" | "x86" | "arm" | "arm64") {
            return Err("unsupported resource architecture".into());
        }
        if arch != "neutral" && arch != "x64" {
            continue;
        }
        if result.len() >= MAX_RESOURCES {
            return Err("resource package count exceeds limit".into());
        }
        let id = required(declaration, "ResourceId")?;
        if id.len() > 30
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            || !identities.insert(id.to_lowercase())
        {
            return Err("invalid or conflicting resource identity".into());
        }
        let end = bundle[index + 1..]
            .iter()
            .position(|(n, _)| n == path)
            .map_or(bundle.len(), |n| index + 1 + n);
        let qualifiers = qualifiers(
            &bundle[index + 1..end],
            "Bundle/Packages/Package/Resources/Resource",
        )?;
        if !selections.insert(qualifiers.clone()) {
            return Err("conflicting resource qualifiers".into());
        }
        let resource = InstalledResource {
            name: app.name.clone(),
            publisher: app.publisher.clone(),
            version: required(declaration, "Version")?.into(),
            architecture: arch.into(),
            resource_id: id.into(),
            member: member.into(),
            source_sha256: String::new(),
            layout: format!("resources/{}", result.len()),
            qualifiers,
            files: Vec::new(),
        };
        result.push(resource);
    }
    Ok(result)
}

pub(super) fn prepare(
    bundle: &Elements,
    outer: &mut ZipArchive<File>,
    stage: &Path,
    work: &Path,
    app: &Installed,
    control: &Cancellation,
) -> Result<Vec<InstalledResource>> {
    let mut result = declarations(bundle, app)?;
    for resource in &mut result {
        let payload = copy_member(outer, &resource.member, work, control)?;
        resource.source_sha256 = hash_file_controlled(payload.path(), control)?;
        let mut archive = ZipArchive::new(payload.reopen()?)?;
        let size = validate_archive(&mut archive, control)?;
        validate_manifest(
            &read_entry(&mut archive, "AppxManifest.xml", MAX_MANIFEST)?,
            resource,
            app,
        )?;
        validate_pri(&read_entry(
            &mut archive,
            "resources.pri",
            64 * 1024 * 1024,
        )?)?;
        require_space(stage, size)?;
        let root = stage.join(&resource.layout);
        fs::create_dir_all(&root)?;
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i)?;
            let relative = archive_path(entry.name().trim_end_matches('/'))?;
            let dest = root.join(&relative);
            if entry.is_dir() {
                fs::create_dir_all(dest)?;
                continue;
            }
            fs::create_dir_all(dest.parent().ok_or("invalid resource path")?)?;
            let mut file = File::options().write(true).create_new(true).open(&dest)?;
            let expected = entry.size();
            if control.copy(&mut (&mut entry).take(expected + 1), &mut file)? != expected {
                return Err("resource payload size mismatch".into());
            }
            file.flush()?;
            resource.files.push(InstalledFile {
                path: relative.to_string_lossy().into_owned(),
                size: expected,
                sha256: hash_file_controlled(&dest, control)?,
            });
        }
    }
    Ok(result)
}

pub(super) fn configure_run(state: &Installed, base: &Path, command: &mut Command) -> Result<()> {
    // Never inherit another installation's prepared resource graph.
    command.env_remove("XODUS_RESOURCE_PATH");
    if state.resources.len() > MAX_RESOURCES {
        return Err("resource package count exceeds limit".into());
    }
    if state.resources.is_empty() {
        return Ok(());
    }
    validate_application_file_resources(state, &base.join("app"))?;
    let bundle_path = base.join("resource-bundle.xml");
    if fs::canonicalize(&bundle_path)? != bundle_path {
        return Err("unsafe resource bundle manifest".into());
    }
    let bytes = read_manifest(&bundle_path)?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    if state.resource_bundle_sha256.as_deref() != Some(digest.as_str()) {
        return Err("resource bundle manifest changed".into());
    }
    let expected = declarations(&xml_elements(&bytes, "Bundle")?, state)?;
    if expected.len() != state.resources.len()
        || expected.iter().zip(&state.resources).any(|(a, b)| {
            a.name != b.name
                || a.publisher != b.publisher
                || a.version != b.version
                || a.architecture != b.architecture
                || a.member != b.member
                || a.resource_id != b.resource_id
                || a.qualifiers != b.qualifiers
                || a.layout != b.layout
        })
    {
        return Err("installed resource graph is incomplete or changed".into());
    }
    let mut paths = Vec::new();
    let mut ids = HashSet::new();
    let mut members = HashSet::new();
    for (index, resource) in state.resources.iter().enumerate() {
        if resource.layout != format!("resources/{index}")
            || resource.resource_id.is_empty()
            || !ids.insert(resource.resource_id.to_lowercase())
            || !members.insert(resource.member.to_lowercase())
            || resource.source_sha256.len() != 64
            || !resource
                .source_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
            || !(resource.architecture == "neutral" || resource.architecture == "x64")
        {
            return Err("invalid installed resource metadata".into());
        }
        safe_path(&resource.member)?;
        let root = fs::canonicalize(base.join(&resource.layout))?;
        if root != base.join(&resource.layout) {
            return Err("unsafe resource layout".into());
        }
        if !resource.files.iter().any(|f| f.path == "resources.pri") {
            return Err("resource index missing from inventory".into());
        }
        validate_inventory(&root, &resource.files)?;
        let pri = root.join("resources.pri");
        if fs::metadata(&pri)?.len() > 64 * 1024 * 1024 {
            return Err("resource index exceeds limit".into());
        }
        validate_pri(&fs::read(pri)?)?;
        validate_manifest(
            &read_manifest(&root.join("AppxManifest.xml"))?,
            resource,
            state,
        )?;
        let unix = root.to_str().ok_or("non-UTF-8 resource path")?;
        if unix.contains(';') {
            return Err("unsupported resource path".into());
        }
        paths.push(format!("Z:{}", unix.replace('/', "\\")));
    }
    if !paths.is_empty() {
        let paths = paths.join(";");
        if paths.encode_utf16().count() >= 32767 {
            return Err("resource path graph exceeds runtime limit".into());
        }
        command.env("XODUS_RESOURCE_PATH", paths);
    }
    Ok(())
}

#[path = "local_bundle_resource_index.rs"]
mod index;
pub(super) fn validate_pri(bytes: &[u8]) -> Result<()> {
    index::validate(bytes)
}

pub(super) fn validate_application_pri(archive: &mut ZipArchive<File>) -> Result<()> {
    index::validate_application(&read_entry(archive, "resources.pri", 64 * 1024 * 1024)?)
        .map(|_| ())
}

fn validate_application_file_resources(state: &Installed, root: &Path) -> Result<()> {
    let inventory: BTreeMap<_, _> = state
        .files
        .iter()
        .map(|file| (file.path.to_lowercase(), file.path.as_str()))
        .collect();
    let Some(index_path) = inventory.get("resources.pri") else {
        return Ok(());
    };
    let file = File::open(root.join(index_path))?;
    if file.metadata()?.len() > 64 * 1024 * 1024 {
        return Err("resource index exceeds size limit".into());
    }
    let mut bytes = Vec::new();
    file.take(64 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 64 * 1024 * 1024 {
        return Err("resource index exceeds size limit".into());
    }
    let references = index::validate_application(&bytes)?;
    if references.is_empty() {
        return Ok(());
    }
    // Keep the complete application payload closed over its verified inventory.
    // Rust and Wine use different Unicode casing and DOS alias rules; deciding
    // which extra files might satisfy a PRI reference cannot rely on host folds.
    // Walk all directories without following symlinks. Empty directories are
    // harmless, but no extra file or link may supply an unshipped index value.
    let owned: HashSet<_> = state.files.iter().map(|file| file.path.as_str()).collect();
    let mut pending = vec![root.to_owned()];
    let mut visited = 0;
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            visited += 1;
            if visited > MAX_FILES * 2 {
                return Err("resource path traversal limit exceeded".into());
            }
            let path = entry.path();
            let relative = path.strip_prefix(root)?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                pending.push(path);
            } else if !kind.is_file() || !relative.to_str().is_some_and(|name| owned.contains(name))
            {
                return Err("resource path is not an owned application file".into());
            }
        }
    }
    Ok(())
}

// Standalone applications have no companion resource layouts to resolve imports.
pub(super) fn validate_embedded_application(state: &Installed, root: &Path) -> Result<()> {
    validate_application_file_resources(state, root)
}
