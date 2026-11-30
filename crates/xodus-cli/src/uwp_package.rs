//! Shared UWP package preparation, dependency, inventory, publication and launch.
//! Store authorization and format-specific container interpretation stay outside this boundary.
use quick_xml::{
    Reader,
    events::{BytesStart, Event},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File},
    io::{Read, Seek, Write},
    path::{Component, Path, PathBuf},
    process::{Command, ExitCode},
};
use crate::bundle_operation::Cancellation;

#[path = "local_bundle_resources.rs"]
mod resources;

#[path = "local_bundle_validation.rs"]
mod validation;

#[path = "package_runtime.rs"]
mod runtime;

#[path = "package_update.rs"]
pub(crate) mod update;

#[path = "bundle_archive.rs"]
mod bundle_archive;

#[path = "package_archive.rs"]
mod package_archive;

#[path = "encrypted_package.rs"]
mod encrypted_package;
pub(crate) use encrypted_package::prepare_encrypted;

/// Identity declared for the selected application by its enclosing container.
struct ApplicationIdentity {
    name: String,
    publisher: String,
    version: String,
    architecture: String,
}

fn validate_application_identity(
    declared: Option<&ApplicationIdentity>,
    id: &BTreeMap<String, String>,
) -> Result<()> {
    if let Some(declared) = declared {
        validate_version(&declared.version)?;
        if required(id, "Name")? != declared.name
            || required(id, "Publisher")? != declared.publisher
            || required(id, "Version")? != declared.version
        {
            return Err("bundle and application identities differ".into());
        }
        if !required(id, "ProcessorArchitecture")?.eq_ignore_ascii_case(&declared.architecture) {
            return Err("application architecture mismatch".into());
        }
    } else if !["x64", "neutral"].iter().any(|arch| {
        id.get("ProcessorArchitecture")
            .is_some_and(|value| value.eq_ignore_ascii_case(arch))
    }) {
        return Err("standalone APPX requires x64 or neutral architecture".into());
    }
    Ok(())
}

/// Validated package-relative files in an installation-owned layout. Container
/// adapters retain original manifests/footprints and establish integrity before
/// handing this value to shared package policy; no archive reader crosses it.
struct PreparedLayout {
    root: PathBuf,
    files: Vec<InstalledFile>,
}
impl PreparedLayout {
    fn read(&self, name: &str, limit: u64) -> Result<Vec<u8>> {
        let relative = safe_path(name)?;
        let file = File::open(self.root.join(relative))?;
        if file.metadata()?.len() > limit {
            return Err("package file exceeds size limit".into());
        }
        let mut bytes = Vec::new();
        file.take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err("package file exceeds size limit".into());
        }
        Ok(bytes)
    }
}

pub(crate) type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
use crate::package_limits::{MAX_ARCHIVE, MAX_CONTENT};
const DISK_RESERVE: u64 = 64 * 1024 * 1024;
const MAX_MANIFEST: u64 = 1024 * 1024;
const MAX_INSTALLED_METADATA: u64 = 32 * 1024 * 1024;
use crate::package_limits::MAX_FILES;
const STATE: &str = ".xodus-bundle.json";

/// Only formats with a complete installation and launch path belong here.
#[derive(Clone, Copy, Serialize, Deserialize)]
enum PackageFormat {
    #[serde(rename = "APPXBUNDLE")]
    AppxBundle,
    #[serde(rename = "APPX")]
    Appx,
    #[serde(rename = "EAPPXBUNDLE")]
    EAppxBundle,
    #[serde(rename = "EAPPX")]
    EAppx,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Installed {
    schema: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    package_format: Option<PackageFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    store: Option<crate::store_delivery::Provenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verification_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_installation_id: Option<String>,
    finalized: bool,
    name: String,
    publisher: String,
    version: String,
    architecture: String,
    application: String,
    executable: String,
    layout: String,
    source_sha256: String,
    unsigned_development: bool,
    verification_tool: Option<String>,
    files: Vec<InstalledFile>,
    #[serde(default)]
    frameworks: Vec<InstalledFramework>,
    #[serde(default)]
    embedded_resources_only: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    resources: Vec<resources::InstalledResource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resource_bundle_sha256: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstalledFramework {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    store: Option<crate::store_delivery::Provenance>,
    name: String,
    publisher: String,
    version: String,
    architecture: String,
    layout: String,
    source_sha256: String,
    files: Vec<InstalledFile>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstalledFile {
    path: String,
    size: u64,
    sha256: String,
}

fn fail<T: std::fmt::Display>(error: T) -> ExitCode {
    eprintln!("Local bundle: {error}");
    ExitCode::FAILURE
}
pub fn install(
    input: &str,
    destination: &str,
    allow_unsigned: bool,
    tool: Option<&str>,
    frameworks: &[String],
    embedded_resources_only: bool,
    accept_appx: bool,
) -> ExitCode {
    match prepare(
        Path::new(input),
        Path::new(destination),
        allow_unsigned,
        tool,
        frameworks,
        embedded_resources_only,
        accept_appx,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(e),
    }
}
pub fn is_bundle(path: &str) -> bool {
    Path::new(path).join(STATE).exists()
        || Path::new(path).join(".xodus-bundle-installation").exists()
}
pub fn launch(source: &str, wine: &str) -> ExitCode {
    match launch_inner(Path::new(source), wine) {
        Ok(status) => ExitCode::from(status),
        Err(e) => fail(e),
    }
}
fn safe_path(s: &str) -> Result<PathBuf> {
    let s = s.replace('\\', "/");
    if s.is_empty()
        || s.contains(':')
        || s.starts_with('/')
        || s.split('/').any(|p| p.is_empty() || p == "." || p == "..")
    {
        return Err("unsafe package path".into());
    }
    let p = PathBuf::from(s);
    if !p.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err("unsafe package path".into());
    }
    Ok(p)
}
fn attrs(e: &BytesStart<'_>) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for a in e.attributes() {
        let a = a?;
        let k = a.key.as_ref().to_owned();
        let v = a
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)?
            .into_owned();
        if out.insert(k, v).is_some() {
            return Err("duplicate manifest attribute".into());
        }
    }
    Ok(out)
}
fn required<'a>(a: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    a.get(key)
        .filter(|s| !s.is_empty())
        .map(String::as_str)
        .ok_or_else(|| format!("manifest missing {key}").into())
}
fn validate_version(version: &str) -> Result<()> {
    let parts: Vec<_> = version.split('.').collect();
    if parts.len() != 4
        || parts.iter().any(|part| {
            part.is_empty()
                || !part.bytes().all(|b| b.is_ascii_digit())
                || part.parse::<u16>().is_err()
        })
    {
        return Err("invalid package version".into());
    }
    Ok(())
}
fn xml_elements(bytes: &[u8], root: &str) -> Result<Vec<(String, BTreeMap<String, String>)>> {
    let mut r = quick_xml::NsReader::from_reader(bytes);
    r.config_mut().expand_empty_elements = true;
    let mut out = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut roots = 0;
    loop {
        match r.read_event()? {
            Event::Start(e) => {
                let name = e.local_name().as_ref().to_owned();
                if stack.is_empty() {
                    roots += 1;
                    if name != root {
                        return Err("unexpected manifest root".into());
                    }
                }
                stack.push(name);
                if stack.len() > 64 {
                    return Err("manifest nesting exceeds limit".into());
                }
                let path = stack.join("/");
                let mut attributes = attrs(&e)?;
                if path == "Package/Resources/Resource" {
                    attributes.retain(|name, _| name != "xmlns" && !name.starts_with("xmlns:"));
                    for attribute in e.attributes() {
                        let attribute = attribute?;
                        let (namespace, local) = r.resolver().resolve_attribute(attribute.key);
                        if matches!(namespace, quick_xml::name::ResolveResult::Bound(ns)
                            if ns.as_ref() == "http://schemas.microsoft.com/appx/manifest/uap/windows10")
                            && matches!(local.as_ref(), "Scale" | "DXFeatureLevel")
                        {
                            let value = attributes.remove(attribute.key.as_ref()).ok_or("resource attribute missing")?;
                            if attributes.insert(local.as_ref().to_owned(), value).is_some() {
                                return Err("duplicate resource qualifier".into());
                            }
                        }
                    }
                }
                out.push((path, attributes));
            }
            Event::End(_) => {
                stack.pop().ok_or("malformed manifest")?;
            }
            Event::DocType(_) => return Err("manifest DTD is unsupported".into()),
            Event::Text(e) if stack.is_empty() && !e.as_ref().trim().is_empty() => {
                return Err("text outside manifest root".into());
            }
            Event::Eof => break,
            _ => {}
        }
        if out.len() > MAX_FILES {
            return Err("manifest exceeds element limit".into());
        }
    }
    if !stack.is_empty() || roots != 1 {
        return Err("malformed manifest".into());
    }
    Ok(out)
}
// ZIP item names are OPC URI names; manifests and installed paths are decoded
// names. Decode exactly once, before path validation and collision detection.

fn verifier_path(tool: Option<&str>) -> PathBuf {
    if let Some(tool) = tool { return tool.into(); }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let bundled = parent.join("makemsix");
            if bundled.is_file() { return bundled; }
        }
    }
    "makemsix".into()
}

pub(crate) fn verifier_available() -> bool {
    if check_verifier(None).is_err() { return false; }
    Command::new(verifier_path(None)).arg("-?").output()
        .is_ok_and(|result| result.status.code().is_some_and(|code| code != 126 && code != 127))
}

pub(crate) fn check_verifier(tool: Option<&str>) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let selected = verifier_path(tool);
    let tool = selected.to_str().ok_or("invalid verifier path")?;
    let executable = |path: &Path| {
        fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    let found = if tool.contains('/') {
        executable(Path::new(tool))
    } else {
        std::env::var_os("PATH").is_some_and(|paths| {
            std::env::split_paths(&paths).any(|dir| executable(&dir.join(tool)))
        })
    };
    if !found {
        return Err(
            "could not start Microsoft makemsix verifier: executable is missing or not executable"
                .into(),
        );
    }
    Ok(())
}

fn require_space(path: &Path, bytes: u64) -> Result<()> {
    let required = bytes
        .checked_add(DISK_RESERVE)
        .ok_or("disk size overflow")?;
    let available = fs2::available_space(path)?;
    if available < required {
        return Err(format!(
            "insufficient disk space: need {required} bytes, available {available}"
        )
        .into());
    }
    Ok(())
}

fn snapshot_archive(
    input: &Path,
    work: &Path,
    reserved: u64,
    control: &Cancellation,
) -> Result<(tempfile::NamedTempFile, String)> {
    let mut source = File::open(input)?;
    let expected = source.metadata()?.len();
    if expected > MAX_ARCHIVE {
        return Err("archive exceeds size limit".into());
    }
    require_space(
        work,
        expected.checked_add(reserved).ok_or("disk size overflow")?,
    )?;
    let mut snapshot = tempfile::NamedTempFile::new_in(work)?;
    control.stage("snapshotting", Some(expected));
    let (copied, hash) = control.copy_hashed(&mut (&mut source).take(expected + 1), &mut snapshot)?;
    if copied != expected {
        return Err("archive changed size while copying".into());
    }
    snapshot.flush()?;
    snapshot.rewind()?;
    Ok((snapshot, hash))
}

fn read_manifest(path: &Path) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    if file.metadata()?.len() > MAX_MANIFEST {
        return Err("manifest exceeds size limit".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_MANIFEST + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MANIFEST {
        return Err("manifest exceeds size limit".into());
    }
    Ok(bytes)
}

pub(crate) fn prepare(
    input: &Path,
    dest: &Path,
    allow_unsigned: bool,
    tool: Option<&str>,
    frameworks: &[String],
    embedded_resources_only: bool,
    accept_appx: bool,
) -> Result<()> {
    prepare_staged_format(
        input,
        dest,
        allow_unsigned,
        tool,
        frameworks,
        embedded_resources_only,
        None,
        &Cancellation::default(),
        accept_appx,
    )?
    .publish(dest)
}

pub(crate) struct PreparedPackage(tempfile::TempDir, Cancellation);
impl PreparedPackage {
    fn state(&self) -> Result<Installed> {
        Ok(serde_json::from_reader(File::open(
            self.0.path().join(STATE),
        )?)?)
    }
    fn save(&self, state: &Installed) -> Result<()> {
        let bytes = serde_json::to_vec(state)?;
        if bytes.len() as u64 > MAX_INSTALLED_METADATA {
            return Err("installed metadata exceeds limit".into());
        }
        fs::write(self.0.path().join(STATE), bytes)?;
        Ok(())
    }
    pub(crate) fn missing_frameworks(&self) -> Result<Vec<Requirement>> {
        let state = self.state()?;
        let mut graph = vec![(
            state.name.clone(),
            requirements(&xml_elements(
                &read_manifest(&self.0.path().join("app/AppxManifest.xml"))?,
                "Package",
            )?)?,
        )];
        for f in &state.frameworks {
            graph.push((
                f.name.clone(),
                requirements(&xml_elements(
                    &read_manifest(&self.0.path().join(&f.layout).join("AppxManifest.xml"))?,
                    "Package",
                )?)?,
            ));
        }
        validate_graph(&graph, &state.frameworks, false)
    }
    pub(crate) fn add_framework(
        &mut self,
        input: &Path,
        binding: &crate::store_delivery::Binding,
        requirement: &Requirement,
        tool: Option<&str>,
        control: &Cancellation,
    ) -> Result<()> {
        let mut state = self.state()?;
        if state.frameworks.len() >= MAX_FRAMEWORKS {
            return Err("framework graph exceeds limit".into());
        }
        let manifest = vec![(
            "Package/Identity".into(),
            BTreeMap::from([("Name".into(), state.name.clone()), ("ProcessorArchitecture".into(), state.architecture.clone())]),
        ), (
            "Package/Dependencies/PackageDependency".into(),
            BTreeMap::from([
                ("Name".into(), requirement.name.clone()),
                ("Publisher".into(), requirement.publisher.clone()),
                ("MinVersion".into(), requirement.minimum.clone()),
            ]),
        )];
        let closure_size = state
            .files
            .iter()
            .chain(state.frameworks.iter().flat_map(|f| &f.files))
            .chain(state.resources.iter().flat_map(|r| &r.files))
            .try_fold(0u64, |sum, f| {
                sum.checked_add(f.size).ok_or("installed size overflow")
            })?;
        // Extract in a private child so the common single-framework preparer can
        // retain its local numbering. Move the verified layout into this installation.
        let work = tempfile::tempdir_in(self.0.path())?;
        let mut prepared = prepare_frameworks(
            &manifest,
            &[input.to_str().ok_or("non-UTF-8 archive")?.into()],
            work.path(),
            false,
            tool,
            closure_size,
            0,
            Some(binding),
            true,
            control,
        )?;
        let mut framework = prepared.remove(0);
        let layout = format!("frameworks/{}", state.frameworks.len());
        fs::create_dir_all(self.0.path().join("frameworks"))?;
        fs::rename(
            work.path().join(&framework.layout),
            self.0.path().join(&layout),
        )?;
        framework.layout = layout;
        state.schema = state.schema.max(3);
        state.frameworks.push(framework);
        self.save(&state)
    }
    pub(crate) fn publish(self, dest: &Path) -> Result<()> {
        self.1.check()?;
        let state_path = self.0.path().join(STATE);
        let mut state: Installed = serde_json::from_reader(File::open(&state_path)?)?;
        self.missing_frameworks()?
            .is_empty()
            .then_some(())
            .ok_or("unresolved required framework dependency")?;
        if !state.finalized {
            state.finalized = true;
            fs::write(state_path, serde_json::to_vec(&state)?)?;
        }
        let vfs = runtime::vfs_paths(&state, &fs::canonicalize(self.0.path())?)?;
        if !vfs.is_empty() || !state.frameworks.is_empty() {
            let parent = dest.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
            let destination = fs::canonicalize(parent)?.join(dest.file_name().ok_or("invalid installation destination")?);
            runtime::windows_path(&destination)?;
        }
        self.1.check()?;
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            self.0.path(),
            rustix::fs::CWD,
            dest,
            rustix::fs::RenameFlags::NOREPLACE,
        )?;
        Ok(())
    }
}

pub(crate) fn prepare_staged_format(
    input: &Path,
    dest: &Path,
    allow_unsigned: bool,
    tool: Option<&str>,
    frameworks: &[String],
    embedded_resources_only: bool,
    store: Option<&crate::store_delivery::Binding>,
    control: &Cancellation,
    accept_appx: bool,
) -> Result<PreparedPackage> {
    prepare_staged_format_inner(input, dest, allow_unsigned, tool, frameworks, embedded_resources_only, store, control, accept_appx, None)
}

/// Only the Store acquisition boundary may transfer ownership of its private
/// archive. Caller-owned local inputs always use the snapshotting wrapper.
pub(crate) fn prepare_owned_store(
    input: tempfile::TempPath, dest: &Path, tool: Option<&str>,
    store: &crate::store_delivery::Binding, control: &Cancellation, accept_appx: bool,
) -> Result<PreparedPackage> {
    let path = input.to_path_buf();
    prepare_staged_format_inner(&path, dest, false, tool, &[], false, Some(store), control, accept_appx, Some(input))
}

fn prepare_staged_format_inner(
    input: &Path,
    dest: &Path,
    allow_unsigned: bool,
    tool: Option<&str>,
    frameworks: &[String],
    embedded_resources_only: bool,
    store: Option<&crate::store_delivery::Binding>,
    control: &Cancellation,
    accept_appx: bool,
    owned: Option<tempfile::TempPath>,
) -> Result<PreparedPackage> {
    if store.is_some() && (allow_unsigned || embedded_resources_only || !frameworks.is_empty()) {
        return Err("Store preparation does not accept local development options".into());
    }
    // Snapshots keep validation, SDK verification and extraction on identical
    // owned bytes, even if the caller replaces the source during preparation.
    if dest.symlink_metadata().is_ok() {
        return Err("installation destination already exists".into());
    }
    if !allow_unsigned {
        check_verifier(tool)?;
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let work = tempfile::Builder::new()
        .prefix(".xodus-bundle-verify-")
        .tempdir_in(parent)?;
    let (snapshot, hash) = if let Some(path) = owned {
        let hash = hash_file_controlled(&path, control)?;
        (tempfile::NamedTempFile::from_parts(File::open(&path)?, path), hash)
    } else { snapshot_archive(input, work.path(), 0, control)? };
    let mut package = package_archive::PackageArchive::open(
        &snapshot, &hash, work.path(), embedded_resources_only, store, control, accept_appx,
    )?;
    let app_size = package.application_size();
    let manifest = xml_elements(&package.manifest()?, "Package")?;
    if manifest.iter().any(|(n, _)| {
        n == "Package/Dependencies/MainPackageDependency"
            || (n == "Package/Properties/ResourcePackage"
                && matches!(package.format(), PackageFormat::AppxBundle))
    }) {
        return Err("required dependencies or resources are unsupported".into());
    }
    let ids: Vec<_> = manifest
        .iter()
        .filter(|(n, _)| n == "Package/Identity")
        .collect();
    let applications: Vec<_> = manifest
        .iter()
        .filter(|(n, _)| n == "Package/Applications/Application")
        .collect();
    if ids.len() != 1 || applications.len() != 1 {
        return Err("manifest must contain one identity and application".into());
    }
    let id = &ids[0].1;
    validate_version(required(id, "Version")?)?;
    validate_application_identity(package.application_identity(), id)?;
    let application = &applications[0].1;
    let architecture = required(id, "ProcessorArchitecture")?;
    let exe = required(application, "Executable")?;
    let relative_exe = safe_path(exe)?;
    let mut state = Installed {
        schema: if store.is_some() { 2 } else { 1 },
        package_format: Some(package.format()),
        store: store.map(|s| s.provenance.clone()),
        verification_policy: None,
        previous_installation_id: None,
        finalized: store.is_none(),
        name: required(id, "Name")?.into(),
        publisher: required(id, "Publisher")?.into(),
        version: required(id, "Version")?.into(),
        architecture: architecture.into(),
        application: required(application, "Id")?.into(),
        executable: relative_exe.to_string_lossy().into_owned(),
        layout: "app".into(),
        source_sha256: hash,
        unsigned_development: allow_unsigned,
        files: Vec::new(),
        frameworks: Vec::new(),
        embedded_resources_only,
        resources: Vec::new(),
        resource_bundle_sha256: None,
        verification_tool: if allow_unsigned {
            None
        } else {
            Some(verifier_path(tool).to_string_lossy().into_owned())
        },
    };
    let stage = tempfile::Builder::new()
        .prefix(".xodus-bundle-staging-")
        .tempdir_in(parent)?;
    if !allow_unsigned {
        package.verify(snapshot.path(), parent, work.path(), tool, control)?;
    }
    require_space(parent, app_size)?;
    state.frameworks = if store.is_some() {
        Vec::new()
    } else {
        prepare_frameworks(
            &manifest,
            frameworks,
            stage.path(),
            allow_unsigned,
            tool,
            app_size,
            app_size,
            None,
            matches!(state.package_format, Some(PackageFormat::Appx)),
            control,
        )?
    };
    if store.is_some() {
        if let Some(bundle) = package.resource_bundle().map(<[u8]>::to_vec) {
            state.resources = resources::prepare(
                &xml_elements(&bundle, "Bundle")?,
                stage.path(),
                &state,
                |member, root| package.extract_resource(member, root, work.path(), control),
            )?;
            if !state.resources.is_empty() {
                state.schema = 4;
                fs::write(stage.path().join("resource-bundle.xml"), &bundle)?;
                state.resource_bundle_sha256 = Some(format!("{:x}", Sha256::digest(&bundle)));
            }
        }
    }
    require_space(parent, app_size)?;
    let app = package.extract_application(&stage.path().join("app"), control)?;
    finish_layout(stage, app, state, exe, control)
}

/// Shared readiness policy consumes intact layouts, independent of their container.
fn finish_layout(
    stage: tempfile::TempDir,
    app: PreparedLayout,
    mut state: Installed,
    exe: &str,
    control: &Cancellation,
) -> Result<PreparedPackage> {
    if !state.resources.is_empty() && app.files.iter().any(|file| file.path == "resources.pri") {
        resources::validate_application_pri_bytes(&app.read("resources.pri", 64 * 1024 * 1024)?)?;
    }
    let layout = app.root;
    state.files = app.files;
    if matches!(state.package_format, Some(PackageFormat::Appx | PackageFormat::EAppxBundle | PackageFormat::EAppx)) {
        resources::validate_embedded_application(&state, &layout)?;
    }
    state.executable = resolve_executable(exe, &state.files)?;
    runtime::executable(&layout, &state.executable)?;
    fs::write(
        stage.path().join(".xodus-bundle-installation"),
        b"bundle-v1\n",
    )?;
    let serialized = serde_json::to_vec(&state)?;
    if serialized.len() as u64 > MAX_INSTALLED_METADATA {
        return Err("installed metadata exceeds size limit".into());
    }
    let mut f = File::create(stage.path().join(STATE))?;
    f.write_all(&serialized)?;
    f.flush()?;
    Ok(PreparedPackage(stage, control.clone()))
}
// Resolve only inventory names, never a host-filesystem guess or renamed payload.
fn resolve_executable(declared: &str, files: &[InstalledFile]) -> Result<String> {
    let wanted = runtime::case_key(&safe_path(declared)?.to_string_lossy());
    let mut matches = files.iter().filter(|file| runtime::case_key(&file.path) == wanted);
    let selected = matches.next().ok_or("manifest executable is missing from inventory")?;
    if matches.next().is_some() {
        return Err("ambiguous manifest executable".into());
    }
    safe_path(&selected.path)?;
    Ok(selected.path.clone())
}

fn hash_file(path: &Path) -> Result<String> {
    hash_file_controlled(path, &Cancellation::default())
}
fn hash_file_controlled(path: &Path, control: &Cancellation) -> Result<String> {
    let file = File::open(path)?;
    if file.metadata()?.len() > MAX_ARCHIVE {
        return Err("installed file exceeds size limit".into());
    }
    control.stage("hashing", Some(file.metadata()?.len()));
    hash_file_contents(file, control)
}
fn hash_file_contents(file: File, control: &Cancellation) -> Result<String> {
    let mut file = file.take(MAX_ARCHIVE + 1);
    let mut total = 0u64;
    let mut digest = Sha256::new();
    let mut buf = [0u8; 256 * 1024];
    loop {
        control.check()?;
        let count = file.read(&mut buf)?;
        if count == 0 {
            break;
        }
        total += count as u64;
        if total > MAX_ARCHIVE {
            return Err("installed file exceeds size limit".into());
        }
        digest.update(&buf[..count]);
        control.advance(count as u64);
    }
    Ok(format!("{:x}", digest.finalize()))
}
fn launch_inner(source: &Path, wine: &str) -> Result<u8> {
    let (command, state) = validated_launch(source, wine)?;
    execute_bundle(command, source, &state)
}

fn execute_bundle(mut command: Command, source: &Path, state: &Installed) -> Result<u8> {
    if matches!(state.package_format, Some(PackageFormat::Appx | PackageFormat::EAppxBundle | PackageFormat::EAppx)) {
        session_contexts(source.to_str().ok_or("non-UTF-8 installation path")?, state)?;
    }
    use std::os::unix::process::ExitStatusExt;
    let status = command.status()?;
    Ok(status.code().map(|n| n.clamp(0, 255) as u8)
        .unwrap_or_else(|| (128 + status.signal().unwrap_or(1)).min(255) as u8))
}

/// Read-only Store readiness, using exactly the validation required by launch.
/// Never starts Wine, accesses credentials, or treats local unsigned input as Store state.
pub(crate) fn inspect(source: &str) -> Result<serde_json::Value> {
    let (_, state) = validated_launch(Path::new(source), "/must-not-execute")?;
    store_identity(&state)
}

pub(crate) fn inspect_package(source: &str) -> Result<serde_json::Value> {
    let (_, state) = validated_launch(Path::new(source), "/must-not-execute")?;
    package_identity(&state)
}

pub(crate) fn prepare_package_launch(source: &str) -> Result<serde_json::Value> {
    let (_, state) = validated_launch(Path::new(source), "/must-not-execute")?;
    let installation = package_identity(&state)?;
    let context = session_contexts(source, &state)?;
    Ok(serde_json::json!({"schema":1,"protocol":"package-launch-v1","installation":installation,"sessionContexts":context}))
}

pub(crate) fn launch_package(source: &str, wine: &str, expected: &str) -> ExitCode {
    launch_bound(source, wine, expected, package_identity)
}

fn installation_identity(state: &Installed) -> Result<serde_json::Value> {
    // Omitting the field on legacy metadata preserves its canonical hash.
    let installation_id = format!("{:x}", Sha256::digest(serde_json::to_vec(state)?));
    let store = state.store.as_ref();
    Ok(serde_json::json!({"schema":1,"packageFormat":state.package_format.unwrap_or(PackageFormat::AppxBundle),
        "productId":store.map(|s| &s.product),"contentId":store.map(|s| &s.content_id),
        "installationId":installation_id,"previousInstallationId":state.previous_installation_id,"packageFullName":store.map(|s| &s.package_full_name),
        "packageName":state.name,"applicationId":state.application,"publisher":state.publisher,
        "version":state.version,"architecture":state.architecture,
        "frameworkCount":state.frameworks.len(),"resourceCount":state.resources.len()}))
}

fn store_identity(state: &Installed) -> Result<serde_json::Value> {
    state.store.as_ref().ok_or("Store installation provenance missing")?;
    if state.unsigned_development || state.embedded_resources_only {
        return Err("development installation is not Store-ready".into());
    }
    installation_identity(state)
}

fn package_identity(state: &Installed) -> Result<serde_json::Value> {
    let mut identity = installation_identity(state)?;
    if let Some(policy) = &state.verification_policy {
        identity["verificationPolicy"] = policy.clone().into();
        identity["publisherSignatureVerified"] = false.into();
    }
    identity["ready"] = true.into();
    identity["storeReady"] = state.store.is_some().into();
    identity["unsignedDevelopment"] = state.unsigned_development.into();
    Ok(identity)
}

/// One verified state supplies both the identity check and the actual invocation.
pub(crate) fn launch_store(source: &str, wine: &str, expected: &str) -> ExitCode {
    launch_bound(source, wine, expected, store_identity)
}

fn launch_bound(source: &str, wine: &str, expected: &str, identity: fn(&Installed) -> Result<serde_json::Value>) -> ExitCode {
    let launch = || -> Result<u8> {
        let (command, state) = validated_launch(Path::new(source), wine)?;
        if identity(&state)?["installationId"].as_str() != Some(expected) {
            return Err("Bundle launch installation identity changed".into());
        }
        execute_bundle(command, Path::new(source), &state)
    };
    match launch() { Ok(code) => ExitCode::from(code), Err(error) => fail(error) }
}

/// Producer-owned session policy from files already covered by Store validation.
/// No credentials, executable paths or framework policy cross the launcher boundary.
pub(crate) fn prepare_launch(source: &str) -> Result<serde_json::Value> {
    let (_, state) = validated_launch(Path::new(source), "/must-not-execute")?;
    let installation = store_identity(&state)?;
    let context = session_contexts(source, &state)?;
    Ok(serde_json::json!({"schema":1,"protocol":"store-bundle-launch-v1","installation":installation,"sessionContexts":context}))
}

fn session_contexts(source: &str, state: &Installed) -> Result<serde_json::Value> {
    let root = fs::canonicalize(Path::new(source).join("app"))?;
    let executable = safe_path(&state.executable)?;
    let parent = executable.parent().ok_or("executable directory missing")?;

    let mut title = None;
    let mut client: Option<String> = None;
    let mut seen = HashSet::new();
    for directory in [Path::new(""), parent] {
        let candidate = directory.join("xboxservices.config").to_string_lossy().replace('\\', "/");
        if !seen.insert(candidate.to_ascii_lowercase()) { continue; }
        let matches: Vec<_> = state.files.iter().filter(|item| item.path.eq_ignore_ascii_case(&candidate)).collect();
        if matches.len() > 1 { return Err("ambiguous Xbox session configuration".into()); }
        if let Some(item) = matches.first() {
            let bytes = read_manifest(&root.join(safe_path(&item.path)?))?;
            if bytes.len() > 65536 { return Err("Xbox session configuration exceeds limit".into()); }
            // Store packages may ship JSON with a UTF-8 BOM. Ignore only that
            // encoding marker; keep the inventoried file bytes and validation intact.
            let json = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
            let value: serde_json::Value = serde_json::from_slice(json)?;
            let parsed = match &value["TitleId"] {
                serde_json::Value::Number(number) => number.as_u64().and_then(|n| u32::try_from(n).ok()),
                serde_json::Value::String(text) if !text.is_empty() && text.len() <= 10 && text.is_ascii() => {
                    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                        if hex.bytes().all(|b| b.is_ascii_hexdigit()) {u32::from_str_radix(hex, 16).ok()} else {None}
                    } else if text.bytes().all(|b| b.is_ascii_hexdigit()) {
                        text.parse::<u32>().ok().or_else(||u32::from_str_radix(text,16).ok())
                    } else {None}
                },
                _ => None,
            }.filter(|n| *n > 0).ok_or("invalid Xbox session TitleId")?;
            if title.is_some_and(|previous| previous != parsed) {return Err("conflicting Xbox session TitleId".into());}
            title=Some(parsed);
            if let Some(value)=value.get("ClientId") {
                let declared=value.as_str().filter(|s| s.len()==16 && s.bytes().all(|b|b.is_ascii_hexdigit()) && s.bytes().any(|b|b!=b'0'))
                    .ok_or("invalid Xbox session ClientId")?;
                if client.as_ref().is_some_and(|previous| !previous.eq_ignore_ascii_case(declared)) {return Err("conflicting Xbox session ClientId".into());}
                if client.is_none() {client=Some(declared.to_string());}
            }
        }
    }
    let mut context=Vec::new();
    if let Some(title)=title {
        let package=format!("{}_{}",state.name,crate::store_delivery::publisher_id(&state.publisher));
        let entry = match client {
            Some(client)=>serde_json::json!({"package":package,"title":title,"client":client,"credential_mode":"app-scoped"}),
            None=> {
                let client = xodus::package_identity::package_client(&package).ok_or("invalid package Xbox identity")?;
                // Keep an explicit account-only lease for the legacy save API.
                // Service access uses the package's own MSA identity, and the
                // runtime must verify the resulting issuer title claim.
                context.push(serde_json::json!({"package":package,"title":title,"client":client,"credential_mode":"app-scoped"}));
                serde_json::json!({"package":package,"title":title,"credential_mode":"user-only"})
            },
        };
        context.push(entry);
    }
    Ok(serde_json::to_value(context)?)
}

fn validated_launch(source: &Path, wine: &str) -> Result<(Command, Installed)> {
    let mut marker = Vec::new();
    File::open(source.join(".xodus-bundle-installation"))?
        .take(32)
        .read_to_end(&mut marker)?;
    if marker != b"bundle-v1\n" {
        return Err("invalid installed bundle marker".into());
    }
    let state_file = File::open(source.join(STATE))?;
    if state_file.metadata()?.len() > MAX_INSTALLED_METADATA {
        return Err("installed metadata exceeds limit".into());
    }
    let mut data = Vec::new();
    state_file.take(MAX_INSTALLED_METADATA + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_INSTALLED_METADATA {
        return Err("installed metadata exceeds limit".into());
    }
    let s: Installed = serde_json::from_slice(&data)?;
    let encrypted = matches!(s.package_format, Some(PackageFormat::EAppxBundle | PackageFormat::EAppx));
    if encrypted != matches!(s.schema, 5 | 6)
        || (encrypted && (s.store.is_none() || s.verification_policy.as_deref() != Some("microsoft-delivery") || s.verification_tool.is_some() || s.unsigned_development || s.embedded_resources_only))
        || (!encrypted && s.verification_policy.is_some())
        || !matches!(s.schema, 1 | 2 | 3 | 4 | 5 | 6)
        || (matches!(s.schema, 2 | 3 | 4)
            && (s.store.is_none()
                || s.verification_tool.as_ref().is_none_or(|s| s.is_empty())
                || s.unsigned_development
                || s.embedded_resources_only
                || (s.schema == 2 && !s.frameworks.is_empty())))
        || (s.schema == 1 && s.store.is_some())
        || (!matches!(s.schema, 4 | 6) && !s.resources.is_empty())
        || (matches!(s.schema, 4 | 6) && (s.resources.is_empty() || s.resource_bundle_sha256.is_none()))
        || (!matches!(s.schema, 4 | 6) && s.resource_bundle_sha256.is_some())
        || !s.finalized
        || s.layout != "app"
        || s.name.is_empty()
        || s.publisher.is_empty()
        || s.version.is_empty()
        || s.application.is_empty()
        || !(["x64", "neutral"].iter().any(|a| s.architecture.eq_ignore_ascii_case(a))
            || (matches!(s.package_format, Some(PackageFormat::EAppx)) && s.architecture.eq_ignore_ascii_case("x86")))
        || s.source_sha256.len() != 64
        || !s.source_sha256.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("invalid installed bundle metadata".into());
    }
    validate_version(&s.version)?;
    if let Some(provenance) = &s.store {
        let appx = matches!(s.package_format, Some(PackageFormat::Appx | PackageFormat::EAppx));
        let parts: Vec<_> = provenance.package_full_name.split('_').collect();
        if parts.get(3).copied() != Some(if appx { "" } else { "~" })
            || (appx && (parts.get(1).copied() != Some(s.version.as_str())
                || parts.get(2).copied() != Some(s.architecture.as_str()))) {
            return Err("installed Store bundle provenance mismatch".into());
        }
        crate::store_delivery::validate_provenance(
            provenance,
            &s.source_sha256,
            &s.name,
            &s.publisher,
        )
        .map_err(|e| e.to_string())?;
    }
    safe_path(&s.executable)?;
    let base = fs::canonicalize(source)?;
    let root = fs::canonicalize(source.join("app"))?;
    if root != base.join("app") || !root.join("AppxManifest.xml").is_file() {
        return Err("installed application layout is missing or unsafe".into());
    }
    if s.files.is_empty() || s.files.len() > MAX_FILES {
        return Err("invalid installed file inventory".into());
    }
    let mut names = HashSet::new();
    let mut total = 0u64;
    for item in &s.files {
        total = total
            .checked_add(item.size)
            .ok_or("installed size overflow")?;
        if item.size > MAX_ARCHIVE
            || total > MAX_CONTENT
            || item.sha256.len() != 64
            || !item.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("invalid installed file inventory".into());
        }
        safe_path(&item.path)?;
        if !names.insert(runtime::case_key(&item.path)) {
            return Err("duplicate installed file".into());
        }
    }
    validation::validate_files(
        &root,
        &s.files,
        "installed application file is missing or changed",
    )?;
    if !names.contains(&runtime::case_key(&s.executable)) || !names.contains("APPXMANIFEST.XML") {
        return Err("installed file inventory is incomplete".into());
    }
    let file = runtime::executable(&root, &s.executable)?;
    let installed_manifest =
        xml_elements(&read_manifest(&root.join("AppxManifest.xml"))?, "Package")?;
    let declared_executables: Vec<_> = installed_manifest.iter()
        .filter(|(name, _)| name == "Package/Applications/Application")
        .collect();
    if declared_executables.len() != 1
        || resolve_executable(required(&declared_executables[0].1, "Executable")?, &s.files)? != s.executable
    {
        return Err("installed executable does not match manifest inventory".into());
    }
    if s.store.is_some() || matches!(s.package_format, Some(PackageFormat::Appx | PackageFormat::EAppxBundle | PackageFormat::EAppx)) {
        let ids: Vec<_> = installed_manifest
            .iter()
            .filter(|(n, _)| n == "Package/Identity")
            .collect();
        let apps: Vec<_> = installed_manifest
            .iter()
            .filter(|(n, _)| n == "Package/Applications/Application")
            .collect();
        if ids.len() != 1
            || apps.len() != 1
            || required(&ids[0].1, "Name")? != s.name
            || required(&ids[0].1, "Publisher")? != s.publisher
            || required(&ids[0].1, "Version")? != s.version
            || required(&ids[0].1, "ProcessorArchitecture")? != s.architecture
            || required(&apps[0].1, "Id")? != s.application
            || (s.store.is_some() && matches!(s.package_format, Some(PackageFormat::Appx | PackageFormat::EAppx))
                && ids[0].1.get("ResourceId").is_some_and(|value| !value.is_empty()))
        {
            return Err("installed Store application identity mismatch".into());
        }
    }
    let mut graph = vec![(s.name.clone(), requirements(&installed_manifest)?)];
    if s.frameworks.len() > MAX_FRAMEWORKS {
        return Err("framework graph exceeds limit".into());
    }
    let closure_size = s
        .files
        .iter()
        .chain(s.frameworks.iter().flat_map(|f| &f.files))
        .chain(s.resources.iter().flat_map(|r| &r.files))
        .try_fold(0u64, |sum, f| {
            sum.checked_add(f.size).ok_or("installed size overflow")
        })?;
    if closure_size > MAX_CONTENT {
        return Err("framework closure exceeds expanded size limit".into());
    }
    let mut command = Command::new(wine);
    let mut paths = Vec::new();
    if !s.frameworks.is_empty() {
        for (index, framework) in s.frameworks.iter().enumerate() {
            let expected = format!("frameworks/{index}");
            if framework.layout != expected
                || framework.name.is_empty()
                || framework.publisher.is_empty()
                || framework.source_sha256.len() != 64
                || !framework
                    .source_sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit())
                || !framework_architecture_matches(&s.architecture, &framework.architecture)
            {
                return Err("invalid installed framework metadata".into());
            }
            validate_version(&framework.version)?;
            let path = fs::canonicalize(base.join(&framework.layout))?;
            if path != base.join(&framework.layout) {
                return Err("unsafe framework layout".into());
            }
            validate_inventory(&path, &framework.files)?;
            let bytes = read_manifest(&path.join("AppxManifest.xml"))?;
            let elements = xml_elements(&bytes, "Package")?;
            let ids: Vec<_> = elements
                .iter()
                .filter(|(n, _)| n == "Package/Identity")
                .collect();
            if ids.len() != 1
                || !framework_property(&bytes)?
                || required(&ids[0].1, "Name")? != framework.name
                || required(&ids[0].1, "Publisher")? != framework.publisher
                || required(&ids[0].1, "Version")? != framework.version
                || required(&ids[0].1, "ProcessorArchitecture")? != framework.architecture
                || elements.iter().any(|(n, _)| {
                    n == "Package/Dependencies/MainPackageDependency"
                        || (s.schema < 3 && !matches!(s.package_format, Some(PackageFormat::Appx | PackageFormat::EAppx)) && n == "Package/Dependencies/PackageDependency")
                        || n == "Package/Properties/ResourcePackage"
                })
            {
                return Err("installed framework identity mismatch".into());
            }
            if s.schema >= 3 {
                let provenance = framework
                    .store
                    .as_ref()
                    .ok_or("framework provenance missing")?;
                crate::store_delivery::validate_provenance(
                    provenance,
                    &framework.source_sha256,
                    &framework.name,
                    &framework.publisher,
                )?;
                let parts: Vec<_> = provenance.package_full_name.split('_').collect();
                if parts[1] != framework.version
                    || parts[2] != framework.architecture
                    || !parts[3].is_empty()
                    || s.store.as_ref().is_none_or(|app| {
                        app.product != provenance.product
                            || app.sku != provenance.sku
                            || app.category_id != provenance.category_id
                            || app.bundle_id != provenance.bundle_id
                    })
                {
                    return Err("framework provenance mismatch".into());
                }
            } else if framework.store.is_some() {
                return Err("unexpected framework provenance".into());
            }
            graph.push((framework.name.clone(), requirements(&elements)?));
            paths.push(runtime::windows_path(&path)?);
        }
    }
    paths.extend(runtime::vfs_paths(&s, &base)?);
    if !paths.is_empty() {
        if let Some(existing) = std::env::var_os("WINEPATH") {
            paths.push(existing.into_string().map_err(|_| "non-UTF-8 WINEPATH")?);
        }
        let winepath = paths.join(";");
        if winepath.encode_utf16().count() > 32767 {
            return Err("package runtime paths exceed Wine path limit".into());
        }
        command.env("WINEPATH", winepath);
    }
    validate_graph(&graph, &s.frameworks, true)?;
    if matches!(s.package_format, Some(PackageFormat::Appx | PackageFormat::EAppxBundle | PackageFormat::EAppx)) {
        package_archive::validate_standalone_manifest(&read_manifest(&root.join("AppxManifest.xml"))?)?;
        if matches!(s.package_format, Some(PackageFormat::Appx | PackageFormat::EAppx)) && (!s.resources.is_empty() || s.resource_bundle_sha256.is_some()) {
            return Err("unsupported standalone APPX resource evidence".into());
        }
        resources::validate_embedded_application(&s, &root)?;
    }
    resources::configure_run(&s, &base, &mut command)?;
    // Only a fully validated installation declares its mode. Wine binds this
    // process-scoped metadata to the exact application identity and manifest;
    // it conveys neither publisher-signature verification nor Store licensing.
    let manifest = s.files.iter().find(|item| runtime::case_key(&item.path) == "APPXMANIFEST.XML")
        .ok_or("application manifest missing from inventory")?;
    let full_name = format!("{}_{}_{}__{}", s.name, s.version, s.architecture,
        crate::store_delivery::publisher_id(&s.publisher));
    command.env("WINE_APPX_LAUNCH_MODE", if s.unsigned_development { "development" } else { "normal" })
        .env("WINE_APPX_LAUNCH_PACKAGE", full_name)
        .env("WINE_APPX_LAUNCH_ROOT", runtime::windows_path(&root)?)
        .env("WINE_APPX_LAUNCH_MANIFEST_SHA256", &manifest.sha256);
    command.env_remove("NEXUS_UWP_STORE_PRODUCT_ID");
    if let Some(store) = &s.store {
        command.env("NEXUS_UWP_STORE_PRODUCT_ID", &store.product);
    }
    command.arg(file).current_dir(root);
    Ok((command, s))
}

fn validate_inventory(root: &Path, files: &[InstalledFile]) -> Result<()> {
    if files.is_empty() || files.len() > MAX_FILES {
        return Err("invalid framework inventory".into());
    }
    let mut names = HashSet::new();
    let mut total = 0u64;
    for item in files {
        total = total
            .checked_add(item.size)
            .ok_or("installed size overflow")?;
        if total > MAX_CONTENT || item.size > MAX_ARCHIVE || !names.insert(runtime::case_key(&item.path))
        {
            return Err("invalid framework inventory".into());
        }
        safe_path(&item.path)?;
    }
    validation::validate_files(root, files, "installed framework file is missing or changed")?;
    if !names.contains("APPXMANIFEST.XML") {
        return Err("framework manifest missing from inventory".into());
    }
    Ok(())
}

fn version_tuple(value: &str) -> Result<[u16; 4]> {
    validate_version(value)?;
    let mut result = [0; 4];
    for (i, part) in value.split('.').enumerate() {
        result[i] = part.parse()?;
    }
    Ok(result)
}

fn framework_property(bytes: &[u8]) -> Result<bool> {
    package_property(bytes, "Framework")
}
fn package_property(bytes: &[u8], property: &str) -> Result<bool> {
    let mut reader = Reader::from_reader(bytes);
    reader.config_mut().trim_text(true);
    let mut stack = Vec::new();
    let mut value = false;
    loop {
        match reader.read_event()? {
            Event::Start(e) => stack.push(e.local_name().as_ref().to_owned()),
            Event::End(_) => {
                stack.pop();
            }
            Event::Text(e) if stack.as_slice() == ["Package", "Properties", property] => {
                value = e.as_ref() == "true";
            }
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(value)
}

fn prepare_frameworks(
    manifest: &[(String, BTreeMap<String, String>)],
    inputs: &[String],
    stage: &Path,
    allow_unsigned: bool,
    tool: Option<&str>,
    existing_or_pending_layout_size: u64,
    pending_application_space: u64,
    binding: Option<&crate::store_delivery::Binding>,
    transitive: bool,
    control: &Cancellation,
) -> Result<Vec<InstalledFramework>> {
    let dependencies: Vec<_> = manifest
        .iter()
        .filter(|(n, _)| n == "Package/Dependencies/PackageDependency")
        .map(|(_, a)| a)
        .collect();
    if inputs.len() > MAX_FRAMEWORKS {
        return Err("framework graph exceeds limit".into());
    }
    let mut graph = vec![(
        manifest.iter().find(|(path, _)| path == "Package/Identity")
            .and_then(|(_, id)| id.get("Name"))
            .cloned().unwrap_or_else(|| "application".into()),
        requirements(manifest)?,
    )];
    // Existing layouts already reduce the available space on this filesystem.
    let mut closure_size = existing_or_pending_layout_size;
    let mut frameworks = Vec::new();
    for input in inputs {
        let work = tempfile::tempdir_in(stage)?;
        let mut archive = package_archive::FrameworkArchive::open(
            Path::new(input), work.path(), pending_application_space, control,
        )?;
        let expanded = archive.expanded;
        let hash = archive.sha256.clone();
        if expanded
            .checked_add(closure_size)
            .is_none_or(|n| n > MAX_CONTENT)
        {
            return Err("framework closure exceeds expanded size limit".into());
        }
        let xml = archive.manifest()?;
        let elements = xml_elements(&xml, "Package")?;
        if !framework_property(&xml)?
            || elements.iter().any(|(n, _)| {
                (!transitive && n == "Package/Dependencies/PackageDependency")
                    || n == "Package/Dependencies/MainPackageDependency"
                    || n == "Package/Properties/ResourcePackage"
            })
        {
            return Err("unsupported framework or transitive dependency".into());
        }
        let ids: Vec<_> = elements
            .iter()
            .filter(|(n, _)| n == "Package/Identity")
            .collect();
        if ids.len() != 1 {
            return Err("invalid framework identity".into());
        }
        let id = &ids[0].1;
        let name = required(id, "Name")?;
        let publisher = required(id, "Publisher")?;
        let version = required(id, "Version")?;
        let arch = required(id, "ProcessorArchitecture")?;
        let actual = version_tuple(version)?;
        if let Some(binding) = binding {
            let parts: Vec<_> = binding.provenance.package_full_name.split('_').collect();
            if hash != binding.provenance.sha256
                || name != binding.name
                || version != binding.version
                || crate::store_delivery::publisher_id(publisher) != binding.publisher_id
                || parts.get(2).copied() != Some(arch)
                || parts.get(3).copied() != Some("")
            {
                return Err("framework delivery identity mismatch".into());
            }
        }
        let application_architecture = required(&manifest.iter().find(|(path, _)| path == "Package/Identity").ok_or("application identity missing")?.1, "ProcessorArchitecture")?;
        if !framework_architecture_matches(application_architecture, arch)
        {
            return Err("incompatible framework architecture".into());
        }
        let matches: Vec<_> = dependencies
            .iter()
            .filter(|d| d.get("Name").is_some_and(|n| n.eq_ignore_ascii_case(name)))
            .collect();
        if ((!transitive || binding.is_some())
            && (matches.len() != 1
                || required(matches[0], "Publisher")? != publisher
                || actual < version_tuple(required(matches[0], "MinVersion")?)?))
            || frameworks
                .iter()
                .any(|f: &InstalledFramework| f.name.eq_ignore_ascii_case(name))
        {
            return Err("framework identity, publisher or version mismatch".into());
        }
        if !allow_unsigned {
            require_space(
                stage,
                expanded.checked_add(pending_application_space).ok_or("disk size overflow")?,
            )?;
            let verification = tempfile::tempdir_in(stage)?;
            archive.verify(verification.path(), tool, control)?;
        }
        require_space(
            stage,
            expanded.checked_add(pending_application_space).ok_or("disk size overflow")?,
        )?;
        let layout = format!("frameworks/{}", frameworks.len());
        let root = stage.join(&layout);
        let prepared = archive.extract(&root, control)?;
        graph.push((name.into(), requirements(&elements)?));
        closure_size = closure_size.checked_add(expanded).ok_or("framework size overflow")?;
        frameworks.push(InstalledFramework {
            store: binding.map(|b| b.provenance.clone()),
            name: name.into(),
            publisher: publisher.into(),
            version: version.into(),
            architecture: arch.into(),
            layout,
            source_sha256: hash,
            files: prepared.files,
        });
    }
    if transitive && binding.is_none() {
        validate_graph(&graph, &frameworks, true)?;
    } else if frameworks.len() != dependencies.len() {
        return Err("unresolved required framework dependency".into());
    }
    Ok(frameworks)
}

/// Compatible-neutral packages use the existing x64 execution default. An x86
/// package needs x86 (or neutral) frameworks even on an x64 WoW64 host.
pub(crate) fn framework_architecture_matches(application: &str, framework: &str) -> bool {
    let architecture = if application.eq_ignore_ascii_case("x86") { "x86" } else { "x64" };
    framework.eq_ignore_ascii_case("neutral") || framework.eq_ignore_ascii_case(architecture)
}

pub(crate) const MAX_FRAMEWORKS: usize = 32;
#[derive(Clone)]
pub(crate) struct Requirement {
    pub name: String,
    pub publisher: String,
    pub minimum: String,
}
fn requirements(manifest: &[(String, BTreeMap<String, String>)]) -> Result<Vec<Requirement>> {
    let mut result = Vec::new();
    let mut names = HashSet::new();
    for (_, attrs) in manifest
        .iter()
        .filter(|(n, _)| n == "Package/Dependencies/PackageDependency")
    {
        let name = required(attrs, "Name")?;
        if !names.insert(name.to_lowercase()) || result.len() >= MAX_FRAMEWORKS {
            return Err("ambiguous or excessive framework requirements".into());
        }
        let minimum = required(attrs, "MinVersion")?;
        version_tuple(minimum)?;
        result.push(Requirement {
            name: name.into(),
            publisher: required(attrs, "Publisher")?.into(),
            minimum: minimum.into(),
        });
    }
    Ok(result)
}
/// Validate edges from actual manifests, including reachability and cycles.
/// Missing nodes are returned only while Store staging is still private.
fn validate_graph(
    graph: &[(String, Vec<Requirement>)],
    frameworks: &[InstalledFramework],
    complete: bool,
) -> Result<Vec<Requirement>> {
    let mut selected = BTreeMap::new();
    for framework in frameworks {
        if selected
            .insert(framework.name.to_lowercase(), framework)
            .is_some()
        {
            return Err("duplicate installed framework".into());
        }
    }
    let mut required_nodes: BTreeMap<String, Requirement> = BTreeMap::new();
    for (_, edges) in graph {
        for edge in edges {
            let key = edge.name.to_lowercase();
            if let Some(old) = required_nodes.get_mut(&key) {
                if old.publisher != edge.publisher {
                    return Err("conflicting framework publishers".into());
                }
                if version_tuple(&edge.minimum)? > version_tuple(&old.minimum)? {
                    old.minimum = edge.minimum.clone();
                }
            } else {
                required_nodes.insert(key, edge.clone());
            }
        }
    }
    if required_nodes.len() > MAX_FRAMEWORKS {
        return Err("framework graph exceeds limit".into());
    }
    let mut missing = Vec::new();
    for (key, requirement) in &required_nodes {
        if let Some(actual) = selected.get(key) {
            if actual.publisher != requirement.publisher
                || version_tuple(&actual.version)? < version_tuple(&requirement.minimum)?
            {
                return Err("installed framework dependency mismatch".into());
            }
        } else {
            missing.push(requirement.clone());
        }
    }
    fn visit(
        node: &str,
        graph: &[(String, Vec<Requirement>)],
        active: &mut HashSet<String>,
        seen: &mut HashSet<String>,
    ) -> Result<()> {
        let key = node.to_lowercase();
        if active.contains(&key) {
            return Err("cyclic framework dependencies".into());
        }
        if seen.contains(&key) {
            return Ok(());
        }
        active.insert(key.clone());
        if let Some((_, edges)) = graph
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(node))
        {
            for edge in edges {
                visit(&edge.name, graph, active, seen)?;
            }
        }
        active.remove(&key);
        seen.insert(key);
        Ok(())
    }
    let mut seen = HashSet::new();
    visit(&graph[0].0, graph, &mut HashSet::new(), &mut seen)?;
    if selected.keys().any(|key| !seen.contains(key)) || (complete && !missing.is_empty()) {
        return Err("installed framework dependencies are unresolved".into());
    }
    Ok(missing)
}

#[cfg(test)]
mod size_tests {
    use super::*;

    #[test]
    fn game_sized_files_reach_streaming_integrity_checks() {
        let file = tempfile::NamedTempFile::new().unwrap();
        file.as_file().set_len(56_649_262_951).unwrap();
        let control = Cancellation::default();
        control.cancel();
        assert_eq!(
            hash_file_controlled(file.path(), &control).unwrap_err().to_string(),
            "installation-interrupted"
        );
        file.as_file().set_len(MAX_ARCHIVE + 1).unwrap();
        assert_eq!(
            hash_file_controlled(file.path(), &Cancellation::default()).unwrap_err().to_string(),
            "installed file exceeds size limit"
        );
    }
}
