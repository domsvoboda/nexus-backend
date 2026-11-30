//! Local bundle preparation is independent of Store licensing and XVD handling.
use quick_xml::{
    Reader,
    events::{BytesStart, Event},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File},
    io::{Cursor, Read, Write},
    path::{Component, Path, PathBuf},
    process::{Command, ExitCode},
};
use zip::ZipArchive;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAX_ARCHIVE: u64 = 512 * 1024 * 1024;
const MAX_CONTENT: u64 = 2 * 1024 * 1024 * 1024;
const MAX_MANIFEST: u64 = 1024 * 1024;
const MAX_FILES: usize = 10000;
const STATE: &str = ".xodus-bundle.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Installed {
    schema: u32,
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
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstalledFramework {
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
) -> ExitCode {
    match prepare(
        Path::new(input),
        Path::new(destination),
        allow_unsigned,
        tool,
        frameworks,
        embedded_resources_only,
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
    let mut r = Reader::from_reader(bytes);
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
                out.push((stack.join("/"), attrs(&e)?));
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
fn validate_archive<R: Read + std::io::Seek>(zip: &mut ZipArchive<R>) -> Result<u64> {
    if zip.len() > MAX_FILES {
        return Err("archive exceeds file count limit".into());
    }
    let mut total = 0u64;
    let mut names = HashSet::new();
    for i in 0..zip.len() {
        let mut f = zip.by_index(i)?;
        if f.encrypted() {
            return Err("encrypted archive entry is unsupported".into());
        }
        let n = f.name().trim_end_matches('/');
        let path = safe_path(n)?;
        if !names.insert(path.to_string_lossy().to_lowercase()) {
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
        let expected = f.size();
        let copied = std::io::copy(&mut (&mut f).take(expected + 1), &mut std::io::sink())?;
        if copied != expected {
            return Err("archive entry size does not match its declared size".into());
        }
    }
    Ok(total)
}
fn read_entry<R: Read + std::io::Seek>(
    zip: &mut ZipArchive<R>,
    name: &str,
    limit: u64,
) -> Result<Vec<u8>> {
    let f = zip.by_name(name)?;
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
fn prepare(
    input: &Path,
    dest: &Path,
    allow_unsigned: bool,
    tool: Option<&str>,
    frameworks: &[String],
    embedded_resources_only: bool,
) -> Result<()> {
    let file = File::open(input)?;
    if file.metadata()?.len() > MAX_ARCHIVE {
        return Err("bundle exceeds size limit".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_ARCHIVE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_ARCHIVE {
        return Err("bundle exceeds size limit".into());
    }
    let hash = format!("{:x}", Sha256::digest(&bytes));
    let mut outer = ZipArchive::new(Cursor::new(&bytes))?;
    validate_archive(&mut outer)?;
    let bundle = xml_elements(
        &read_entry(
            &mut outer,
            "AppxMetadata/AppxBundleManifest.xml",
            MAX_MANIFEST,
        )?,
        "Bundle",
    )?;
    let ids: Vec<_> = bundle
        .iter()
        .filter(|(n, _)| n == "Bundle/Identity")
        .collect();
    if ids.len() != 1 {
        return Err("ambiguous bundle identity".into());
    }
    let identity = &ids[0].1;
    let name = required(identity, "Name")?;
    let publisher = required(identity, "Publisher")?;
    validate_version(required(identity, "Version")?)?;
    let packages: Vec<_> = bundle
        .iter()
        .filter(|(n, a)| {
            n == "Bundle/Packages/Package"
                && a.get("Type")
                    .is_some_and(|v| v.eq_ignore_ascii_case("application"))
                && a.get("Architecture").is_some_and(|v| {
                    v.eq_ignore_ascii_case("x64") || v.eq_ignore_ascii_case("neutral")
                })
        })
        .collect();
    if packages.len() != 1 {
        return Err("bundle must select exactly one x64 or neutral application".into());
    }
    if bundle.iter().any(|(n, a)| {
        n == "Bundle/Packages/Package"
            && !a.get("Type").is_some_and(|v| {
                v.eq_ignore_ascii_case("application")
                    || (embedded_resources_only && v.eq_ignore_ascii_case("resource"))
            })
    }) {
        return Err("resource packages are unsupported without --embedded-resources-only".into());
    }
    // The verifier unpacks all application members. Preflight every one and
    // limit their combined expanded size before allowing it to run.
    let mut expanded = 0u64;
    for (_, package) in bundle
        .iter()
        .filter(|(n, _)| n == "Bundle/Packages/Package")
    {
        let filename = required(package, "FileName")?;
        safe_path(filename)?;
        let contents = read_entry(&mut outer, filename, MAX_ARCHIVE)?;
        let mut archive = ZipArchive::new(Cursor::new(contents))?;
        expanded = expanded
            .checked_add(validate_archive(&mut archive)?)
            .ok_or("package size overflow")?;
        if expanded > MAX_CONTENT {
            return Err("bundle packages exceed expanded size limit".into());
        }
    }
    let selected = &packages[0].1;
    let member = required(selected, "FileName")?;
    safe_path(member)?;
    let payload = read_entry(&mut outer, member, MAX_ARCHIVE)?;
    let mut app = ZipArchive::new(Cursor::new(payload))?;
    validate_archive(&mut app)?;
    let manifest = xml_elements(
        &read_entry(&mut app, "AppxManifest.xml", MAX_MANIFEST)?,
        "Package",
    )?;
    if manifest.iter().any(|(n, _)| {
        n == "Package/Dependencies/MainPackageDependency"
            || n == "Package/Properties/ResourcePackage"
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
    validate_version(required(selected, "Version")?)?;
    let application = &applications[0].1;
    if required(id, "Name")? != name
        || required(id, "Publisher")? != publisher
        || required(id, "Version")? != required(selected, "Version")?
    {
        return Err("bundle and application identities differ".into());
    }
    let architecture = required(id, "ProcessorArchitecture")?;
    if !architecture.eq_ignore_ascii_case(required(selected, "Architecture")?) {
        return Err("application architecture mismatch".into());
    }
    let exe = required(application, "Executable")?;
    let relative_exe = safe_path(exe)?;
    let mut state = Installed {
        schema: 1,
        finalized: true,
        name: name.into(),
        publisher: publisher.into(),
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
        verification_tool: if allow_unsigned {
            None
        } else {
            Some(tool.unwrap_or("makemsix").into())
        },
    };
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let stage = tempfile::Builder::new()
        .prefix(".xodus-bundle-staging-")
        .tempdir_in(parent)?;
    if !allow_unsigned {
        let verification = tempfile::Builder::new()
            .prefix(".xodus-bundle-verify-")
            .tempdir_in(parent)?;
        let snapshot = verification.path().join("input.appxbundle");
        fs::write(&snapshot, &bytes)?;
        let output = verification.path().join("output");
        let status = Command::new(tool.unwrap_or("makemsix"))
            .arg("unbundle")
            .arg("-p")
            .arg(&snapshot)
            .arg("-d")
            .arg(&output)
            .arg("-extract-all")
            .status()
            .map_err(|e| format!("could not start Microsoft makemsix verifier: {e}"))?;
        if !status.success() {
            return Err("Microsoft makemsix rejected bundle verification".into());
        }
    }
    state.frameworks =
        prepare_frameworks(&manifest, frameworks, stage.path(), allow_unsigned, tool)?;
    let layout = stage.path().join("app");
    fs::create_dir(&layout)?;
    for i in 0..app.len() {
        let mut f = app.by_index(i)?;
        let relative = safe_path(f.name().trim_end_matches('/'))?;
        let path = layout.join(&relative);
        if f.is_dir() {
            fs::create_dir_all(path)?;
        } else {
            if let Some(p) = path.parent() {
                fs::create_dir_all(p)?;
            }
            let mut out = File::options().write(true).create_new(true).open(&path)?;
            let expected = f.size();
            let copied = std::io::copy(&mut (&mut f).take(expected + 1), &mut out)?;
            if copied != expected {
                return Err("archive entry size does not match its declared size".into());
            }
            out.flush()?;
            state.files.push(InstalledFile {
                path: relative.to_string_lossy().into_owned(),
                size: copied,
                sha256: hash_file(&path)?,
            });
        }
    }
    if !layout.join(&relative_exe).is_file() {
        return Err("manifest executable is missing".into());
    }
    fs::write(
        stage.path().join(".xodus-bundle-installation"),
        b"bundle-v1\n",
    )?;
    let serialized = serde_json::to_vec(&state)?;
    if serialized.len() as u64 > MAX_MANIFEST {
        return Err("installed metadata exceeds size limit".into());
    }
    let mut f = File::create(stage.path().join(STATE))?;
    f.write_all(&serialized)?;
    f.flush()?;
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        stage.path(),
        rustix::fs::CWD,
        dest,
        rustix::fs::RenameFlags::NOREPLACE,
    )?;
    Ok(())
}
fn hash_file(path: &Path) -> Result<String> {
    let file = File::open(path)?;
    if file.metadata()?.len() > MAX_ARCHIVE {
        return Err("installed file exceeds size limit".into());
    }
    let mut file = file.take(MAX_ARCHIVE + 1);
    let mut total = 0u64;
    let mut digest = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let count = file.read(&mut buf)?;
        if count == 0 {
            break;
        }
        total += count as u64;
        if total > MAX_ARCHIVE {
            return Err("installed file exceeds size limit".into());
        }
        digest.update(&buf[..count]);
    }
    Ok(format!("{:x}", digest.finalize()))
}
fn launch_inner(source: &Path, wine: &str) -> Result<u8> {
    let mut marker = Vec::new();
    File::open(source.join(".xodus-bundle-installation"))?
        .take(32)
        .read_to_end(&mut marker)?;
    if marker != b"bundle-v1\n" {
        return Err("invalid installed bundle marker".into());
    }
    let state_file = File::open(source.join(STATE))?;
    if state_file.metadata()?.len() > MAX_MANIFEST {
        return Err("installed metadata exceeds limit".into());
    }
    let mut data = Vec::new();
    state_file.take(MAX_MANIFEST + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_MANIFEST {
        return Err("installed metadata exceeds limit".into());
    }
    let s: Installed = serde_json::from_slice(&data)?;
    if s.schema != 1
        || !s.finalized
        || s.layout != "app"
        || s.name.is_empty()
        || s.publisher.is_empty()
        || s.version.is_empty()
        || s.application.is_empty()
        || !["x64", "neutral"]
            .iter()
            .any(|a| s.architecture.eq_ignore_ascii_case(a))
        || s.source_sha256.len() != 64
        || !s.source_sha256.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("invalid installed bundle metadata".into());
    }
    validate_version(&s.version)?;
    let exe = safe_path(&s.executable)?;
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
        let relative = safe_path(&item.path)?;
        if !names.insert(item.path.to_lowercase()) {
            return Err("duplicate installed file".into());
        }
        let path = fs::canonicalize(root.join(relative))?;
        if !path.starts_with(&root)
            || !path.is_file()
            || fs::metadata(&path)?.len() != item.size
            || hash_file(&path)? != item.sha256
        {
            return Err("installed application file is missing or changed".into());
        }
    }
    if !names.contains(&s.executable.to_lowercase()) || !names.contains("appxmanifest.xml") {
        return Err("installed file inventory is incomplete".into());
    }
    let file = fs::canonicalize(root.join(exe))?;
    if !file.starts_with(&root) || !file.is_file() {
        return Err("installed executable is missing or unsafe".into());
    }
    use std::os::unix::process::ExitStatusExt;
    let installed_manifest = xml_elements(&fs::read(root.join("AppxManifest.xml"))?, "Package")?;
    let dependencies: Vec<_> = installed_manifest
        .iter()
        .filter(|(n, _)| n == "Package/Dependencies/PackageDependency")
        .map(|(_, a)| a)
        .collect();
    if dependencies.len() != s.frameworks.len() {
        return Err("installed framework dependencies are unresolved".into());
    }
    let mut seen_frameworks = HashSet::new();
    for framework in &s.frameworks {
        if !seen_frameworks.insert(framework.name.to_lowercase()) {
            return Err("duplicate installed framework".into());
        }
        let matches: Vec<_> = dependencies
            .iter()
            .filter(|d| {
                d.get("Name")
                    .is_some_and(|n| n.eq_ignore_ascii_case(&framework.name))
            })
            .collect();
        if matches.len() != 1
            || required(matches[0], "Publisher")? != framework.publisher
            || version_tuple(&framework.version)?
                < version_tuple(required(matches[0], "MinVersion")?)?
        {
            return Err("installed framework dependency mismatch".into());
        }
    }
    let mut command = Command::new(wine);
    if !s.frameworks.is_empty() {
        let mut paths = Vec::new();
        for (index, framework) in s.frameworks.iter().enumerate() {
            let expected = format!("frameworks/{index}");
            if framework.layout != expected
                || framework.name.is_empty()
                || framework.publisher.is_empty()
            || framework.source_sha256.len() != 64
            || !framework.source_sha256.bytes().all(|b| b.is_ascii_hexdigit())
                || !["x64", "neutral"]
                    .iter()
                    .any(|a| framework.architecture.eq_ignore_ascii_case(a))
            {
                return Err("invalid installed framework metadata".into());
            }
            validate_version(&framework.version)?;
            let path = fs::canonicalize(base.join(&framework.layout))?;
            if path != base.join(&framework.layout) {
                return Err("unsafe framework layout".into());
            }
            validate_inventory(&path, &framework.files)?;
            let bytes = fs::read(path.join("AppxManifest.xml"))?;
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
                    n == "Package/Dependencies/PackageDependency"
                        || n == "Package/Dependencies/MainPackageDependency"
                })
            {
                return Err("installed framework identity mismatch".into());
            }
            let unix = path.to_str().ok_or("non-UTF-8 framework path")?;
            if unix.contains(';') {
                return Err("unsupported framework path".into());
            }
            paths.push(format!("Z:{}", unix.replace('/', "\\")));
        }
        if let Some(existing) = std::env::var_os("WINEPATH") {
            paths.push(existing.into_string().map_err(|_| "non-UTF-8 WINEPATH")?);
        }
        command.env("WINEPATH", paths.join(";"));
    }
    let status = command.arg(file).current_dir(root).status()?;
    Ok(status
        .code()
        .map(|n| n.clamp(0, 255) as u8)
        .unwrap_or_else(|| (128 + status.signal().unwrap_or(1)).min(255) as u8))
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
        if total > MAX_CONTENT || item.size > MAX_ARCHIVE || !names.insert(item.path.to_lowercase())
        {
            return Err("invalid framework inventory".into());
        }
        let path = fs::canonicalize(root.join(safe_path(&item.path)?))?;
        if !path.starts_with(root)
            || !path.is_file()
            || fs::metadata(&path)?.len() != item.size
            || hash_file(&path)? != item.sha256
        {
            return Err("installed framework file is missing or changed".into());
        }
    }
    if !names.contains("appxmanifest.xml") {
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
            Event::Text(e) if stack.as_slice() == ["Package", "Properties", "Framework"] => {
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
) -> Result<Vec<InstalledFramework>> {
    let dependencies: Vec<_> = manifest
        .iter()
        .filter(|(n, _)| n == "Package/Dependencies/PackageDependency")
        .map(|(_, a)| a)
        .collect();
    let mut frameworks = Vec::new();
    for input in inputs {
        let mut bytes = Vec::new();
        File::open(input)?
            .take(MAX_ARCHIVE + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_ARCHIVE {
            return Err("framework archive exceeds size limit".into());
        }
        let mut archive = ZipArchive::new(Cursor::new(&bytes))?;
        validate_archive(&mut archive)?;
        let xml = read_entry(&mut archive, "AppxManifest.xml", MAX_MANIFEST)?;
        let elements = xml_elements(&xml, "Package")?;
        if !framework_property(&xml)?
            || elements.iter().any(|(n, _)| {
                n == "Package/Dependencies/PackageDependency"
                    || n == "Package/Dependencies/MainPackageDependency"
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
        if !["x64", "neutral"]
            .iter()
            .any(|a| arch.eq_ignore_ascii_case(a))
        {
            return Err("incompatible framework architecture".into());
        }
        let matches: Vec<_> = dependencies
            .iter()
            .filter(|d| d.get("Name").is_some_and(|n| n.eq_ignore_ascii_case(name)))
            .collect();
        if matches.len() != 1
            || required(matches[0], "Publisher")? != publisher
            || actual < version_tuple(required(matches[0], "MinVersion")?)?
            || frameworks
                .iter()
                .any(|f: &InstalledFramework| f.name.eq_ignore_ascii_case(name))
        {
            return Err("framework identity, publisher or version mismatch".into());
        }
        if !allow_unsigned {
            let verification = tempfile::tempdir_in(stage)?;
            let snapshot = verification.path().join("framework.appx");
            fs::write(&snapshot, &bytes)?;
            let status = Command::new(tool.unwrap_or("makemsix"))
                .args(["unpack", "-p"])
                .arg(snapshot)
                .arg("-d")
                .arg(verification.path().join("output"))
                .status()?;
            if !status.success() {
                return Err("Microsoft makemsix rejected framework verification".into());
            }
        }
        let layout = format!("frameworks/{}", frameworks.len());
        let root = stage.join(&layout);
        fs::create_dir_all(&root)?;
        let mut files = Vec::new();
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i)?;
            let relative = safe_path(entry.name().trim_end_matches('/'))?;
            let path = root.join(&relative);
            if entry.is_dir() {
                fs::create_dir_all(path)?;
                continue;
            }
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = File::options().write(true).create_new(true).open(&path)?;
            let expected = entry.size();
            let copied = std::io::copy(&mut (&mut entry).take(expected + 1), &mut out)?;
            if copied != expected {
                return Err("framework entry size mismatch".into());
            }
            out.flush()?;
            files.push(InstalledFile {
                path: relative.to_string_lossy().into_owned(),
                size: copied,
                sha256: hash_file(&path)?,
            });
        }
        frameworks.push(InstalledFramework {
            name: name.into(),
            publisher: publisher.into(),
            version: version.into(),
            architecture: arch.into(),
            layout,
            source_sha256: format!("{:x}", Sha256::digest(&bytes)),
            files,
        });
    }
    if frameworks.len() != dependencies.len() {
        return Err("unresolved required framework dependency".into());
    }
    Ok(frameworks)
}
