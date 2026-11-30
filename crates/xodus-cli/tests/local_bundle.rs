use std::{fs, io::Write, path::Path, process::Command};
use zip::{ZipWriter, write::SimpleFileOptions};

fn archive(path: &Path, entries: &[(&str, &[u8])]) {
    archive_with_prefix(path, entries, 0);
}

fn archive_with_prefix(path: &Path, entries: &[(&str, &[u8])], prefix: u64) {
    use std::io::{Seek, SeekFrom};
    let mut file = fs::File::create(path).unwrap();
    file.set_len(prefix).unwrap();
    file.seek(SeekFrom::Start(prefix)).unwrap();
    let mut zip = ZipWriter::new(file);
    for (name, content) in entries {
        zip.start_file(
            *name,
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated),
        )
        .unwrap();
        zip.write_all(content).unwrap();
    }
    zip.finish().unwrap();
}

#[test]
fn local_bundle_installs_and_launches_without_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let inner = dir.path().join("app.appx");
    archive(&inner, &[("AppxManifest.xml", br#"<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/><Applications><Application Id="App" Executable="bin/Test.exe" EntryPoint="Test.App"/></Applications></Package>"#), ("bin/Test.exe", b"fixture"), ("bin/library.dll", b"needed")]);
    let bundle = dir.path().join("test.appxbundle");
    let inner_bytes = fs::read(inner).unwrap();
    archive(&bundle, &[("AppxMetadata/AppxBundleManifest.xml", br#"<Bundle xmlns="http://schemas.microsoft.com/appx/2013/bundle"><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0"/><Packages><Package Type="application" Architecture="x64" Version="1.0.0.0" FileName="app.appx"/></Packages></Bundle>"#), ("app.appx", &inner_bytes)]);
    let install = dir.path().join("installed");
    let cli = env!("CARGO_BIN_EXE_xodus-cli");
    let denied = Command::new(cli)
        .args([
            "install-bundle",
            bundle.to_str().unwrap(),
            install.to_str().unwrap(),
        ])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(!install.exists());
    let result = Command::new(cli)
        .args([
            "install-bundle",
            bundle.to_str().unwrap(),
            install.to_str().unwrap(),
            "--allow-unsigned",
        ])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let repeat = Command::new(cli)
        .args([
            "install-bundle",
            bundle.to_str().unwrap(),
            install.to_str().unwrap(),
            "--allow-unsigned",
        ])
        .output()
        .unwrap();
    assert!(!repeat.status.success());
    assert!(install.join("app/bin/Test.exe").exists());
    let runner = dir.path().join("runner");
    fs::write(
        &runner,
        "#!/bin/sh\nprintf '%s\\n%s\\n%s\\n%s\\n' \"$PWD\" \"$1\" \"$WINEPREFIX\" \"$WINEPATH\" > \"$OUTPUT\"\nprintf '%s\\n%s\\n%s\\n%s\\n' \"$WINE_APPX_LAUNCH_MODE\" \"$WINE_APPX_LAUNCH_PACKAGE\" \"$WINE_APPX_LAUNCH_ROOT\" \"$WINE_APPX_LAUNCH_MANIFEST_SHA256\" >> \"$OUTPUT\"\ntest \"${NEXUS_UWP_STORE_PRODUCT_ID-unset}\" = unset || exit 5\n",
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
    let output = dir.path().join("output");
    let result = Command::new(cli)
        .args(["run", install.to_str().unwrap(), runner.to_str().unwrap()])
        .env("WINEPREFIX", "test-prefix")
        .env("WINEPATH", "test-framework-path")
        .env("NEXUS_UWP_STORE_PRODUCT_ID", "inherited-invalid")
        .env("WINE_APPX_LAUNCH_MODE", "inherited-invalid")
        .env("WINE_APPX_LAUNCH_PACKAGE", "Other.Package")
        .env("WINE_APPX_LAUNCH_ROOT", "wrong")
        .env("WINE_APPX_LAUNCH_MANIFEST_SHA256", "stale")
        .env("OUTPUT", &output)
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let observed = fs::read_to_string(&output).unwrap();
    assert_eq!(
        observed.lines().next().unwrap(),
        install.join("app").to_str().unwrap()
    );
    assert!(observed.contains("bin/Test.exe"), "{observed}");
    assert!(observed.contains("test-prefix"), "{observed}");
    assert!(observed.contains("test-framework-path"), "{observed}");
    let declaration: Vec<_> = observed.lines().skip(4).collect();
    assert_eq!(declaration[0], "development");
    assert!(declaration[1].starts_with("Test.App_1.0.0.0_x64__"));
    assert_eq!(declaration[2], format!("Z:{}", install.join("app").to_str().unwrap().replace('/', "\\")));
    use sha2::{Digest, Sha256};
    assert_eq!(declaration[3], format!("{:x}", Sha256::digest(fs::read(install.join("app/AppxManifest.xml")).unwrap())));

    assert!(install.join("app/bin/Test.exe").exists());
    let library = install.join("app/bin/library.dll");
    fs::remove_file(&library).unwrap();
    let incomplete_files = Command::new(cli)
        .args(["run", install.to_str().unwrap(), runner.to_str().unwrap()])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env("OUTPUT", &output)
        .output()
        .unwrap();
    assert!(
        !incomplete_files.status.success(),
        "missing payload must not launch"
    );
    fs::write(library, b"needed").unwrap();
    let state_path = install.join(".xodus-bundle.json");
    let original = fs::read(&state_path).unwrap();
    let mut state: serde_json::Value = serde_json::from_slice(&original).unwrap();
    state["finalized"] = false.into();
    fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
    let incomplete = Command::new(cli)
        .args(["run", install.to_str().unwrap(), runner.to_str().unwrap()])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .unwrap();
    assert!(!incomplete.status.success());
    fs::write(&state_path, original).unwrap();
    fs::remove_file(state_path).unwrap();
    let broken = Command::new(cli)
        .args(["run", install.to_str().unwrap(), runner.to_str().unwrap()])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .unwrap();
    assert!(!broken.status.success());
    assert!(String::from_utf8_lossy(&broken.stderr).contains("Local bundle"));
}

#[test]
fn unsafe_bundle_fails_and_destination_can_be_retried() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("bad.appxbundle");
    archive(&bundle, &[("../escape", b"unsafe")]);
    let install = dir.path().join("installed");
    let result = Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
        .args([
            "install-bundle",
            bundle.to_str().unwrap(),
            install.to_str().unwrap(),
            "--allow-unsigned",
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("unsafe"));
    assert!(!install.exists());
    assert!(!dir.path().join("escape").exists());
    let inner = dir.path().join("app.appx");
    archive(&inner, &[("AppxManifest.xml", br#"<Package><Identity Name="Retry" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="neutral"/><Applications><Application Id="App" Executable="Test.exe"/></Applications></Package>"#), ("Test.exe", b"fixture")]);
    let bytes = fs::read(inner).unwrap();
    archive(&bundle, &[("AppxMetadata/AppxBundleManifest.xml", br#"<Bundle><Identity Name="Retry" Publisher="CN=Test" Version="1.0.0.0"/><Packages><Package Type="application" Architecture="neutral" Version="1.0.0.0" FileName="app.appx"/></Packages></Bundle>"#), ("app.appx", &bytes)]);
    let retry = Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
        .args([
            "install-bundle",
            bundle.to_str().unwrap(),
            install.to_str().unwrap(),
            "--allow-unsigned",
        ])
        .output()
        .unwrap();
    assert!(
        retry.status.success(),
        "{}",
        String::from_utf8_lossy(&retry.stderr)
    );
    assert!(install.join("app/Test.exe").is_file());
}

#[test]
fn unsupported_or_ambiguous_packages_do_not_publish_ready_state() {
    let dir = tempfile::tempdir().unwrap();
    let inner = dir.path().join("app.appx");
    let package = |dependency: &str, architecture: &str| {
        format!(
            r#"<Package><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="{architecture}"/>{dependency}<Applications><Application Id="App" Executable="Test.exe"/></Applications></Package>"#
        )
    };
    let outer = |entries: &str| {
        format!(
            r#"<Bundle><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0"/><Packages>{entries}</Packages></Bundle>"#
        )
    };
    let app =
        r#"<Package Type="application" Architecture="x64" Version="1.0.0.0" FileName="app.appx"/>"#;
    for (description, manifest, entries) in [
        (
            "missing dependency",
            package(
                r#"<Dependencies><PackageDependency Name="Missing" Publisher="CN=Test" MinVersion="1.0.0.0"/></Dependencies>"#,
                "x64",
            ),
            app.to_owned(),
        ),
        ("wrong architecture", package("", "arm64"), app.to_owned()),
        (
            "ambiguous applications",
            package("", "x64"),
            format!("{app}{app}"),
        ),
        (
            "unsupported resources",
            package("", "x64"),
            format!(
                r#"{app}<Package Type="resource" Architecture="neutral" FileName="resources.appx"/>"#
            ),
        ),
        (
            "malformed manifest",
            "<Package><Identity>".to_owned(),
            app.to_owned(),
        ),
    ] {
        archive(
            &inner,
            &[
                ("AppxManifest.xml", manifest.as_bytes()),
                ("Test.exe", b"fixture"),
            ],
        );
        let bundle = dir.path().join("input.appxbundle");
        let bytes = fs::read(&inner).unwrap();
        let bundle_manifest = outer(&entries);
        archive(
            &bundle,
            &[
                (
                    "AppxMetadata/AppxBundleManifest.xml",
                    bundle_manifest.as_bytes(),
                ),
                ("app.appx", &bytes),
            ],
        );
        let destination = dir.path().join("install");
        let result = Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
            .args([
                "install-bundle",
                bundle.to_str().unwrap(),
                destination.to_str().unwrap(),
                "--allow-unsigned",
            ])
            .output()
            .unwrap();
        assert!(!result.status.success(), "{description}");
        assert!(!destination.exists(), "{description}");
    }
}

#[test]
fn encrypted_bundle_is_rejected_without_publishing() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("encrypted.appxbundle");
    archive(
        &bundle,
        &[("AppxMetadata/AppxBundleManifest.xml", b"encrypted")],
    );
    let mut bytes = fs::read(&bundle).unwrap();
    let local = bytes.windows(4).position(|w| w == b"PK\x03\x04").unwrap();
    let central = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    bytes[local + 6] |= 1;
    bytes[central + 8] |= 1;
    fs::write(&bundle, bytes).unwrap();
    let dest = dir.path().join("install");
    let result = Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
        .args([
            "install-bundle",
            bundle.to_str().unwrap(),
            dest.to_str().unwrap(),
            "--allow-unsigned",
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!dest.exists());
}

#[test]
fn package_with_forged_entry_size_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let inner = dir.path().join("app.appx");
    archive(&inner, &[("AppxManifest.xml", br#"<Package><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/><Applications><Application Id="App" Executable="Test.exe"/></Applications></Package>"#), ("Test.exe", &[42; 200])]);
    let mut bytes = fs::read(inner).unwrap();
    let offset = (0..bytes.len() - 54)
        .find(|&i| {
            &bytes[i..i + 4] == b"PK\x01\x02" && bytes.get(i + 46..i + 54) == Some(b"Test.exe")
        })
        .unwrap();
    bytes[offset + 24..offset + 28].copy_from_slice(&1u32.to_le_bytes());
    let bundle = dir.path().join("forged.appxbundle");
    archive(&bundle, &[("AppxMetadata/AppxBundleManifest.xml", br#"<Bundle><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0"/><Packages><Package Type="application" Architecture="x64" Version="1.0.0.0" FileName="app.appx"/></Packages></Bundle>"#), ("app.appx", &bytes)]);
    let dest = dir.path().join("install");
    let result = Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
        .args([
            "install-bundle",
            bundle.to_str().unwrap(),
            dest.to_str().unwrap(),
            "--allow-unsigned",
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!dest.exists());
}

#[test]
fn wine_smoke_when_runtime_is_supplied() {
    let Some(wine) = std::env::var_os("XODUS_TEST_WINE") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("main.c");
    let exe = dir.path().join("Smoke.exe");
    fs::write(
        &source,
        "#include <stdio.h>\nint main(void) { puts(\"bundle-wine-smoke\"); return 0; }\n",
    )
    .unwrap();
    let compile = Command::new("x86_64-w64-mingw32-gcc")
        .arg(&source)
        .arg("-o")
        .arg(&exe)
        .output()
        .expect("XODUS_TEST_WINE requires x86_64-w64-mingw32-gcc");
    assert!(
        compile.status.success(),
        "{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let inner = dir.path().join("app.appx");
    let executable = fs::read(exe).unwrap();
    archive(&inner, &[("AppxManifest.xml", br#"<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"><Identity Name="Smoke.App" Publisher="CN=Smoke" Version="1.0.0.0" ProcessorArchitecture="x64"/><Applications><Application Id="App" Executable="Smoke.exe" EntryPoint="Smoke.App"/></Applications></Package>"#), ("Smoke.exe", &executable)]);
    let bundle = dir.path().join("smoke.appxbundle");
    let bytes = fs::read(inner).unwrap();
    archive(&bundle, &[("AppxMetadata/AppxBundleManifest.xml", br#"<Bundle xmlns="http://schemas.microsoft.com/appx/2013/bundle"><Identity Name="Smoke.App" Publisher="CN=Smoke" Version="1.0.0.0"/><Packages><Package Type="application" Architecture="x64" Version="1.0.0.0" FileName="app.appx"/></Packages></Bundle>"#), ("app.appx", &bytes)]);
    let dest = dir.path().join("install");
    let cli = env!("CARGO_BIN_EXE_xodus-cli");
    let install = Command::new(cli)
        .args([
            "install-bundle",
            bundle.to_str().unwrap(),
            dest.to_str().unwrap(),
            "--allow-unsigned",
        ])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "{}",
        String::from_utf8_lossy(&install.stderr)
    );
    let launch = Command::new(cli)
        .arg("run")
        .arg(dest)
        .arg(wine)
        .env("WINEDEBUG", "-all")
        .output()
        .unwrap();
    assert!(
        launch.status.success(),
        "{}",
        String::from_utf8_lossy(&launch.stderr)
    );
    assert!(String::from_utf8_lossy(&launch.stdout).contains("bundle-wine-smoke"));
}

#[test]
fn supplied_framework_is_owned_and_used_on_launch() {
    let dir = tempfile::tempdir().unwrap();
    let framework = dir.path().join("framework.appx");
    archive_with_prefix(&framework, &[("AppxManifest.xml", br#"<Package><Identity Name="Test.Framework" Publisher="CN=Test" Version="2.0.0.0" ProcessorArchitecture="x64"/><Properties><Framework>true</Framework></Properties></Package>"#), ("framework.dll", b"framework")], 512 * 1024 * 1024 + 1);
    let inner = dir.path().join("app.appx");
    archive(&inner, &[("AppxManifest.xml", br#"<Package><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/><Dependencies><PackageDependency Name="Test.Framework" Publisher="CN=Test" MinVersion="1.0.0.0"/></Dependencies><Applications><Application Id="App" Executable="Test.exe"/></Applications></Package>"#), ("Test.exe", b"fixture")]);
    let bundle = dir.path().join("test.appxbundle");
    let bytes = fs::read(inner).unwrap();
    archive(&bundle, &[("AppxMetadata/AppxBundleManifest.xml", br#"<Bundle><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0"/><Packages><Package Type="application" Architecture="x64" Version="1.0.0.0" FileName="app.appx"/></Packages></Bundle>"#), ("app.appx", &bytes)]);
    let install = dir.path().join("installed");
    let result = Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
        .args([
            "install-bundle",
            bundle.to_str().unwrap(),
            install.to_str().unwrap(),
            "--allow-unsigned",
            "--framework",
            framework.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    fs::remove_file(framework).unwrap();
    let runner = dir.path().join("runner");
    fs::write(
        &runner,
        "#!/bin/sh\nprintf '%s' \"$WINEPATH\" > \"$OUTPUT\"\n",
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
    let output = dir.path().join("output");
    let result = Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
        .args(["run", install.to_str().unwrap(), runner.to_str().unwrap()])
        .env("WINEPATH", "existing")
        .env("OUTPUT", &output)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let paths = fs::read_to_string(&output).unwrap();
    assert!(paths.contains("frameworks"), "{paths}");
    assert!(paths.contains("existing"), "{paths}");
    let state_path = install.join(".xodus-bundle.json");
    let original = fs::read(&state_path).unwrap();
    let mut state: serde_json::Value = serde_json::from_slice(&original).unwrap();
    state["frameworks"][0]["publisher"] = "CN=Other".into();
    fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
    let invalid = Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
        .args(["run", install.to_str().unwrap(), runner.to_str().unwrap()])
        .env("OUTPUT", &output)
        .output()
        .unwrap();
    assert!(!invalid.status.success());
    fs::write(&state_path, original).unwrap();
    fs::remove_file(install.join("frameworks/0/framework.dll")).unwrap();
    let missing = Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
        .args(["run", install.to_str().unwrap(), runner.to_str().unwrap()])
        .env("OUTPUT", &output)
        .output()
        .unwrap();
    assert!(!missing.status.success());
}

#[test]
fn framework_mismatches_and_missing_dependencies_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let inner = dir.path().join("app.appx");
    archive(&inner, &[("AppxManifest.xml", br#"<Package><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/><Dependencies><PackageDependency Name="Test.Framework" Publisher="CN=Test" MinVersion="2.0.0.0"/></Dependencies><Applications><Application Id="App" Executable="Test.exe"/></Applications></Package>"#), ("Test.exe", b"fixture")]);
    let bytes = fs::read(inner).unwrap();
    let bundle = dir.path().join("test.appxbundle");
    archive(&bundle, &[("AppxMetadata/AppxBundleManifest.xml", br#"<Bundle><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0"/><Packages><Package Type="application" Architecture="x64" Version="1.0.0.0" FileName="app.appx"/></Packages></Bundle>"#), ("app.appx", &bytes)]);
    let dest = dir.path().join("installed");
    let framework = dir.path().join("framework.appx");
    let cli = env!("CARGO_BIN_EXE_xodus-cli");
    let missing = Command::new(cli)
        .args([
            "install-bundle",
            bundle.to_str().unwrap(),
            dest.to_str().unwrap(),
            "--allow-unsigned",
        ])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    for (name, publisher, version, arch) in [
        ("Other", "CN=Test", "2.0.0.0", "x64"),
        ("Test.Framework", "CN=Other", "2.0.0.0", "x64"),
        ("Test.Framework", "CN=Test", "1.0.0.0", "x64"),
        ("Test.Framework", "CN=Test", "2.0.0.0", "arm64"),
    ] {
        let manifest = format!(
            r#"<Package><Identity Name="{name}" Publisher="{publisher}" Version="{version}" ProcessorArchitecture="{arch}"/><Properties><Framework>true</Framework></Properties></Package>"#
        );
        archive(
            &framework,
            &[
                ("AppxManifest.xml", manifest.as_bytes()),
                ("framework.dll", b"framework"),
            ],
        );
        let result = Command::new(cli)
            .args([
                "install-bundle",
                bundle.to_str().unwrap(),
                dest.to_str().unwrap(),
                "--allow-unsigned",
                "--framework",
                framework.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            !result.status.success(),
            "accepted {name} {publisher} {version} {arch}"
        );
        assert!(!dest.exists());
    }
}

#[test]
fn separate_resources_require_explicit_embedded_resource_choice() {
    let dir = tempfile::tempdir().unwrap();
    let app = dir.path().join("app.appx");
    archive(&app, &[("AppxManifest.xml", br#"<Package><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/><Applications><Application Id="App" Executable="Test.exe"/></Applications></Package>"#), ("Test.exe", b"fixture")]);
    let resource = dir.path().join("resource.appx");
    archive(&resource, &[("AppxManifest.xml", b"<Package/>")]);
    let app = fs::read(app).unwrap();
    let resource = fs::read(resource).unwrap();
    let bundle = dir.path().join("test.appxbundle");
    archive(&bundle, &[("AppxMetadata/AppxBundleManifest.xml", br#"<Bundle><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0"/><Packages><Package Type="application" Architecture="x64" Version="1.0.0.0" FileName="app.appx"/><Package Type="resource" Architecture="neutral" Version="1.0.0.0" FileName="resource.appx"/></Packages></Bundle>"#), ("app.appx", &app), ("resource.appx", &resource)]);
    let dest = dir.path().join("install");
    let cli = env!("CARGO_BIN_EXE_xodus-cli");
    let denied = Command::new(cli)
        .args([
            "install-bundle",
            bundle.to_str().unwrap(),
            dest.to_str().unwrap(),
            "--allow-unsigned",
        ])
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(!dest.exists());
    let accepted = Command::new(cli)
        .args([
            "install-bundle",
            bundle.to_str().unwrap(),
            dest.to_str().unwrap(),
            "--allow-unsigned",
            "--embedded-resources-only",
        ])
        .output()
        .unwrap();
    assert!(
        accepted.status.success(),
        "{}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(dest.join(".xodus-bundle.json")).unwrap()).unwrap();
    assert_eq!(state["embedded_resources_only"], true);
}

#[test]
fn game_sized_bundle_installs_and_runs_with_bounded_heap() {
    use std::io::{Read, Seek, SeekFrom};
    let dir = tempfile::tempdir().unwrap();
    let inner = dir.path().join("app.appx");
    let mut zip = ZipWriter::new(fs::File::create(&inner).unwrap());
    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Stored)
        .large_file(true);
    zip.start_file("AppxManifest.xml", options).unwrap();
    zip.write_all(br#"<Package><Identity Name="Large.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/><Applications><Application Id="App" Executable="Test.exe"/></Applications></Package>"#).unwrap();
    zip.start_file(
        "Test.exe",
        options.compression_method(zip::CompressionMethod::Deflated),
    )
    .unwrap();
    let payload_size = 2 * 1024 * 1024 * 1024 + 17;
    std::io::copy(&mut std::io::repeat(0).take(payload_size), &mut zip).unwrap();
    // Keep the inner archive itself above the old limit without storing the
    // entire expanded payload. Both ZIP layers must still fit the heap cap.
    zip.start_file("archive-padding.bin", options).unwrap();
    std::io::copy(
        &mut std::io::repeat(0).take(512 * 1024 * 1024 + 1),
        &mut zip,
    )
    .unwrap();
    zip.finish().unwrap();
    let bundle = dir.path().join("large.appxbundle");
    // A sparse prefix exercises multi-gigabyte input with bounded memory.
    let inner_size = fs::metadata(&inner).unwrap().len();
    assert!(inner_size > 512 * 1024 * 1024);
    assert!(
        inner_size < 600 * 1024 * 1024,
        "fixture disk budget regressed"
    );
    // Compress the synthetic zeros in the outer member to avoid retaining a
    // second physical large fixture alongside the installer's owned copies.
    // The sparse prefix independently preserves the game-sized outer input.
    let prefix = 3_900_000_000;
    let mut file = fs::File::create(&bundle).unwrap();
    file.set_len(prefix).unwrap();
    file.seek(SeekFrom::Start(prefix)).unwrap();
    let mut zip = ZipWriter::new(file);
    zip.start_file("AppxMetadata/AppxBundleManifest.xml", options)
        .unwrap();
    zip.write_all(br#"<Bundle><Identity Name="Large.App" Publisher="CN=Test" Version="1.0.0.0"/><Packages><Package Type="application" Architecture="x64" Version="1.0.0.0" FileName="app.appx"/></Packages></Bundle>"#).unwrap();
    zip.start_file(
        "app.appx",
        options.compression_method(zip::CompressionMethod::Deflated),
    )
    .unwrap();
    std::io::copy(&mut fs::File::open(&inner).unwrap(), &mut zip).unwrap();
    zip.finish().unwrap();
    fs::remove_file(inner).unwrap();
    assert!(fs::metadata(&bundle).unwrap().len() >= 3_900_000_000);
    let dest = dir.path().join("installed");
    let cli = env!("CARGO_BIN_EXE_xodus-cli");
    let bounded = |args: &[&str]| {
        Command::new("bash")
            .args([
                "-c",
                "ulimit -d 262144; exec \"$@\"",
                "large-bundle-test",
                cli,
            ])
            .args(args)
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .output()
            .unwrap()
    };
    let result = bounded(&[
        "install-bundle",
        bundle.to_str().unwrap(),
        dest.to_str().unwrap(),
        "--allow-unsigned",
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        fs::metadata(dest.join("app/Test.exe")).unwrap().len(),
        payload_size
    );
    let result = bounded(&["run", dest.to_str().unwrap(), "/bin/true"]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(dest.join("app/Test.exe"))
        .unwrap();
    file.write_all(b"damaged").unwrap();
    let result = bounded(&["run", dest.to_str().unwrap(), "/bin/true"]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("changed"));
}

fn small_bundle(path: &Path) {
    let inner = path.with_extension("appx");
    archive(&inner, &[("AppxManifest.xml", br#"<Package><Identity Name="Retry.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/><Applications><Application Id="App" Executable="Test.exe"/></Applications></Package>"#), ("Test.exe", b"fixture")]);
    let bytes = fs::read(&inner).unwrap();
    archive(path, &[("AppxMetadata/AppxBundleManifest.xml", br#"<Bundle><Identity Name="Retry.App" Publisher="CN=Test" Version="1.0.0.0"/><Packages><Package Type="application" Architecture="x64" Version="1.0.0.0" FileName="app.appx"/></Packages></Bundle>"#), ("app.appx", &bytes)]);
    fs::remove_file(inner).unwrap();
}

fn assert_no_private_staging(parent: &Path) {
    for entry in fs::read_dir(parent).unwrap() {
        let name = entry.unwrap().file_name();
        assert!(
            !name.to_string_lossy().starts_with(".xodus-bundle-"),
            "leaked {name:?}"
        );
    }
}

#[test]
fn oversize_input_and_insufficient_snapshot_space_fail_before_large_writes() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("oversize.appxbundle");
    let dest = dir.path().join("installed");
    let file = fs::File::create(&bundle).unwrap();
    file.set_len(256 * 1024 * 1024 * 1024 + 1).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
        .arg("install-bundle")
        .arg(&bundle)
        .arg(&dest)
        .arg("--allow-unsigned")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("size limit"));
    assert!(!dest.exists());
    assert_no_private_staging(dir.path());
    // /dev/shm is a separate, small tmpfs on Linux. Sparse input allocates no
    // game-sized payload; the space check must fail before its owned copy.
    if let Ok(small) = tempfile::tempdir_in("/dev/shm") {
        if fs2::available_space(small.path()).unwrap() < 56_649_262_951 {
            file.set_len(56_649_262_951).unwrap();
            let dest = small.path().join("installed");
            let result = Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
                .arg("install-bundle")
                .arg(&bundle)
                .arg(&dest)
                .arg("--allow-unsigned")
                .output()
                .unwrap();
            assert!(!result.status.success());
            assert!(String::from_utf8_lossy(&result.stderr).contains("insufficient disk space"));
            assert!(!dest.exists());
            assert_no_private_staging(small.path());
        }
    }
    small_bundle(&bundle);
    let result = Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
        .arg("install-bundle")
        .arg(&bundle)
        .arg(&dest)
        .arg("--allow-unsigned")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn verifier_failure_cleans_staging_and_retry_preserves_existing_destination() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("input.appxbundle");
    small_bundle(&bundle);
    let dest = dir.path().join("installed");
    let verifier = dir.path().join("verifier");
    fs::write(
        &verifier,
        "#!/bin/sh\nmkdir -p \"$5\"\nprintf partial > \"$5/partial\"\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&verifier, fs::Permissions::from_mode(0o755)).unwrap();
    let install = || {
        Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
            .arg("install-bundle")
            .arg(&bundle)
            .arg(&dest)
            .arg("--package-tool")
            .arg(&verifier)
            .output()
            .unwrap()
    };
    let result = install();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("rejected bundle verification"));
    assert!(!dest.exists());
    assert_no_private_staging(dir.path());
    // This substitute verifies orchestration only, not real package trust.
    fs::write(&verifier, "#!/bin/sh\nmkdir -p \"$5\"\nexit 0\n").unwrap();
    let result = install();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let original = fs::read(dest.join(".xodus-bundle.json")).unwrap();
    let result = install();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("destination already exists"));
    assert_eq!(fs::read(dest.join(".xodus-bundle.json")).unwrap(), original);
    assert_no_private_staging(dir.path());
}

#[test]
fn write_time_exhaustion_cleans_owned_snapshot_and_allows_retry() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("input.appxbundle");
    small_bundle(&bundle);
    // Extend a valid ZIP's comment so its snapshot exceeds the file-size limit.
    let mut bytes = fs::read(&bundle).unwrap();
    let end = bytes.len();
    bytes[end - 2..].copy_from_slice(&8192u16.to_le_bytes());
    bytes.extend(std::iter::repeat_n(0, 8192));
    fs::write(&bundle, bytes).unwrap();
    let dest = dir.path().join("installed");
    let cli = env!("CARGO_BIN_EXE_xodus-cli");
    let result = Command::new("bash")
        .args([
            "-c",
            "trap '' XFSZ; ulimit -f 1; exec \"$@\"",
            "write-limit-test",
            cli,
            "install-bundle",
        ])
        .arg(&bundle)
        .arg(&dest)
        .arg("--allow-unsigned")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!dest.exists());
    assert_no_private_staging(dir.path());
    let result = Command::new(cli)
        .arg("install-bundle")
        .arg(&bundle)
        .arg(&dest)
        .arg("--allow-unsigned")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_no_private_staging(dir.path());
}

#[test]
fn framework_preparation_reserves_space_for_pending_application_layout() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let framework = dir.path().join("framework.appx");
    archive(&framework, &[("AppxManifest.xml", br#"<Package><Identity Name="Test.Framework" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/><Properties><Framework>true</Framework></Properties></Package>"#), ("framework.dll", &[0; 12000])]);
    let inner = dir.path().join("app.appx");
    archive(&inner, &[("AppxManifest.xml", br#"<Package><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/><Dependencies><PackageDependency Name="Test.Framework" Publisher="CN=Test" MinVersion="1.0.0.0"/></Dependencies><Applications><Application Id="App" Executable="Test.exe"/></Applications></Package>"#), ("Test.exe", &[0; 12000])]);
    let bundle = dir.path().join("input.appxbundle");
    archive(&bundle, &[("AppxMetadata/AppxBundleManifest.xml", br#"<Bundle><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0"/><Packages><Package Type="application" Architecture="x64" Version="1.0.0.0" FileName="app.appx"/></Packages></Bundle>"#), ("app.appx", &fs::read(inner).unwrap())]);
    // Intercept only the subprocess's OS free-space query. Each layout fits
    // separately, but both do not fit alongside the filesystem reserve.
    let source = dir.path().join("space.c");
    let shim = dir.path().join("space.so");
    fs::write(
        &source,
        r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <sys/statvfs.h>
#define SPACE_QUERY(name, type) \
int name(const char *path, struct type *out) { \
    int (*original)(const char *, struct type *) = dlsym(RTLD_NEXT, #name); \
    int result = original(path, out); \
    if (!result) out->f_bavail = (64ULL * 1024 * 1024 + 16384) / out->f_frsize; \
    return result; \
}
SPACE_QUERY(statvfs, statvfs)
SPACE_QUERY(statvfs64, statvfs64)
"#,
    )
    .unwrap();
    let compile = Command::new("cc")
        .args(["-shared", "-fPIC"])
        .arg(&source)
        .arg("-o")
        .arg(&shim)
        .arg("-ldl")
        .output()
        .unwrap();
    assert!(
        compile.status.success(),
        "{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let verifier = dir.path().join("verifier");
    let log = dir.path().join("verifier.log");
    fs::write(
        &verifier,
        "#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$VERIFY_LOG\"\nmkdir -p \"$5\"\n",
    )
    .unwrap();
    fs::set_permissions(&verifier, fs::Permissions::from_mode(0o755)).unwrap();
    let dest = dir.path().join("installed");
    let install = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_xodus-cli"));
        command
            .arg("install-bundle")
            .arg(&bundle)
            .arg(&dest)
            .arg("--framework")
            .arg(&framework)
            .arg("--package-tool")
            .arg(&verifier)
            .env("VERIFY_LOG", &log);
        command
    };
    let result = install().env("LD_PRELOAD", &shim).output().unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("insufficient disk space"));
    assert_eq!(fs::read_to_string(&log).unwrap(), "unbundle\n");
    assert!(!dest.exists());
    assert_no_private_staging(dir.path());
    let result = install().output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(dest.join("frameworks/0/framework.dll").is_file());
    assert!(dest.join("app/Test.exe").is_file());
}

#[test]
fn package_commands_install_inspect_prepare_and_run_local_and_legacy_metadata() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let inner = dir.path().join("app.appx");
    archive(&inner, &[("AppxManifest.xml", br#"<Package><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/><Applications><Application Id="App" Executable="bin/Test.exe"/></Applications></Package>"#), ("bin/Test.exe", b"fixture")]);
    let bundle = dir.path().join("input.appxbundle");
    archive(&bundle, &[("AppxMetadata/AppxBundleManifest.xml", br#"<Bundle><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0"/><Packages><Package Type="application" Architecture="x64" Version="1.0.0.0" FileName="app.appx"/></Packages></Bundle>"#), ("app.appx", &fs::read(inner).unwrap())]);
    let cli = env!("CARGO_BIN_EXE_xodus-cli");
    let destination = dir.path().join("installed");
    let invoke = |args: &[&str]| {
        Command::new(cli)
            .args(args)
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .output()
            .unwrap()
    };
    let result = invoke(&[
        "install-package",
        bundle.to_str().unwrap(),
        destination.to_str().unwrap(),
        "--allow-unsigned",
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let state_path = destination.join(".xodus-bundle.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    assert_eq!(state["package_format"], "APPXBUNDLE");
    let runner = dir.path().join("runner");
    fs::write(
        &runner,
        "#!/bin/sh\ntest -f \"$1\" || exit 1\nprintf ran > ../observed\nexit 23\n",
    )
    .unwrap();
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
    for legacy in [false, true] {
        if legacy {
            state.as_object_mut().unwrap().remove("package_format");
            fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
        }
        let inspect = invoke(&["inspect-package", destination.to_str().unwrap(), "--json"]);
        assert!(
            inspect.status.success(),
            "{}",
            String::from_utf8_lossy(&inspect.stderr)
        );
        let receipt: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
        assert_eq!(receipt["packageFormat"], "APPXBUNDLE");
        assert_eq!(receipt["ready"], true);
        assert_eq!(receipt["storeReady"], false);
        assert_eq!(receipt["unsignedDevelopment"], true);
        let prepare = invoke(&[
            "prepare-package-launch",
            destination.to_str().unwrap(),
            "--json",
        ]);
        assert!(
            prepare.status.success(),
            "{}",
            String::from_utf8_lossy(&prepare.stderr)
        );
        let prepared: serde_json::Value = serde_json::from_slice(&prepare.stdout).unwrap();
        assert_eq!(prepared["protocol"], "package-launch-v1");
        assert_eq!(prepared["installation"], receipt);
        assert_eq!(prepared["sessionContexts"], serde_json::json!([]));
        let run = invoke(&[
            "run-package",
            destination.to_str().unwrap(),
            runner.to_str().unwrap(),
            "--installation-id",
            receipt["installationId"].as_str().unwrap(),
        ]);
        assert_eq!(run.status.code(), Some(23));
        assert_eq!(fs::read(destination.join("observed")).unwrap(), b"ran");
        fs::remove_file(destination.join("observed")).unwrap();
        let stale = invoke(&[
            "run-package",
            destination.to_str().unwrap(),
            runner.to_str().unwrap(),
            "--installation-id",
            &"0".repeat(64),
        ]);
        assert!(!stale.status.success());
        assert!(!destination.join("observed").exists());
        let legacy_inspect = invoke(&["inspect-bundle", destination.to_str().unwrap(), "--json"]);
        assert!(
            !legacy_inspect.status.success(),
            "development is not Store readiness"
        );
    }
    state["package_format"] = "UNKNOWN".into();
    fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
    let invalid = invoke(&["inspect-package", destination.to_str().unwrap(), "--json"]);
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty());
}

fn package_command(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
        .args(args)
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .unwrap()
}

#[test]
fn standalone_appx_installs_inspects_and_runs_without_accounts() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("application.appx");
    let destination = dir.path().join("installed");
    for architecture in ["x64", "neutral"] {
        let manifest = format!(
            r#"<Package><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="{architecture}"/><Properties><Framework>false</Framework><ResourcePackage>false</ResourcePackage></Properties><Resources><Resource Language="en-us"/></Resources><Applications><Application Id="App" Executable="bin/Test.exe"/></Applications></Package>"#
        );
        archive(
            &input,
            &[
                ("AppxManifest.xml", manifest.as_bytes()),
                ("bin/Test.exe", b"fixture"),
                ("en-us/assets.txt", b"embedded"),
            ],
        );
        let result = package_command(&[
            "install-package",
            input.to_str().unwrap(),
            destination.to_str().unwrap(),
            "--allow-unsigned",
        ]);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let inspect =
            package_command(&["inspect-package", destination.to_str().unwrap(), "--json"]);
        assert!(
            inspect.status.success(),
            "{}",
            String::from_utf8_lossy(&inspect.stderr)
        );
        let receipt: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
        assert_eq!(receipt["packageFormat"], "APPX");
        assert_eq!(receipt["architecture"], architecture);
        assert_eq!(receipt["ready"], true);
        assert_eq!(receipt["storeReady"], false);
        let prepare = package_command(&[
            "prepare-package-launch",
            destination.to_str().unwrap(),
            "--json",
        ]);
        assert!(prepare.status.success());
        let prepared: serde_json::Value = serde_json::from_slice(&prepare.stdout).unwrap();
        assert_eq!(prepared["installation"], receipt);
        assert_eq!(prepared["sessionContexts"], serde_json::json!([]));
        let runner = dir.path().join("runner");
        fs::write(&runner, "#!/bin/sh\ntest \"$PWD\" = \"$(dirname \"$(dirname \"$1\")\")\" || exit 2\ntest -f en-us/assets.txt || exit 3\nprintf ran > ../observed\nexit 23\n").unwrap();
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
        let run = package_command(&[
            "run-package",
            destination.to_str().unwrap(),
            runner.to_str().unwrap(),
            "--installation-id",
            receipt["installationId"].as_str().unwrap(),
        ]);
        assert_eq!(
            run.status.code(),
            Some(23),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        assert_eq!(fs::read(destination.join("observed")).unwrap(), b"ran");
        fs::remove_file(destination.join("observed")).unwrap();
        let repeat = package_command(&[
            "install-package",
            input.to_str().unwrap(),
            destination.to_str().unwrap(),
            "--allow-unsigned",
        ]);
        assert!(!repeat.status.success());
        fs::write(destination.join("app/en-us/assets.txt"), b"altered!").unwrap();
        for command in ["inspect-package", "prepare-package-launch"] {
            assert!(
                !package_command(&[command, destination.to_str().unwrap(), "--json"])
                    .status
                    .success()
            );
        }
        assert!(
            !package_command(&[
                "run-package",
                destination.to_str().unwrap(),
                runner.to_str().unwrap(),
                "--installation-id",
                receipt["installationId"].as_str().unwrap()
            ])
            .status
            .success()
        );
        assert!(!destination.join("observed").exists());
        fs::remove_dir_all(&destination).unwrap();
    }
}

fn standalone_manifest(
    properties: &str,
    dependencies: &str,
    applications: &str,
    architecture: &str,
) -> String {
    format!(
        r#"<Package><Identity Name="Test.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="{architecture}"/>{properties}<Dependencies>{dependencies}</Dependencies><Applications>{applications}</Applications></Package>"#
    )
}
const APPX_APPLICATION: &str = r#"<Application Id="App" Executable="Test.exe"/>"#;
fn dependency(name: &str) -> String {
    format!(r#"<PackageDependency Name="{name}" Publisher="CN=Test" MinVersion="2.0.0.0"/>"#)
}
fn framework_archive(
    path: &Path,
    name: &str,
    publisher: &str,
    version: &str,
    architecture: &str,
    dependencies: &str,
) {
    let manifest = format!(
        r#"<Package><Identity Name="{name}" Publisher="{publisher}" Version="{version}" ProcessorArchitecture="{architecture}"/><Properties><Framework>true</Framework></Properties><Dependencies>{dependencies}</Dependencies></Package>"#
    );
    archive(
        path,
        &[
            ("AppxManifest.xml", manifest.as_bytes()),
            ("framework.dll", name.as_bytes()),
        ],
    );
}

#[test]
fn standalone_appx_owns_transitive_frameworks_and_revalidates_them_at_launch() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("app.appx");
    let direct = dir.path().join("direct.appx");
    let indirect = dir.path().join("indirect.appx");
    let manifest = standalone_manifest("", &dependency("Direct"), APPX_APPLICATION, "x64");
    archive(
        &input,
        &[
            ("AppxManifest.xml", manifest.as_bytes()),
            ("Test.exe", b"fixture"),
        ],
    );
    framework_archive(
        &direct,
        "Direct",
        "CN=Test",
        "2.0.0.0",
        "x64",
        &dependency("Indirect"),
    );
    framework_archive(&indirect, "Indirect", "CN=Test", "3.0.0.0", "neutral", "");
    let destination = dir.path().join("installed");
    // Input order must not decide dependency reachability.
    let install = package_command(&[
        "install-package",
        input.to_str().unwrap(),
        destination.to_str().unwrap(),
        "--allow-unsigned",
        "--framework",
        indirect.to_str().unwrap(),
        "--framework",
        direct.to_str().unwrap(),
    ]);
    assert!(
        install.status.success(),
        "{}",
        String::from_utf8_lossy(&install.stderr)
    );
    fs::remove_file(direct).unwrap();
    fs::remove_file(indirect).unwrap();
    let inspect = package_command(&["inspect-package", destination.to_str().unwrap(), "--json"]);
    assert!(
        inspect.status.success(),
        "{}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    let receipt: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
    assert_eq!(receipt["frameworkCount"], 2);
    let runner = dir.path().join("runner");
    fs::write(&runner, "#!/bin/sh\ntest -f \"$1\" || exit 2\ncase \"$WINEPATH\" in *frameworks*0*frameworks*1*) ;; *) exit 3;; esac\ntest \"$(cat ../frameworks/0/framework.dll)\" = Indirect || exit 4\ntest \"$(cat ../frameworks/1/framework.dll)\" = Direct || exit 5\nprintf ran > ../observed\n").unwrap();
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
    let run = || {
        package_command(&[
            "run-package",
            destination.to_str().unwrap(),
            runner.to_str().unwrap(),
            "--installation-id",
            receipt["installationId"].as_str().unwrap(),
        ])
    };
    assert!(run().status.success());
    fs::remove_file(destination.join("observed")).unwrap();
    fs::remove_file(destination.join("frameworks/0/framework.dll")).unwrap();
    assert!(!run().status.success());
    assert!(!destination.join("observed").exists());
}

#[test]
fn standalone_appx_rejects_incomplete_or_incompatible_framework_closures_and_allows_retry() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("app.appx");
    let direct = dir.path().join("direct.appx");
    let indirect = dir.path().join("indirect.appx");
    let destination = dir.path().join("installed");
    let manifest = standalone_manifest("", &dependency("Direct"), APPX_APPLICATION, "x64");
    archive(
        &input,
        &[
            ("AppxManifest.xml", manifest.as_bytes()),
            ("Test.exe", b"fixture"),
        ],
    );
    framework_archive(
        &direct,
        "Direct",
        "CN=Test",
        "2.0.0.0",
        "x64",
        &dependency("Indirect"),
    );
    for (name, publisher, version, architecture, deps) in [
        ("Other", "CN=Test", "2.0.0.0", "x64", String::new()),
        ("Indirect", "CN=Other", "2.0.0.0", "x64", String::new()),
        ("Indirect", "CN=Test", "1.0.0.0", "x64", String::new()),
        ("Indirect", "CN=Test", "2.0.0.0", "arm64", String::new()),
        (
            "Indirect",
            "CN=Test",
            "2.0.0.0",
            "x64",
            dependency("Missing"),
        ),
        (
            "Indirect",
            "CN=Test",
            "2.0.0.0",
            "x64",
            dependency("Direct"),
        ),
    ] {
        framework_archive(&indirect, name, publisher, version, architecture, &deps);
        let result = package_command(&[
            "install-package",
            input.to_str().unwrap(),
            destination.to_str().unwrap(),
            "--allow-unsigned",
            "--framework",
            direct.to_str().unwrap(),
            "--framework",
            indirect.to_str().unwrap(),
        ]);
        assert!(
            !result.status.success(),
            "{name} {publisher} {version} {architecture} {deps}"
        );
        assert!(!destination.exists());
        assert_no_private_staging(dir.path());
    }
    for frameworks in [
        vec![],
        vec![direct.to_str().unwrap()],
        vec![direct.to_str().unwrap(), direct.to_str().unwrap()],
        vec![direct.to_str().unwrap(); 33],
    ] {
        let mut args = vec![
            "install-package",
            input.to_str().unwrap(),
            destination.to_str().unwrap(),
            "--allow-unsigned",
        ];
        for framework in frameworks {
            args.extend(["--framework", framework]);
        }
        assert!(!package_command(&args).status.success());
        assert!(!destination.exists());
        assert_no_private_staging(dir.path());
    }
    fs::write(&indirect, b"corrupt archive").unwrap();
    let args = [
        "install-package",
        input.to_str().unwrap(),
        destination.to_str().unwrap(),
        "--allow-unsigned",
        "--framework",
        direct.to_str().unwrap(),
        "--framework",
        indirect.to_str().unwrap(),
    ];
    assert!(!package_command(&args).status.success());
    assert!(!destination.exists());
    assert_no_private_staging(dir.path());
    framework_archive(&indirect, "Indirect", "CN=Test", "2.0.0.0", "neutral", "");
    let retry = package_command(&args);
    assert!(
        retry.status.success(),
        "{}",
        String::from_utf8_lossy(&retry.stderr)
    );
}

#[test]
fn standalone_appx_unsafe_unsupported_and_ambiguous_inputs_never_publish() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input.appx");
    let destination = dir.path().join("installed");
    for manifest in [
        standalone_manifest("", "", APPX_APPLICATION, "arm64"),
        standalone_manifest("", "", APPX_APPLICATION, "x86"),
        standalone_manifest(
            "",
            "",
            &format!("{APPX_APPLICATION}{APPX_APPLICATION}"),
            "x64",
        ),
        standalone_manifest("", "", "", "x64"),
        standalone_manifest(
            "<Properties><Framework>true</Framework></Properties>",
            "",
            APPX_APPLICATION,
            "x64",
        ),
        standalone_manifest(
            "<Properties><ResourcePackage>true</ResourcePackage></Properties>",
            "",
            APPX_APPLICATION,
            "x64",
        ),
        standalone_manifest(
            "",
            "<ResourcePackageDependency Name=\"External\"/>",
            APPX_APPLICATION,
            "x64",
        ),
        standalone_manifest(
            "",
            "<MainPackageDependency Name=\"External\"/>",
            APPX_APPLICATION,
            "x64",
        ),
        standalone_manifest(
            "",
            "",
            r#"<Application Id="App" Executable="../Test.exe"/>"#,
            "x64",
        ),
        "<Package><Identity>".to_string(),
    ] {
        archive(
            &input,
            &[
                ("AppxManifest.xml", manifest.as_bytes()),
                ("Test.exe", b"fixture"),
            ],
        );
        let result = package_command(&[
            "install-package",
            input.to_str().unwrap(),
            destination.to_str().unwrap(),
            "--allow-unsigned",
        ]);
        assert!(!result.status.success(), "{manifest}");
        assert!(!destination.exists());
        assert_no_private_staging(dir.path());
    }
    let manifest = standalone_manifest("", "", APPX_APPLICATION, "x64");
    for extra in [
        "../escape",
        "%2e%2e/escape",
        "test.exe",
        "AppxMetadata/AppxBundleManifest.xml",
    ] {
        archive(
            &input,
            &[
                ("AppxManifest.xml", manifest.as_bytes()),
                ("Test.exe", b"fixture"),
                (extra, b"unsafe"),
            ],
        );
        assert!(
            !package_command(&[
                "install-package",
                input.to_str().unwrap(),
                destination.to_str().unwrap(),
                "--allow-unsigned"
            ])
            .status
            .success()
        );
        assert!(!destination.exists());
        assert!(!dir.path().join("escape").exists());
        assert_no_private_staging(dir.path());
    }
    archive(
        &input,
        &[
            ("AppxManifest.xml", manifest.as_bytes()),
            ("Test.exe", b"fixture"),
        ],
    );
    // Keep legacy bundle dispatch and explicit development options unchanged.
    for args in [
        vec![
            "install-bundle",
            input.to_str().unwrap(),
            destination.to_str().unwrap(),
            "--allow-unsigned",
        ],
        vec![
            "install-package",
            input.to_str().unwrap(),
            destination.to_str().unwrap(),
            "--allow-unsigned",
            "--embedded-resources-only",
        ],
        vec![
            "install-package",
            input.to_str().unwrap(),
            destination.to_str().unwrap(),
            "--package-tool",
            "/nonexistent/makemsix",
        ],
    ] {
        assert!(!package_command(&args).status.success());
        assert!(!destination.exists());
        assert_no_private_staging(dir.path());
    }
    let retry = package_command(&[
        "install-package",
        input.to_str().unwrap(),
        destination.to_str().unwrap(),
        "--allow-unsigned",
    ]);
    assert!(
        retry.status.success(),
        "{}",
        String::from_utf8_lossy(&retry.stderr)
    );
}

#[test]
fn standalone_appx_preserves_embedded_resources_and_refuses_external_indexes() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("app.appx");
    let destination = dir.path().join("installed");
    let manifest = standalone_manifest(
        "<Resources><Resource Language=\"en-us\"/></Resources>",
        "",
        APPX_APPLICATION,
        "x64",
    );
    for pri in [
        include_bytes!("fixtures/resources/external.pri").as_slice(),
        include_bytes!("fixtures/resources/schema-reference.pri"),
        b"malformed resource index",
    ] {
        archive(
            &input,
            &[
                ("AppxManifest.xml", manifest.as_bytes()),
                ("Test.exe", b"fixture"),
                ("resources.pri", pri),
            ],
        );
        let result = package_command(&[
            "install-package",
            input.to_str().unwrap(),
            destination.to_str().unwrap(),
            "--allow-unsigned",
        ]);
        assert!(!result.status.success());
        assert!(!destination.exists());
        assert_no_private_staging(dir.path());
    }
    let embedded = include_bytes!("fixtures/resources/en.pri");
    archive(
        &input,
        &[
            ("AppxManifest.xml", manifest.as_bytes()),
            ("Test.exe", b"fixture"),
            ("resources.pri", embedded),
        ],
    );
    let result = package_command(&[
        "install-package",
        input.to_str().unwrap(),
        destination.to_str().unwrap(),
        "--allow-unsigned",
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        fs::read(destination.join("app/resources.pri")).unwrap(),
        embedded
    );
    assert!(
        package_command(&["inspect-package", destination.to_str().unwrap(), "--json"])
            .status
            .success()
    );
}

#[test]
fn standalone_appx_session_preparation_and_execution_reject_invalid_or_conflicting_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("app.appx");
    let destination = dir.path().join("installed");
    let manifest = standalone_manifest(
        "",
        "",
        r#"<Application Id="App" Executable="bin/Test.exe"/>"#,
        "x64",
    );
    for (root, bin) in [
        (b"invalid JSON".as_slice(), br#"{"TitleId":123}"#.as_slice()),
        (br#"{"TitleId":0}"#, br#"{"TitleId":123}"#),
        (br#"{"TitleId":124}"#, br#"{"TitleId":123}"#),
        (
            br#"{"TitleId":123,"ClientId":"not-valid"}"#,
            br#"{"TitleId":123}"#,
        ),
    ] {
        archive(
            &input,
            &[
                ("AppxManifest.xml", manifest.as_bytes()),
                ("bin/Test.exe", b"fixture"),
                ("xboxservices.config", root),
                ("bin/xboxservices.config", bin),
            ],
        );
        let install = package_command(&[
            "install-package",
            input.to_str().unwrap(),
            destination.to_str().unwrap(),
            "--allow-unsigned",
        ]);
        assert!(install.status.success());
        let prepare = package_command(&[
            "prepare-package-launch",
            destination.to_str().unwrap(),
            "--json",
        ]);
        assert!(!prepare.status.success());
        assert!(prepare.stdout.is_empty());
        let inspect =
            package_command(&["inspect-package", destination.to_str().unwrap(), "--json"]);
        assert!(inspect.status.success());
        let receipt: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
        let run = package_command(&[
            "run-package",
            destination.to_str().unwrap(),
            "/bin/true",
            "--installation-id",
            receipt["installationId"].as_str().unwrap(),
        ]);
        assert!(
            !run.status.success(),
            "invalid session configuration must prevent execution"
        );

        fs::remove_dir_all(&destination).unwrap();
    }
}

#[test]
fn standalone_appx_verifier_refusal_cleans_owned_work_and_retry_uses_normal_unpack_policy() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("app.appx");
    let framework = dir.path().join("framework.appx");
    let destination = dir.path().join("installed");
    let manifest = standalone_manifest("", &dependency("Direct"), APPX_APPLICATION, "x64");
    archive(
        &input,
        &[
            ("AppxManifest.xml", manifest.as_bytes()),
            ("Test.exe", b"fixture"),
        ],
    );
    framework_archive(&framework, "Direct", "CN=Test", "2.0.0.0", "x64", "");
    let verifier = dir.path().join("verifier");
    let install = || {
        package_command(&[
            "install-package",
            input.to_str().unwrap(),
            destination.to_str().unwrap(),
            "--package-tool",
            verifier.to_str().unwrap(),
            "--framework",
            framework.to_str().unwrap(),
        ])
    };
    // External verifier fixture establishes invocation/cleanup, not signature trust.
    fs::write(
        &verifier,
        "#!/bin/sh\nmkdir -p \"$5\"\nprintf partial > \"$5/partial\"\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&verifier, fs::Permissions::from_mode(0o755)).unwrap();
    let refused = install();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("rejected application verification"));
    assert!(!destination.exists());
    assert_no_private_staging(dir.path());
    // Permit the application but reject the framework at the same public seam.
    fs::write(&verifier, format!("#!/bin/sh\ntest \"$#\" = 5 && test \"$1\" = unpack && test \"$2\" = -p && test \"$4\" = -d || exit 2\nif test -f '{}'; then exit 1; fi\nprintf checked > '{}'\n", dir.path().join("checked").display(), dir.path().join("checked").display())).unwrap();
    let refused = install();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("rejected framework verification"));
    assert!(!destination.exists());
    assert_no_private_staging(dir.path());
    fs::write(&verifier, "#!/bin/sh\ntest \"$#\" = 5 && test \"$1\" = unpack && test \"$2\" = -p && test \"$4\" = -d || exit 2\nmkdir -p \"$5\"\n").unwrap();
    let retry = install();
    assert!(
        retry.status.success(),
        "{}",
        String::from_utf8_lossy(&retry.stderr)
    );
    let inspected = package_command(&["inspect-package", destination.to_str().unwrap(), "--json"]);
    assert!(inspected.status.success());
    let receipt: serde_json::Value = serde_json::from_slice(&inspected.stdout).unwrap();
    assert_eq!(receipt["unsignedDevelopment"], false);
    assert_eq!(receipt["storeReady"], false);
    assert!(!install().status.success());
    assert!(
        package_command(&["inspect-package", destination.to_str().unwrap(), "--json"])
            .status
            .success()
    );
    assert_no_private_staging(dir.path());
}

#[test]
fn standalone_appx_encrypted_entries_are_explicitly_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("app.appx");
    let destination = dir.path().join("installed");
    let manifest = standalone_manifest("", "", APPX_APPLICATION, "x64");
    archive(
        &input,
        &[
            ("AppxManifest.xml", manifest.as_bytes()),
            ("Test.exe", b"fixture"),
        ],
    );
    let mut bytes = fs::read(&input).unwrap();
    // ZIP's general-purpose flag 0 marks password-protected content. No real keys.
    for offset in 0..bytes.len() - 10 {
        if &bytes[offset..offset + 4] == b"PK\x01\x02" {
            bytes[offset + 8] |= 1;
        } else if &bytes[offset..offset + 4] == b"PK\x03\x04" {
            bytes[offset + 6] |= 1;
        }
    }
    fs::write(&input, bytes).unwrap();
    let result = package_command(&[
        "install-package",
        input.to_str().unwrap(),
        destination.to_str().unwrap(),
        "--allow-unsigned",
    ]);
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("encrypted"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!destination.exists());
    assert_no_private_staging(dir.path());
}


fn bundle_application(bundle: &Path, name: &str, input: &Path) {
    let manifest = format!(
        r#"<Bundle><Identity Name="{name}" Publisher="CN=Test" Version="1.0.0.0"/><Packages><Package Type="application" Architecture="x64" Version="1.0.0.0" FileName="app.appx"/></Packages></Bundle>"#
    );
    archive(
        bundle,
        &[
            ("AppxMetadata/AppxBundleManifest.xml", manifest.as_bytes()),
            ("app.appx", &fs::read(input).unwrap()),
        ],
    );
}

#[test]
fn manifest_executable_casing_resolves_without_changing_package_files() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("application.appx");
    let manifest = br#"<Package><Identity Name="Case.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/><Applications><Application Id="App" Executable="BIN\Test.EXE"/></Applications></Package>"#;
    archive(
        &input,
        &[("AppxManifest.xml", manifest), ("bin/test.exe", b"fixture")],
    );
    let bundle = dir.path().join("input.appxbundle");
    bundle_application(&bundle, "Case.App", &input);
    let runner = dir.path().join("runtime");
    fs::write(&runner, "#!/bin/sh\ntest \"$1\" = \"$PWD/bin/test.exe\" || exit 2\ntest -f \"$1\" || exit 3\nexit 23\n").unwrap();
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
    for (index, source) in [&bundle, &input].iter().enumerate() {
        let dest = dir.path().join(format!("installed-{index}"));
        let dest = dest.to_str().unwrap();
        let installed = package_command(&[
            "install-package",
            source.to_str().unwrap(),
            dest,
            "--allow-unsigned",
        ]);
        assert!(
            installed.status.success(),
            "{}",
            String::from_utf8_lossy(&installed.stderr)
        );
        assert_eq!(
            fs::read(Path::new(dest).join("app/AppxManifest.xml")).unwrap(),
            manifest
        );
        let inspect = package_command(&["inspect-package", dest, "--json"]);
        assert!(
            inspect.status.success(),
            "{}",
            String::from_utf8_lossy(&inspect.stderr)
        );
        let receipt: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
        let prepared = package_command(&["prepare-package-launch", dest, "--json"]);
        assert!(
            prepared.status.success(),
            "{}",
            String::from_utf8_lossy(&prepared.stderr)
        );
        let result = package_command(&[
            "run-package",
            dest,
            runner.to_str().unwrap(),
            "--installation-id",
            receipt["installationId"].as_str().unwrap(),
        ]);
        assert_eq!(
            result.status.code(),
            Some(23),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

// A synthetic PE header suffices for the controlled runtime; no Windows code runs.
fn runtime_pe(machine: u16) -> Vec<u8> {
    let mut bytes = vec![0; 512];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[60..64].copy_from_slice(&64u32.to_le_bytes());
    bytes[64..68].copy_from_slice(b"PE\0\0");
    bytes[68..70].copy_from_slice(&machine.to_le_bytes());
    bytes[84..86].copy_from_slice(&224u16.to_le_bytes());
    let magic: u16 = if machine == 0x14c { 0x10b } else { 0x20b };
    bytes[88..90].copy_from_slice(&magic.to_le_bytes());
    bytes
}

#[test]
fn package_vfs_runtime_paths_follow_executable_architecture_and_preserve_environment() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("application.appx");
    let bundle = dir.path().join("input.appxbundle");
    let framework = dir.path().join("framework.appx");
    archive(&framework, &[("AppxManifest.xml", br#"<Package><Identity Name="Vfs.Framework" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/><Properties><Framework>true</Framework></Properties></Package>"#), ("framework.dll", b"framework"), ("VFS/SystemX86/support.dll", b"x86"), ("VFS/SystemX64/support.dll", b"x64")]);
    let runner = dir.path().join("runtime");
    fs::write(&runner, "#!/bin/sh\nprintf '%s\\n%s\\n%s\\n%s' \"$1\" \"$WINEPATH\" \"$WINEPREFIX\" \"${XODUS_RESOURCE_PATH-unset}\" > ../observed\nexit 23\n").unwrap();
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
    for (machine, selected) in [(0x14c, "SystemX86"), (0x8664, "SystemX64")] {
        archive(&input, &[("AppxManifest.xml", br#"<Package><Identity Name="Vfs.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/><Dependencies><PackageDependency Name="Vfs.Framework" Publisher="CN=Test" MinVersion="1.0.0.0"/></Dependencies><Applications><Application Id="App" Executable="BIN\Test.EXE"/></Applications></Package>"#), ("bin/test.exe", &runtime_pe(machine)), ("vfs/SystemX86/runtime.dll", b"x86"), ("vfs/SystemX64/runtime.dll", b"x64"), ("vfs/ProgramFilesX64/unrelated.dll", b"unrelated")]);
        bundle_application(&bundle, "Vfs.App", &input);
        for (index, source) in [&bundle, &input].iter().enumerate() {
            let dest = dir.path().join(format!("installed-{machine}-{index}"));
            let dest_str = dest.to_str().unwrap();
            let installed = package_command(&[
                "install-package",
                source.to_str().unwrap(),
                dest_str,
                "--allow-unsigned",
                "--framework",
                framework.to_str().unwrap(),
            ]);
            assert!(
                installed.status.success(),
                "{}",
                String::from_utf8_lossy(&installed.stderr)
            );
            let inspect = package_command(&["inspect-package", dest_str, "--json"]);
            assert!(
                inspect.status.success(),
                "{}",
                String::from_utf8_lossy(&inspect.stderr)
            );
            let receipt: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
            assert_eq!(receipt["architecture"], "x64");
            let prepared = package_command(&["prepare-package-launch", dest_str, "--json"]);
            assert!(prepared.status.success());
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&prepared.stdout).unwrap()["sessionContexts"],
                serde_json::json!([])
            );
            let result = Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
                .args([
                    "run-package",
                    dest_str,
                    runner.to_str().unwrap(),
                    "--installation-id",
                    receipt["installationId"].as_str().unwrap(),
                ])
                .env("WINEPATH", "inherited")
                .env("WINEPREFIX", "preserved-prefix")
                .env("XODUS_RESOURCE_PATH", "untrusted-resources")
                .output()
                .unwrap();
            assert_eq!(
                result.status.code(),
                Some(23),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let observed = fs::read_to_string(dest.join("observed")).unwrap();
            let lines: Vec<_> = observed.lines().collect();
            assert_eq!(lines[0], dest.join("app/bin/test.exe").to_str().unwrap());
            assert_eq!(
                lines[1],
                format!(
                    "Z:{};Z:{};Z:{};inherited",
                    dest.join("frameworks/0")
                        .to_str()
                        .unwrap()
                        .replace('/', "\\"),
                    dest.join(format!("app/vfs/{selected}"))
                        .to_str()
                        .unwrap()
                        .replace('/', "\\"),
                    dest.join(format!("frameworks/0/VFS/{selected}"))
                        .to_str()
                        .unwrap()
                        .replace('/', "\\")
                )
            );
            assert_eq!(lines[2], "preserved-prefix");
            assert_eq!(lines[3], "unset");
        }
    }
}

#[test]
fn unsafe_or_ambiguous_manifest_executables_never_publish() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("application.appx");
    let bundle = dir.path().join("input.appxbundle");
    let dest = dir.path().join("installed");
    for (declared, names) in [
        ("Test.EXE", vec!["Test.exe", "test.EXE"]),
        ("missing.exe", vec!["Test.exe"]),
        ("../Test.exe", vec!["Test.exe"]),
        ("bin/../../Test.exe", vec!["Test.exe"]),
        ("C:\\Test.exe", vec!["Test.exe"]),
        ("/Test.exe", vec!["Test.exe"]),
    ] {
        let manifest = format!(
            r#"<Package><Identity Name="Unsafe.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/><Applications><Application Id="App" Executable="{declared}"/></Applications></Package>"#
        );
        let mut entries = vec![("AppxManifest.xml", manifest.as_bytes())];
        entries.extend(names.iter().map(|name| (*name, b"fixture".as_slice())));
        archive(&input, &entries);
        bundle_application(&bundle, "Unsafe.App", &input);
        for source in [&input, &bundle] {
            let result = package_command(&[
                "install-package",
                source.to_str().unwrap(),
                dest.to_str().unwrap(),
                "--allow-unsigned",
            ]);
            assert!(
                !result.status.success(),
                "accepted {declared} from {source:?}"
            );
            assert!(!dest.exists());
            assert_no_private_staging(dir.path());
        }
    }
}

#[test]
fn package_launch_rejects_unowned_or_changed_executable_and_vfs_files() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("application.appx");
    let bundle = dir.path().join("input.appxbundle");
    let manifest = br#"<Package><Identity Name="Inventory.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/><Applications><Application Id="App" Executable="Test.EXE"/></Applications></Package>"#;
    archive(
        &input,
        &[
            ("AppxManifest.xml", manifest),
            ("test.exe", &runtime_pe(0x14c)),
            ("VFS/SystemX86/runtime.dll", b"original"),
            ("VFS/SystemX86/other.dll", b"other"),
        ],
    );
    bundle_application(&bundle, "Inventory.App", &input);
    for source in [&bundle, &input] {
        for mode in 0..13 {
            let dest = dir.path().join("installed");
            let dest_str = dest.to_str().unwrap();
            let installed = package_command(&[
                "install-package",
                source.to_str().unwrap(),
                dest_str,
                "--allow-unsigned",
            ]);
            assert!(
                installed.status.success(),
                "{}",
                String::from_utf8_lossy(&installed.stderr)
            );
            let inspect = package_command(&["inspect-package", dest_str, "--json"]);
            assert!(inspect.status.success());
            let receipt: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
            let app = dest.join("app");
            let exe = app.join("test.exe");
            let vfs = app.join("VFS/SystemX86");
            let dll = vfs.join("runtime.dll");
            match mode {
                0 => fs::remove_file(&exe).unwrap(),
                1 => fs::write(&exe, vec![0; 512]).unwrap(),
                2 => {
                    fs::remove_file(&exe).unwrap();
                    symlink(&input, &exe).unwrap();
                }
                3 => fs::remove_file(&dll).unwrap(),
                4 => fs::write(&dll, b"modified").unwrap(),
                5 => fs::write(vfs.join("injected.dll"), b"unowned").unwrap(),
                6 => {
                    fs::rename(&vfs, dest.join("outside-vfs")).unwrap();
                    symlink(dest.join("outside-vfs"), &vfs).unwrap();
                }
                7 => {
                    fs::remove_file(&dll).unwrap();
                    symlink(&input, &dll).unwrap();
                }
                11 => fs::write(app.join("TEST.EXE"), runtime_pe(0x14c)).unwrap(),
                8..=10 | 12 => {
                    let path = dest.join(".xodus-bundle.json");
                    let mut state: serde_json::Value =
                        serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                    if mode == 12 {
                        state["files"].as_array_mut().unwrap().retain(|file| {
                            !file["path"].as_str().unwrap().starts_with("VFS/SystemX86/")
                        });
                    } else if mode == 10 {
                        state["files"]
                            .as_array_mut()
                            .unwrap()
                            .retain(|file| file["path"] != "VFS/SystemX86/runtime.dll");
                    } else if mode == 9 {
                        state["files"]
                            .as_array_mut()
                            .unwrap()
                            .retain(|file| file["path"] != "test.exe");
                    } else {
                        state["executable"] = "../application.appx".into();
                    }
                    fs::write(path, serde_json::to_vec(&state).unwrap()).unwrap();
                }
                _ => unreachable!(),
            }
            for command in ["inspect-package", "prepare-package-launch"] {
                let result = package_command(&[command, dest_str, "--json"]);
                assert!(
                    !result.status.success(),
                    "accepted mutation {mode} in {command} for {source:?}"
                );
                assert!(result.stdout.is_empty());
            }
            let result = package_command(&[
                "run-package",
                dest_str,
                "/bin/true",
                "--installation-id",
                receipt["installationId"].as_str().unwrap(),
            ]);
            assert!(!result.status.success(), "launched mutation {mode}");
            fs::remove_dir_all(dest).unwrap();
        }
    }
}

#[test]
fn invalid_vfs_runtime_arrangements_never_publish() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("application.appx");
    let bundle = dir.path().join("input.appxbundle");
    for mode in 0..5 {
        let executable = match mode {
            0 => vec![0; 512],
            1 => runtime_pe(0xaa64),
            _ => runtime_pe(0x14c),
        };
        let mut entries = vec![("AppxManifest.xml", br#"<Package><Identity Name="Vfs.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/><Applications><Application Id="App" Executable="Test.exe"/></Applications></Package>"#.as_slice()), ("Test.exe", executable.as_slice()), ("VFS/SystemX86/runtime.dll", b"x86".as_slice())];
        if mode == 2 {
            entries.push(("vfs/systemx86/other.dll", b"ambiguous"));
        }
        if mode == 3 {
            entries.push(("vfs/other.dll", b"ambiguous parent"));
        }
        archive(&input, &entries);
        bundle_application(&bundle, "Vfs.App", &input);
        for source in [&input, &bundle] {
            let dest = dir.path().join(if mode == 4 {
                "installed;injected"
            } else {
                "installed"
            });
            let result = package_command(&[
                "install-package",
                source.to_str().unwrap(),
                dest.to_str().unwrap(),
                "--allow-unsigned",
            ]);
            assert!(!result.status.success(), "accepted VFS arrangement {mode}");
            assert!(!dest.exists());
            assert_no_private_staging(dir.path());
        }
    }
}

#[test]
fn executable_lookup_uses_nonexpanding_unicode_uppercase() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("unicode.appx");
    for (declared, names, accepted) in [
        ("Σ.exe", vec!["ς.exe"], false),
        ("σ.exe", vec!["σ.exe", "ς.exe"], true),
        ("ᾈ.exe", vec!["ᾀ.exe"], true),
        ("SS.exe", vec!["SS.exe", "ß.exe"], true),
        ("SS.exe", vec!["ß.exe"], false),
        ("k.exe", vec!["k.exe", "K.exe"], true),
        ("K.exe", vec!["k.exe"], false),
    ] {
        let manifest = format!(
            r#"<Package><Identity Name="Unicode.App" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/><Applications><Application Id="App" Executable="{declared}"/></Applications></Package>"#
        );
        let mut entries = vec![("AppxManifest.xml", manifest.as_bytes())];
        entries.extend(names.iter().map(|name| (*name, b"fixture".as_slice())));
        archive(&input, &entries);
        let dest = dir.path().join("installed");
        let result = package_command(&[
            "install-package",
            input.to_str().unwrap(),
            dest.to_str().unwrap(),
            "--allow-unsigned",
        ]);
        assert_eq!(
            result.status.success(),
            accepted,
            "{declared} against {names:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        if accepted {
            let inspect = package_command(&["inspect-package", dest.to_str().unwrap(), "--json"]);
            assert!(
                inspect.status.success(),
                "{}",
                String::from_utf8_lossy(&inspect.stderr)
            );
            fs::remove_dir_all(dest).unwrap();
        } else {
            assert!(!dest.exists());
        }
    }
}
