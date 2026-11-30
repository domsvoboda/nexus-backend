use std::{fs, io::Write, path::Path, process::Command};
use zip::{ZipWriter, write::SimpleFileOptions};

fn archive(path: &Path, entries: &[(&str, &[u8])]) {
    let mut zip = ZipWriter::new(fs::File::create(path).unwrap());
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
        "#!/bin/sh\nprintf '%s\\n%s\\n%s\\n%s\\n' \"$PWD\" \"$1\" \"$WINEPREFIX\" \"$WINEPATH\" > \"$OUTPUT\"\n",
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
    let output = dir.path().join("output");
    let result = Command::new(cli)
        .args(["run", install.to_str().unwrap(), runner.to_str().unwrap()])
        .env("WINEPREFIX", "test-prefix")
        .env("WINEPATH", "test-framework-path")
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
    archive(&framework, &[("AppxManifest.xml", br#"<Package><Identity Name="Test.Framework" Publisher="CN=Test" Version="2.0.0.0" ProcessorArchitecture="x64"/><Properties><Framework>true</Framework></Properties></Package>"#), ("framework.dll", b"framework")]);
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
    let invalid = Command::new(env!("CARGO_BIN_EXE_xodus-cli")).args(["run", install.to_str().unwrap(), runner.to_str().unwrap()]).env("OUTPUT", &output).output().unwrap();
    assert!(!invalid.status.success());
    fs::write(&state_path, original).unwrap();
    fs::remove_file(install.join("frameworks/0/framework.dll")).unwrap();
    let missing = Command::new(env!("CARGO_BIN_EXE_xodus-cli")).args(["run", install.to_str().unwrap(), runner.to_str().unwrap()]).env("OUTPUT", &output).output().unwrap();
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
    let missing = Command::new(cli).args(["install-bundle", bundle.to_str().unwrap(), dest.to_str().unwrap(), "--allow-unsigned"]).output().unwrap();
    assert!(!missing.status.success());
    for (name, publisher, version, arch) in [("Other", "CN=Test", "2.0.0.0", "x64"), ("Test.Framework", "CN=Other", "2.0.0.0", "x64"), ("Test.Framework", "CN=Test", "1.0.0.0", "x64"), ("Test.Framework", "CN=Test", "2.0.0.0", "arm64")] {
        let manifest = format!(r#"<Package><Identity Name="{name}" Publisher="{publisher}" Version="{version}" ProcessorArchitecture="{arch}"/><Properties><Framework>true</Framework></Properties></Package>"#);
        archive(&framework, &[("AppxManifest.xml", manifest.as_bytes()), ("framework.dll", b"framework")]);
        let result = Command::new(cli).args(["install-bundle", bundle.to_str().unwrap(), dest.to_str().unwrap(), "--allow-unsigned", "--framework", framework.to_str().unwrap()]).output().unwrap();
        assert!(!result.status.success(), "accepted {name} {publisher} {version} {arch}");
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
    let denied = Command::new(cli).args(["install-bundle", bundle.to_str().unwrap(), dest.to_str().unwrap(), "--allow-unsigned"]).output().unwrap();
    assert!(!denied.status.success());
    assert!(!dest.exists());
    let accepted = Command::new(cli).args(["install-bundle", bundle.to_str().unwrap(), dest.to_str().unwrap(), "--allow-unsigned", "--embedded-resources-only"]).output().unwrap();
    assert!(accepted.status.success(), "{}", String::from_utf8_lossy(&accepted.stderr));
    let state: serde_json::Value = serde_json::from_slice(&fs::read(dest.join(".xodus-bundle.json")).unwrap()).unwrap();
    assert_eq!(state["embedded_resources_only"], true);
}
