use std::{fs, process::Command};

#[test]
fn package_commands_advertise_only_implemented_formats_without_accounts() {
    let cli = env!("CARGO_BIN_EXE_xodus-cli");
    for (command, capability) in [
        ("install-package", "package-install-v1"),
        ("install-store-package", "store-package-install-v1"),
        ("install-store-package", "store-appx-install-v1"),
        ("install-store-package", "store-eappxbundle-install-v1"),
        ("install-store-package", "store-eappx-install-v1"),
        ("inspect-package", "eappx-launch-v1"),
        ("prepare-package-launch", "eappx-launch-v1"),
        ("run-package", "eappx-launch-v1"),
        ("inspect-package", "eappxbundle-launch-v1"),
        ("prepare-package-launch", "eappxbundle-launch-v1"),
        ("run-package", "eappxbundle-launch-v1"),
        ("resolve-package", "store-package-selection-v1"),
        ("inspect-package", "package-install-v1"),
        ("prepare-package-launch", "package-launch-v1"),
        ("run-package", "package-launch-v1"),
        ("package-install-support", "package-install-v1"),
    ] {
        let help = Command::new(cli)
            .args([command, "--help"])
            .output()
            .unwrap();
        assert!(
            help.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&help.stderr)
        );
        assert!(
            String::from_utf8_lossy(&help.stdout)
                .contains(&format!("Nexus capabilities: {capability}"))
        );
    }
    let support = Command::new(cli)
        .args(["package-install-support", "--json"])
        .env("PATH", "/must-not-exist")
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .unwrap();
    assert!(support.status.success());
    let value: serde_json::Value = serde_json::from_slice(&support.stdout).unwrap();
    assert_eq!(
        value,
        serde_json::json!({"schema":1,"available":false,"packageFormats":["APPXBUNDLE","APPX"],"storePackageFormats":["APPXBUNDLE","APPX","EAPPXBUNDLE","EAPPX"],"authorizedLocalPackageFormats":["EAPPXBUNDLE","EAPPX"]})
    );
}

#[test]
fn store_install_preflights_before_accessing_credentials() {
    for command in ["install-store-bundle", "install-store-package"] {
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("existing");
        fs::create_dir(&existing).unwrap();
        fs::write(existing.join("keep"), b"owned by user").unwrap();
        let cli = env!("CARGO_BIN_EXE_xodus-cli");
        for (destination, expected) in [
            (existing.clone(), "destination already exists"),
            (dir.path().join("new"), "verification-unavailable"),
        ] {
            let result = Command::new(cli)
                .args([
                    command,
                    "9AAAAAAAAAAA",
                    destination.to_str().unwrap(),
                    "--package-tool",
                    "/nonexistent/makemsix",
                ])
                .env_remove("DBUS_SESSION_BUS_ADDRESS")
                .output()
                .unwrap();
            assert!(!result.status.success());
            assert!(
                String::from_utf8_lossy(&result.stderr).contains(expected),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
        assert_eq!(fs::read(existing.join("keep")).unwrap(), b"owned by user");
        assert!(!dir.path().join("new").exists());
    }
}

#[test]
fn bundle_inspection_is_account_free_and_advertises_the_versioned_install_contract() {
    let cli = env!("CARGO_BIN_EXE_xodus-cli");
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(".xodus-bundle-installation"), b"bundle-v1\n").unwrap();
    fs::write(dir.path().join(".xodus-bundle.json"), b"{}").unwrap();
    let result = Command::new(cli).args(["inspect-bundle", dir.path().to_str().unwrap(), "--json"])
        .env_remove("DBUS_SESSION_BUS_ADDRESS").output().unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("Bundle validation:"));
    for command in ["install-store-bundle", "inspect-bundle"] {
        let help = Command::new(cli).args([command, "--help"]).output().unwrap();
        assert!(help.status.success());
        assert!(String::from_utf8_lossy(&help.stdout).contains("Nexus capabilities: store-bundle-install-v1"));
    }
}

#[test]
fn missing_bundle_verifier_is_reported_without_account_or_game_preparation() {
    let result = Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
        .args(["bundle-install-support", "--json"]).env("PATH", "/must-not-exist")
        .env_remove("DBUS_SESSION_BUS_ADDRESS").output().unwrap();
    assert!(result.status.success());
    let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(value, serde_json::json!({"schema":1,"available":false}));
}

#[test]
fn structured_bundle_install_reports_preparation_and_failure_without_fake_completion() {
    for command in ["install-store-bundle", "install-store-package"] {
        let cli = env!("CARGO_BIN_EXE_xodus-cli");
        let help = Command::new(cli)
            .args([command, "--help"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&help.stdout);
        assert!(text.contains("Nexus capabilities: store-bundle-progress-v1"));
        assert!(text.contains("--progress-json"));
        let dir = tempfile::tempdir().unwrap();
        let result = Command::new(cli)
            .args([
                command,
                "9AAAAAAAAAAA",
                dir.path().join("new").to_str().unwrap(),
                "--package-tool",
                "/nonexistent/verifier",
                "--progress-json",
            ])
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .output()
            .unwrap();
        assert!(!result.status.success());
        let records: Vec<serde_json::Value> = String::from_utf8(result.stdout)
            .unwrap()
            .lines()
            .map(|line| {
                serde_json::from_str(line.strip_prefix("NEXUS_BUNDLE_PROGRESS ").unwrap()).unwrap()
            })
            .collect();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0]["phase"], "preparing");
        assert_eq!(records[0]["totalBytes"], serde_json::Value::Null);
        assert_eq!(records[1]["phase"], "failed");
        assert_eq!(records[1]["completedBytes"], 0);
        assert!(!dir.path().join("new").exists());
    }
}

#[test]
fn package_progress_and_live_controls_require_explicit_version_negotiation() {
    for command in ["install-store-bundle", "install-store-package"] {
        let cli = env!("CARGO_BIN_EXE_xodus-cli");
        let help = Command::new(cli)
            .args([command, "--help"])
            .output()
            .unwrap();
        let help = String::from_utf8_lossy(&help.stdout);
        for expected in [
            "Nexus capabilities: store-bundle-progress-v2",
            "Nexus capabilities: store-bundle-controls-v1",
            "--progress-version",
            "--control-stdin",
        ] {
            assert!(help.contains(expected));
        }
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("new");
        for version in ["1", "2"] {
            let result = Command::new(cli)
                .args([
                    command,
                    "9AAAAAAAAAAA",
                    target.to_str().unwrap(),
                    "--package-tool",
                    "/nonexistent/verifier",
                    "--progress-json",
                    "--progress-version",
                    version,
                ])
                .output()
                .unwrap();
            assert!(!result.status.success());
            let records: Vec<serde_json::Value> = String::from_utf8(result.stdout)
                .unwrap()
                .lines()
                .map(|line| {
                    serde_json::from_str(line.strip_prefix("NEXUS_BUNDLE_PROGRESS ").unwrap())
                        .unwrap()
                })
                .collect();
            assert_eq!(records.len(), 2);
            assert!(
                records
                    .iter()
                    .all(|record| record["schema"].as_u64().unwrap().to_string() == version)
            );
            assert_eq!(records[1]["phase"], "failed");
        }
        let result = Command::new(cli)
            .args([
                command,
                "9AAAAAAAAAAA",
                target.to_str().unwrap(),
                "--progress-json",
                "--control-stdin",
            ])
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("control-requires-progress-v2"));
        assert!(!target.exists());
    }
}

#[test]
fn packaged_launch_contract_is_explicit_and_rejects_invalid_state_without_accounts() {
    let cli=env!("CARGO_BIN_EXE_xodus-cli");
    let dir=tempfile::tempdir().unwrap();
    for command in ["prepare-bundle-launch","run-store-bundle"] {
        let help=Command::new(cli).args([command,"--help"]).output().unwrap();
        assert!(help.status.success());
        assert!(String::from_utf8_lossy(&help.stdout).contains("Nexus capabilities: store-bundle-launch-v1"));
    }
    let output=Command::new(cli).args(["prepare-bundle-launch",dir.path().to_str().unwrap(),"--json"])
        .env_remove("DBUS_SESSION_BUS_ADDRESS").output().unwrap();
    assert!(!output.status.success());assert!(output.stdout.is_empty());
    let output=Command::new(cli).args(["run-store-bundle",dir.path().to_str().unwrap(),"/must-not-execute","--installation-id", &"0".repeat(64)])
        .env_remove("DBUS_SESSION_BUS_ADDRESS").output().unwrap();
    assert!(!output.status.success());assert!(output.stdout.is_empty());
}

#[test]
fn store_install_uses_the_explicit_portable_profile_after_preflight() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = tempfile::tempdir().unwrap();
    let home = fixture.path();
    let profiles = home.join("xodus/credential-profiles");
    let destination = home.join("installation");
    let verifier = home.join("verifier");
    let install = || {
        Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
            .env("HOME", home)
            .env("XDG_STATE_HOME", home)
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .args(["--credential-store", "portable", "--profile", "fixture"])
            .args(["install-store-package", "9AAAAAAAAAAA"])
            .arg(&destination)
            .arg("--package-tool")
            .arg(&verifier)
            .output()
            .unwrap()
    };

    let missing_verifier = install();
    assert!(!missing_verifier.status.success());
    assert!(String::from_utf8_lossy(&missing_verifier.stderr).contains("verification-unavailable"));
    assert!(!profiles.exists());

    fs::write(&verifier, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&verifier, fs::Permissions::from_mode(0o700)).unwrap();
    let missing_account = install();
    assert!(!missing_account.status.success());
    let stderr = String::from_utf8_lossy(&missing_account.stderr);
    assert!(stderr.contains("credentials-unavailable"), "{stderr}");
    assert!(profiles.join("fixture").is_dir());
    assert!(!destination.exists());
}
