use super::*;
fn encrypted_fixture(f: &Fixture, bytes: &[u8]) -> std::path::PathBuf {
    {
        let mut s = f.state.lock().unwrap();
        let old_hash = STANDARD.encode(Sha256::digest(&s.bytes));
        let hash = STANDARD.encode(Sha256::digest(bytes));
        let old_size = s.bytes.len().to_string();
        s.sync = s
            .sync
            .replace(&old_hash, &hash)
            .replace(
                &format!("Size=\"{old_size}\""),
                &format!("Size=\"{}\"", bytes.len()),
            )
            .replace("Test.App", "Example.Reader")
            .replace("2.0.0.0", "2.3.4.5");
        let package = &mut s.catalog["Product"]["DisplaySkuAvailabilities"][0]["Sku"]["Properties"]
            ["Packages"][0];
        package["PackageFullName"] = json!("Example.Reader_2.3.4.5_neutral_~_8wekyb3d8bbwe");
        package["PackageFormat"] = json!("EAppxBundle");
        package["Hash"] = json!(hash);
        package["Architectures"] = json!(["x64", "neutral"]);
        package["PlatformDependencies"] = json!([{"PlatformName":"Windows.Desktop"}]);
        s.catalog["Product"]["ProductType"] = json!("Game");
        s.bytes = bytes.to_vec();
        s.locations = "<Locations><FileLocation><FileDigest>AAAAAAAAAAAAAAAAAAAAAAAAAAA=</FileDigest><Url>http://tlu.dl.delivery.mp.microsoft.com/payload?SECRET</Url></FileLocation></Locations>".into();
        s.edge["Payload"]["Skus"][0]["FulfillmentData"] = json!(
            s.edge["Payload"]["Skus"][0]["FulfillmentData"]
                .as_str()
                .unwrap()
                .replace("Test.App", "Example.Reader")
        );
    }
    if bytes.starts_with(b"EXPH") {
        standalone_catalog(f);
    }
    let archive = f.dir.path().join("original.anything");
    fs::write(&archive, bytes).unwrap();
    archive
}
async fn execute_encrypted(
    f: &Fixture,
    archive: &Path,
    account: &mut EncryptedAccount,
) -> crate::store_delivery::Result<()> {
    execute_encrypted_sku(f, archive, account, None).await
}
async fn execute_encrypted_sku(
    f: &Fixture,
    archive: &Path,
    account: &mut EncryptedAccount,
    sku: Option<&str>,
) -> crate::store_delivery::Result<()> {
    execute_encrypted_command(f, Some(archive), account, sku).await
}
async fn execute_encrypted_command(
    f: &Fixture, archive: Option<&Path>, account: &mut EncryptedAccount, sku: Option<&str>,
) -> crate::store_delivery::Result<()> {
    use clap::Parser;
    let tool = f.tool();
    let destination = f.dest();
    let mut arguments = vec![
        "cli",
        "install-store-package",
        "9AAAAAAAAAAA",
        destination.to_str().unwrap(),
        "--package-tool",
        &tool,
    ];
    if let Some(archive) = archive { arguments.extend(["--archive", archive.to_str().unwrap()]); }
    if let Some(sku) = sku {
        arguments.extend(["--selected-sku", sku]);
    }
    let args = crate::CliArgs::try_parse_from(arguments).unwrap();
    let mut installer = ControlledInstaller {
        delivery: &f.delivery,
        account,
        result: None,
    };
    crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer)
        .await
        .unwrap();
    installer.result.unwrap()
}
#[tokio::test]
async fn encrypted_local_command_installs_inspects_and_runs_without_reissuing_keys() {
    let f = Fixture::new();
    let archive = encrypted_fixture(
        &f,
        include_bytes!("../tests/fixtures/encrypted/install.exbh"),
    );
    let mut selected = EncryptedAccount::new();
    assert_eq!(execute_encrypted(&f, &archive, &mut selected).await, Ok(()));
    assert_eq!(selected.issued, 1);
    assert_eq!(selected.inner.calls, 2);
    assert_eq!(f.state.lock().unwrap().payload_requests, 0);
    assert_eq!(
        execute_encrypted(&f, &archive, &mut EncryptedAccount::new()).await,
        Err("installation destination already exists")
    );
    let source = f.dest();
    let receipt = crate::uwp_package::inspect_package(source.to_str().unwrap()).unwrap();
    assert_eq!(receipt["packageFormat"], "EAPPXBUNDLE");
    assert_eq!(receipt["verificationPolicy"], "microsoft-delivery");
    assert_eq!(receipt["publisherSignatureVerified"], false);
    let runner = f.dir.path().join("runner");
    fs::write(
        &runner,
        r#"#!/usr/bin/env python3
import sys
from pathlib import Path
assert Path.cwd().name == 'app'
assert Path(sys.argv[1]) == Path.cwd() / 'Game.exe'
assert Path(sys.argv[1]).read_bytes() == b'synthetic executable'
"#,
    )
    .unwrap();
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
    let launch = crate::uwp_package::prepare_package_launch(source.to_str().unwrap()).unwrap();
    assert_eq!(
        crate::uwp_package::launch_package(
            source.to_str().unwrap(),
            runner.to_str().unwrap(),
            launch["installation"]["installationId"].as_str().unwrap()
        ),
        ExitCode::SUCCESS
    );
    fs::write(source.join("app/Game.exe"), b"corrupt").unwrap();
    assert!(crate::uwp_package::inspect_package(source.to_str().unwrap()).is_err());
}
struct EncryptedAccount {
    inner: SyntheticAccount,
    issued: usize,
    failure: Option<&'static str>,
    replace: Option<std::path::PathBuf>,
}
impl EncryptedAccount {
    fn new() -> Self {
        Self {
            inner: account(),
            issued: 0,
            failure: None,
            replace: None,
        }
    }
}
#[async_trait::async_trait(?Send)]
impl Account for EncryptedAccount {
    async fn authorize(&mut self, product: &str, sku: &str) -> crate::store_delivery::Result<()> {
        if sku != "0010" {
            self.validate()?;
            return if self.failure == Some("sku-ambiguous") {
                Ok(())
            } else {
                Err("eligibility-missing")
            };
        }
        self.inner.authorize(product, sku).await
    }
    fn validate(&self) -> crate::store_delivery::Result<()> {
        self.inner.validate()
    }
    async fn content_keys(
        &mut self,
        _: &crate::store_delivery::Binding,
    ) -> crate::store_delivery::Result<eappx::keys::KeyCollection> {
        self.issued += 1;
        if let Some(path) = &self.replace {
            fs::write(path, b"replacement after snapshot").unwrap();
        }
        if self.failure == Some("refused") {
            return Err("content-license-refused");
        }
        if self.failure == Some("account") {
            self.inner.changed = true;
        }

        let mut keys = eappx::keys::KeyCollection::default();
        for start in [32u8, 64, 96] {
            keys.add(
                eappx::keys::KeyId::Guid((
                    uuid::Uuid::from_bytes_le(
                        (start..start + 16).collect::<Vec<_>>().try_into().unwrap(),
                    ),
                    uuid::Uuid::from_bytes_le(
                        (start + 16..start + 32)
                            .collect::<Vec<_>>()
                            .try_into()
                            .unwrap(),
                    ),
                )),
                (0..32).collect(),
            );
        }
        match self.failure {
            Some("missing-outer") => {
                keys.keys.remove(&eappx::keys::KeyId::Guid((
                    uuid::Uuid::from_bytes_le((64..80).collect::<Vec<_>>().try_into().unwrap()),
                    uuid::Uuid::from_bytes_le((80..96).collect::<Vec<_>>().try_into().unwrap()),
                )));
            }
            Some("missing-inner") => {
                keys.keys.remove(&eappx::keys::KeyId::Guid((
                    uuid::Uuid::from_bytes_le((32..48).collect::<Vec<_>>().try_into().unwrap()),
                    uuid::Uuid::from_bytes_le((48..64).collect::<Vec<_>>().try_into().unwrap()),
                )));
            }
            Some("missing-resource" | "wrong-resource") => {
                let id = eappx::keys::KeyId::Guid((
                    uuid::Uuid::from_bytes_le((96..112).collect::<Vec<_>>().try_into().unwrap()),
                    uuid::Uuid::from_bytes_le((112..128).collect::<Vec<_>>().try_into().unwrap()),
                ));
                if self.failure == Some("missing-resource") {
                    keys.keys.remove(&id);
                } else {
                    keys.keys.get_mut(&id).unwrap()[0] ^= 1;
                }
            }
            Some("same-first") => {
                let previous = std::mem::take(&mut keys.keys);
                for (id, value) in previous {
                    if let eappx::keys::KeyId::Guid((first, _)) = id {
                        keys.add(eappx::keys::KeyId::Guid((first, uuid::Uuid::nil())), value);
                    }
                }
            }
            Some("wrong") => {
                for value in keys.keys.values_mut() {
                    value[0] ^= 1;
                }
            }
            Some("malformed") => {
                for value in keys.keys.values_mut() {
                    value.truncate(16);
                }
            }
            _ => (),
        }
        Ok(keys)
    }
}

#[tokio::test]
async fn encrypted_local_command_rejects_keys_and_authorization_without_publication() {
    for failure in [
        "refused",
        "missing-outer",
        "missing-inner",
        "wrong",
        "malformed",
        "same-first",
        "account",
        "final-account",
        "final-refused",
        "cancel",
    ] {
        let f = Fixture::new();
        let archive = encrypted_fixture(
            &f,
            include_bytes!("../tests/fixtures/encrypted/install.exbh"),
        );
        let mut selected = EncryptedAccount::new();
        selected.failure = Some(failure);
        if failure == "final-account" {
            selected.inner.change_on_final = true;
        }
        if failure == "final-refused" {
            selected.inner.deny = Some(2);
        }
        if failure == "cancel" {
            selected.inner.cancel_on_final = Some(Cancellation::default());
        }
        let result = if failure == "cancel" {
            let control = selected.inner.cancel_on_final.clone().unwrap();
            let mut progress = Progress::new(false);
            acquire_controlled(
                "9AAAAAAAAAAA",
                &f.dest(),
                None,
                Some(&f.tool()),
                &f.delivery,
                &mut selected,
                StoreScope { update: None,
                    selected_sku: None,
                    archive: archive.to_str(),
                    accept_appx: true,
                    market: "US",
                    content_id: None,
                    progress_json: false,
                    progress_version: 1,
                    control_stdin: false,
                },
                &control,
                &mut progress,
            )
            .await
        } else {
            execute_encrypted(&f, &archive, &mut selected).await
        };
        assert!(result.is_err(), "{failure}");
        assert!(!f.dest().exists(), "{failure}");
        assert!(fs::read_dir(f.dir.path()).unwrap().all(|e| {
            !e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".xodus")
        }));
        assert_eq!(
            execute_encrypted(&f, &archive, &mut EncryptedAccount::new()).await,
            Ok(())
        );
    }
}

#[tokio::test]
async fn encrypted_local_command_binds_metadata_and_owned_bytes() {
    for failure in [
        "plaintext",
        "digest",
        "size",
        "content",
        "family",
        "version",
        "snapshot",
    ] {
        let f = Fixture::new();
        let mut bytes = include_bytes!("../tests/fixtures/encrypted/install.exbh").to_vec();
        if failure == "plaintext" {
            // Rebind delivery to a damaged ciphertext: plaintext integrity must
            // still reject it, independently of the original archive digest.
            bytes[1000] ^= 1;
        }
        let archive = encrypted_fixture(&f, &bytes);
        let mut selected = EncryptedAccount::new();
        match failure {
            "plaintext" => (),
            "digest" => {
                let mut bytes = fs::read(&archive).unwrap();
                bytes[1000] ^= 1;
                fs::write(&archive, bytes).unwrap();
            }
            "size" => {
                fs::write(&archive, b"short").unwrap();
            }
            "content" => {
                let mut s = f.state.lock().unwrap();
                s.sync = s.sync.replace(
                    "10000000-0000-0000-0000-000000000001",
                    "90000000-0000-0000-0000-000000000001",
                );
            }
            "family" => {
                let mut s = f.state.lock().unwrap();
                s.edge["Payload"]["Skus"][0]["FulfillmentData"] = json!(
                    s.edge["Payload"]["Skus"][0]["FulfillmentData"]
                        .as_str()
                        .unwrap()
                        .replace("Example.Reader", "Other.Reader")
                );
            }
            "version" => {
                let mut s = f.state.lock().unwrap();
                let catalog = s.catalog.to_string().replace("2.3.4.5", "2.3.4.6");
                s.catalog = serde_json::from_str(&catalog).unwrap();
                s.sync = s.sync.replace("2.3.4.5", "2.3.4.6");
            }
            "snapshot" => {
                selected.replace = Some(archive.clone());
            }
            _ => unreachable!(),
        }
        let result = execute_encrypted(&f, &archive, &mut selected).await;
        if failure == "snapshot" {
            assert_eq!(result, Ok(()));
            assert_eq!(
                fs::read(f.dest().join("app/Game.exe")).unwrap(),
                b"synthetic executable"
            );
        } else {
            assert!(result.is_err(), "{failure}");
            assert!(!f.dest().exists());
        }
    }
}

#[tokio::test]
async fn encrypted_local_command_resolves_transitive_frameworks_and_rejects_conflicts() {
    for bytes in [include_bytes!("../tests/fixtures/encrypted/install-framework.exbh").as_slice(), include_bytes!("../tests/fixtures/encrypted/install-framework.exph").as_slice()] {
    for conflict in ["none", "version", "publisher", "encrypted"] {
        let f = Fixture::new();
        let archive = encrypted_fixture(
            &f,
            bytes,
        );
        f.framework(
            "Framework.A",
            "1.0.0.0",
            "x64",
            &if conflict == "publisher" {
                dependency("Framework.B", "2.0.0.0")
                    + &dependency("Framework.B", "2.0.0.0").replace(PUBLISHER, "CN=Other")
            } else {
                dependency("Framework.B", "2.0.0.0")
            },
        );
        f.framework(
            "Framework.B",
            if conflict == "version" {
                "1.0.0.0"
            } else {
                "2.0.0.0"
            },
            "neutral",
            "",
        );
        if conflict == "encrypted" {
            let mut state = f.state.lock().unwrap();
            let key = "/payload/framework-100";
            let old = state.frameworks[key].clone();
            let bytes = include_bytes!("../tests/fixtures/encrypted/install.exbh").to_vec();
            state.sync = state
                .sync
                .replace(
                    &STANDARD.encode(Sha256::digest(&old)),
                    &STANDARD.encode(Sha256::digest(&bytes)),
                )
                .replace(
                    &format!("Size=\"{}\"", old.len()),
                    &format!("Size=\"{}\"", bytes.len()),
                );
            state.frameworks.insert(key.into(), bytes);
        }
        let mut selected = EncryptedAccount::new();
        let result = execute_encrypted(&f, &archive, &mut selected).await;
        if conflict != "none" {
            assert!(result.is_err());
            assert!(!f.dest().exists());
        } else {
            assert_eq!(result, Ok(()));
            assert_eq!(
                crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap()["frameworkCount"],
                2
            );
            fs::remove_file(f.dest().join("frameworks/1/Framework.dll")).unwrap();
            assert!(
                crate::uwp_package::prepare_package_launch(f.dest().to_str().unwrap()).is_err()
            );
        }
    }
    }
}

#[tokio::test]
async fn encrypted_local_command_resolves_current_multiple_retail_skus() {
    for both_authorized in [false, true] {
        let f = Fixture::new();
        let archive = encrypted_fixture(
            &f,
            include_bytes!("../tests/fixtures/encrypted/install.exbh"),
        );
        {
            let mut state = f.state.lock().unwrap();
            let mut row = state.catalog["Product"]["DisplaySkuAvailabilities"][0].clone();
            row["Sku"]["SkuId"] = json!("0017");
            state.catalog["Product"]["DisplaySkuAvailabilities"]
                .as_array_mut()
                .unwrap()
                .push(row);
            let mut edge = state.edge["Payload"]["Skus"][0].clone();
            edge["SkuId"] = json!("0017");
            edge["FulfillmentData"] = json!(
                edge["FulfillmentData"]
                    .as_str()
                    .unwrap()
                    .replace("0010", "0017")
            );
            state.edge["Payload"]["Skus"]
                .as_array_mut()
                .unwrap()
                .push(edge);
        }
        let mut selected = EncryptedAccount::new();
        if both_authorized {
            selected.failure = Some("sku-ambiguous");
        }
        let result = execute_encrypted(&f, &archive, &mut selected).await;
        assert_eq!(result, Ok(()));
        let metadata: Value =
            serde_json::from_slice(&fs::read(f.dest().join(".xodus-bundle.json")).unwrap())
                .unwrap();
        assert_eq!(metadata["store"]["sku"], "0010");
    }
}

#[tokio::test]
async fn encrypted_local_command_accepts_neutral_and_plaintext_application_members() {
    for bytes in [
        include_bytes!("../tests/fixtures/encrypted/install-neutral.exbh").as_slice(),
        include_bytes!("../tests/fixtures/encrypted/install-plaintext.exbh").as_slice(),
    ] {
        let f = Fixture::new();
        let archive = encrypted_fixture(&f, bytes);
        assert_eq!(
            execute_encrypted(&f, &archive, &mut EncryptedAccount::new()).await,
            Ok(())
        );
        assert_eq!(
            crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap()["packageFormat"],
            "EAPPXBUNDLE"
        );
    }
}

#[tokio::test]
async fn encrypted_local_command_ignores_unrelated_retail_skus_but_rejects_malformed_candidates() {
    for sibling in ["empty", "format", "x86", "malformed", "conflicting-content"] {
        let f = Fixture::new();
        let archive = encrypted_fixture(
            &f,
            include_bytes!("../tests/fixtures/encrypted/install.exbh"),
        );
        {
            let mut state = f.state.lock().unwrap();
            let mut row = state.catalog["Product"]["DisplaySkuAvailabilities"][0].clone();
            row["Sku"]["SkuId"] = json!(if sibling == "conflicting-content" {
                "0010"
            } else {
                "0017"
            });
            match sibling {
                "empty" => row["Sku"]["Properties"]["Packages"] = json!([]),
                "format" => {
                    row["Sku"]["Properties"]["Packages"][0]["PackageFormat"] = json!("MSIXVC")
                }
                "x86" => {
                    row["Sku"]["Properties"]["Packages"][0]["PackageFullName"] =
                        json!("Example.Reader_2.3.4.5_x86_~_8wekyb3d8bbwe")
                }
                "malformed" => row["Sku"]["Properties"]["Packages"][0]["Hash"] = json!("invalid"),
                "conflicting-content" => {
                    row["Sku"]["Properties"]["Packages"][0]["ContentId"] =
                        json!("90000000-0000-0000-0000-000000000001")
                }
                _ => unreachable!(),
            }
            state.catalog["Product"]["DisplaySkuAvailabilities"]
                .as_array_mut()
                .unwrap()
                .push(row);
            if sibling == "malformed" {
                let mut edge = state.edge["Payload"]["Skus"][0].clone();
                edge["SkuId"] = json!("0017");
                edge["FulfillmentData"] = json!(
                    edge["FulfillmentData"]
                        .as_str()
                        .unwrap()
                        .replace("0010", "0017")
                );
                state.edge["Payload"]["Skus"]
                    .as_array_mut()
                    .unwrap()
                    .push(edge);
            }
        }
        let result = execute_encrypted(&f, &archive, &mut EncryptedAccount::new()).await;
        if matches!(sibling, "malformed" | "conflicting-content") {
            assert!(result.is_err(), "{sibling}");
            assert!(!f.dest().exists());
        } else {
            assert_eq!(result, Ok(()), "{sibling}");
        }
    }
}

#[tokio::test]
async fn encrypted_local_command_progress_is_indeterminate_and_owner_disconnect_cancels() {
    for disconnect in [false, true] {
        let f = Fixture::new();
        let archive = encrypted_fixture(
            &f,
            include_bytes!("../tests/fixtures/encrypted/install.exbh"),
        );
        let control = Cancellation::default();
        let (reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let output = Arc::new(Mutex::new(Vec::new()));
        let mut progress = Progress::with_output(Some(Box::new(ProgressCapture(output.clone()))))
            .with_version(2)
            .with_controls(reader, control.clone());
        let mut selected = EncryptedAccount::new();
        let owner = if disconnect {
            // Keep authorization in flight until the control reader observes EOF.
            // Otherwise publication can win the race before cancellation is seen.
            selected.inner.pending_on_final = true;
            selected.inner.disconnect_on_final = Some(writer);
            None
        } else {
            Some(writer)
        };
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            acquire_controlled(
                "9AAAAAAAAAAA",
                &f.dest(),
                None,
                Some(&f.tool()),
                &f.delivery,
                &mut selected,
                StoreScope { update: None,
                    selected_sku: None,
                    archive: archive.to_str(),
                    accept_appx: true,
                    market: "US",
                    content_id: None,
                    progress_json: true,
                    progress_version: 2,
                    control_stdin: true,
                },
                &control,
                &mut progress,
            ),
        )
        .await
        .expect("owner disconnection must interrupt final authorization");
        drop(owner);
        if disconnect {
            assert!(result.is_err());
            assert!(!f.dest().exists());
        } else {
            assert_eq!(result, Ok(()));
        }
        let records = progress_records(&output);
        assert!(records.iter().any(|r| r["phase"] == "finalizing"));
        assert!(records.iter().all(|r| r["phase"] != "downloading"
            && r["canPause"] == false
            && r["package"].is_null()
            && r["totalBytes"].is_null()));
    }
}

#[tokio::test]
async fn encrypted_store_command_acquires_inspects_and_runs() {
    use clap::Parser;
    let f = Fixture::new();
    let bytes = include_bytes!("../tests/fixtures/encrypted/install.exbh");
    encrypted_fixture(&f, bytes);
    let tool = f.tool();
    let dest = f.dest();
    let args = crate::CliArgs::try_parse_from([
        "cli", "install-store-package", "9AAAAAAAAAAA", dest.to_str().unwrap(),
        "--selected-content-id", "10000000-0000-0000-0000-000000000001",
        "--package-tool", &tool,
    ]).unwrap();
    let mut selected = EncryptedAccount::new();
    let mut installer = ControlledInstaller { delivery: &f.delivery, account: &mut selected, result: None };
    crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await.unwrap();
    assert_eq!(installer.result.unwrap(), Ok(()));
    assert_eq!(selected.issued, 1);
    assert_eq!(selected.inner.calls, 2);
    assert_eq!(f.state.lock().unwrap().payload_requests, 1);
    let receipt = crate::uwp_package::inspect_package(dest.to_str().unwrap()).unwrap();
    assert_eq!(receipt["packageFormat"], "EAPPXBUNDLE");
    assert_eq!(receipt["verificationPolicy"], "microsoft-delivery");
    assert_eq!(receipt["publisherSignatureVerified"], false);
    let runner = f.dir.path().join("runner");
    fs::write(&runner, "#!/bin/sh\ntest \"$1\" = \"$PWD/Game.exe\" && test -f \"$1\"\n").unwrap();
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
    let launch = crate::uwp_package::prepare_package_launch(dest.to_str().unwrap()).unwrap();
    assert_eq!(crate::uwp_package::launch_package(dest.to_str().unwrap(), runner.to_str().unwrap(),
        launch["installation"]["installationId"].as_str().unwrap()), ExitCode::SUCCESS);
}

fn download_scope() -> StoreScope<'static> {
    StoreScope { update: None, archive: None, selected_sku: None, accept_appx: true, progress_json: true,
        progress_version: 2, control_stdin: false, market: "US", content_id: None }
}

#[tokio::test]
async fn encrypted_store_failures_preserve_destinations_and_retry_without_opt_in() {
    for failure in ["digest", "size", "binding", "family", "http", "host", "redirect", "refused", "account", "transfer-account", "final-account", "final-refused", "wrong"] {
        let f = Fixture::new();
        encrypted_fixture(&f, include_bytes!("../tests/fixtures/encrypted/install.exbh"));
        let (catalog, edge, sync, bytes, locations) = {
            let s = f.state.lock().unwrap();
            (s.catalog.clone(), s.edge.clone(), s.sync.clone(), s.bytes.clone(), s.locations.clone())
        };
        let mut selected = EncryptedAccount::new();
        match failure {
            "digest" => f.state.lock().unwrap().bytes[1000] ^= 1,
            "size" => { f.state.lock().unwrap().bytes.pop(); },
            "binding" => {
                let mut s = f.state.lock().unwrap();
                s.sync = s.sync.replace("10000000-0000-0000-0000-000000000001", "90000000-0000-0000-0000-000000000001");
            }
            "family" => {
                let mut s = f.state.lock().unwrap();
                let value = s.edge.to_string().replace("Example.Reader", "Other.Reader");
                s.edge = serde_json::from_str(&value).unwrap();
            }
            "http" | "host" => {
                let url = if failure == "http" { "http://unknown.dl.delivery.mp.microsoft.com/payload" }
                    else { "https://dl.delivery.mp.microsoft.com.attacker.invalid/payload" };
                f.state.lock().unwrap().locations = format!("<Locations><FileLocation><FileDigest>AAAAAAAAAAAAAAAAAAAAAAAAAAA=</FileDigest><Url>{url}</Url></FileLocation></Locations>");
            }
            "redirect" => f.state.lock().unwrap().status = 302,
            "transfer-account" => selected.inner.change_after_payloads = Some((f.state.clone(), 1)),
            "final-account" => selected.inner.change_on_final = true,
            "final-refused" => selected.inner.deny = Some(2),
            other => selected.failure = Some(other),
        }
        assert!(execute_encrypted_command(&f, None, &mut selected, None).await.is_err(), "{failure}");
        assert!(!f.dest().exists(), "{failure}");
        if matches!(failure, "digest" | "size" | "binding" | "family" | "http" | "host" | "redirect") {
            assert_eq!(selected.issued, 0, "unverified bytes reached key issuance: {failure}");
        }
        assert!(fs::read_dir(f.dir.path()).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().starts_with(".xodus")));
        {
            let mut s = f.state.lock().unwrap();
            s.catalog = catalog; s.edge = edge; s.sync = sync; s.bytes = bytes; s.locations = locations; s.status = 200;
        }
        execute_encrypted_command(&f, None, &mut EncryptedAccount::new(), None).await.unwrap();
        let receipt = crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap();
        assert_eq!(execute_encrypted_command(&f, None, &mut EncryptedAccount::new(), None).await,
            Err("installation destination already exists"));
        assert_eq!(crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap(), receipt);
    }
}

#[tokio::test]
async fn encrypted_store_ranges_count_ciphertext_and_refuse_inexact_responses() {
    for (ranges, bad_range) in [(true, false), (false, false), (true, true)] {
        let f = Fixture::new();
        encrypted_fixture(&f, include_bytes!("../tests/fixtures/encrypted/install.exbh"));
        let full = f.state.lock().unwrap().bytes.len() as u64;
        { let mut s = f.state.lock().unwrap(); s.interrupt_once = true; s.allow_range = ranges; s.bad_range = bad_range; }
        let output = Arc::new(Mutex::new(Vec::new()));
        let mut progress = Progress::with_output(Some(Box::new(ProgressCapture(output.clone())))).with_version(2);
        let mut selected = EncryptedAccount::new();
        let result = acquire_controlled("9AAAAAAAAAAA", &f.dest(), None, Some(&f.tool()), &f.delivery,
            &mut selected, download_scope(), &Cancellation::default(), &mut progress).await;
        assert_eq!(f.state.lock().unwrap().ranges, [full / 2]);
        if bad_range {
            assert_eq!(result, Err("delivery-range-mismatch")); assert!(!f.dest().exists()); assert_eq!(selected.issued, 0);
        } else {
            result.unwrap();
            let records = progress_records(&output);
            assert!(records.iter().filter_map(|r| r.get("finalization")).all(|f|
                f["totalBytes"].as_u64().is_none_or(|total| f["completedBytes"].as_u64().is_some_and(|count| count <= total))));
            assert_eq!(records.last().unwrap()["completedBytes"], if ranges { full } else { full + full / 2 });
            assert!(records.iter().filter(|r| r["phase"] == "finalizing").all(|r|
                r["canPause"] == false && r["package"].is_null() && r["totalBytes"].is_null()));
            assert!(crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).is_ok());
        }
    }
}

#[tokio::test]
async fn encrypted_store_pause_resume_cancel_and_owner_disconnect() {
    use std::os::unix::net::UnixStream;
    for action in ["resume", "cancel", "disconnect"] {
        let f = Fixture::new();
        encrypted_fixture(&f, include_bytes!("../tests/fixtures/encrypted/install.exbh"));
        f.state.lock().unwrap().slow_payload = true;
        let output = Arc::new(Mutex::new(Vec::new()));
        let (reader, writer) = UnixStream::pair().unwrap(); let mut writer = Some(writer);
        let control = Cancellation::default();
        let mut progress = Progress::with_output(Some(Box::new(ProgressCapture(output.clone())))).with_version(2).with_controls(reader, control.clone());
        let mut selected = EncryptedAccount::new();
        let dest = f.dest(); let tool = f.tool();
        let install = acquire_controlled("9AAAAAAAAAAA", &dest, None, Some(&tool), &f.delivery,
            &mut selected, download_scope(), &control, &mut progress);
        let commands = async {
            wait_progress(&output, |r| r["phase"] == "downloading" && r["package"]["completedBytes"].as_u64().unwrap_or(0) > 0).await;
            writer.as_mut().unwrap().write_all(b"{\"schema\":1,\"command\":\"pause\"}\n").unwrap();
            let paused = wait_progress(&output, |r| r["paused"] == true).await;
            assert_eq!(paused["bytesPerSecond"], 0);
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            assert_eq!(progress_records(&output).last().unwrap()["completedBytes"], paused["completedBytes"]);
            match action {
                "resume" => { writer.as_mut().unwrap().write_all(b"{\"schema\":1,\"command\":\"resume\"}\n").unwrap(); }
                "cancel" => control.cancel(),
                _ => drop(writer.take()),
            }
        };
        let (result, ()) = tokio::join!(install, commands);
        if action == "resume" { result.unwrap(); }
        else { assert!(result.is_err()); assert!(!dest.exists()); assert_eq!(selected.issued, 0); }
    }
}

#[tokio::test]
async fn encrypted_store_owner_cancellation_interrupts_framework_verification_and_final_authorization() {
    for disconnect in [false, true] {
        for stage in ["verification", "authorization"] {
            let f = Fixture::new();
            encrypted_fixture(&f, include_bytes!("../tests/fixtures/encrypted/install-framework.exbh"));
            f.framework("Framework.A", "1.0.0.0", "x64", &dependency("Framework.B", "2.0.0.0"));
            f.framework("Framework.B", "2.0.0.0", "neutral", "");
            let control = Cancellation::default();
            let (reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
            let mut progress = Progress::new(false).with_version(2).with_controls(reader, control.clone());
            let mut selected = EncryptedAccount::new();
            let mut owner = None;
            let worker = if stage == "verification" {
                let marker = f.dir.path().join("verifier-started");
                fs::write(f.tool(), format!("#!/bin/sh\necho ready > '{}'\nsleep 5\n", marker.display())).unwrap();
                let signal = control.clone();
                Some(thread::spawn(move || {
                    for _ in 0..500 {
                        if marker.exists() {
                            if disconnect { drop(writer); } else { signal.cancel(); }
                            return;
                        }
                        thread::sleep(std::time::Duration::from_millis(10));
                    }
                    panic!("verifier never started");
                }))
            } else {
                selected.inner.pending_on_final = true;
                if disconnect { selected.inner.disconnect_on_final = Some(writer); }
                else { owner = Some(writer); selected.inner.cancel_on_final = Some(control.clone()); }
                None
            };
            let result = acquire_controlled("9AAAAAAAAAAA", &f.dest(), None, Some(&f.tool()), &f.delivery,
                &mut selected, download_scope(), &control, &mut progress).await;
            drop(owner);
            if let Some(worker) = worker { worker.join().unwrap(); }
            assert!(result.is_err(), "{stage} disconnect={disconnect}");
            if stage == "authorization" { assert_eq!(selected.inner.calls, 2); }
            assert!(!f.dest().exists());
            assert!(fs::read_dir(f.dir.path()).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().starts_with(".xodus")));
        }
    }
}

#[tokio::test]
async fn encrypted_store_cancellation_and_disconnect_interrupt_synchronous_decryption_and_integrity() {
    let generated = tempfile::tempdir().unwrap();
    let archive = generated.path().join("long.exbh");
    let generator = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/encrypted/install.py");
    assert!(std::process::Command::new("python3").arg("-B").arg(generator).arg(&archive).status().unwrap().success());
    let bytes = fs::read(archive).unwrap();
    for disconnect in [false, true] {
        let f = Fixture::new();
        encrypted_fixture(&f, &bytes);
        let control = Cancellation::default();
        let (reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut progress = Progress::new(false).with_version(2).with_controls(reader, control.clone());
        let parent = f.dir.path().to_owned();
        let signal = control.clone();
        let observer = thread::spawn(move || {
            for _ in 0..10_000 {
                for stage in fs::read_dir(&parent).unwrap().filter_map(|e| e.ok()) {
                    if !stage.file_name().to_string_lossy().starts_with(".xodus-bundle-staging-") { continue; }
                    for layout in fs::read_dir(stage.path()).unwrap().filter_map(|e| e.ok()) {
                        if !layout.file_name().to_string_lossy().starts_with(".encrypted-layout-") { continue; }
                        if layout.path().join("Game.exe").metadata().is_ok_and(|m| m.len() > 0 && m.len() < 20 * 1024 * 1024) {
                            if disconnect { drop(writer); } else { signal.cancel(); }
                            return;
                        }
                    }
                }
                thread::sleep(std::time::Duration::from_millis(1));
            }
            panic!("did not observe in-progress plaintext preparation");
        });
        let result = acquire_controlled("9AAAAAAAAAAA", &f.dest(), None, Some(&f.tool()), &f.delivery,
            &mut EncryptedAccount::new(), download_scope(), &control, &mut progress).await;
        observer.join().unwrap();
        assert!(result.is_err());
        assert!(!f.dest().exists());
        assert!(fs::read_dir(f.dir.path()).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().starts_with(".xodus")));
    }
}

#[tokio::test]
async fn encrypted_store_uses_current_authorized_sku_and_framework_closure() {
    let f = Fixture::new();
    encrypted_fixture(&f, include_bytes!("../tests/fixtures/encrypted/install-framework.exbh"));
    f.framework("Framework.A", "1.0.0.0", "x64", &dependency("Framework.B", "2.0.0.0"));
    f.framework("Framework.B", "2.0.0.0", "neutral", "");
    {
        let mut s = f.state.lock().unwrap();
        let mut row = s.catalog["Product"]["DisplaySkuAvailabilities"][0].clone();
        row["Sku"]["SkuId"] = json!("0017");
        s.catalog["Product"]["DisplaySkuAvailabilities"].as_array_mut().unwrap().push(row);
        let mut edge = s.edge["Payload"]["Skus"][0].clone();
        edge["SkuId"] = json!("0017");
        edge["FulfillmentData"] = json!(edge["FulfillmentData"].as_str().unwrap().replace("0010", "0017"));
        s.edge["Payload"]["Skus"].as_array_mut().unwrap().push(edge);
    }
    let mut selected = EncryptedAccount::new();
    selected.failure = Some("sku-ambiguous");
    execute_encrypted_command(&f, None, &mut selected, None).await.unwrap();
    let receipt = crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap();
    assert_eq!(receipt["frameworkCount"], 2);
    assert_eq!(f.state.lock().unwrap().payload_requests, 3);
    fs::remove_file(f.dest().join("frameworks/1/Framework.dll")).unwrap();
    assert!(crate::uwp_package::prepare_package_launch(f.dest().to_str().unwrap()).is_err());
}

#[tokio::test]
async fn encrypted_store_accepts_authorized_skus_only_for_identical_packages() {
    for different_category in [false, true] {
        for reverse in [false, true] {
            let f = Fixture::new();
            encrypted_fixture(&f, include_bytes!("../tests/fixtures/encrypted/install.exbh"));
            {
                let mut s = f.state.lock().unwrap();
                let mut row = s.catalog["Product"]["DisplaySkuAvailabilities"][0].clone();
                row["Sku"]["SkuId"] = json!("0018");
                let rows = s.catalog["Product"]["DisplaySkuAvailabilities"].as_array_mut().unwrap();
                rows.push(row);
                if reverse { rows.reverse(); }
                let mut edge = s.edge["Payload"]["Skus"][0].clone();
                edge["SkuId"] = json!("0018");
                let mut fulfillment: Value = serde_json::from_str(edge["FulfillmentData"].as_str().unwrap()).unwrap();
                fulfillment["SkuId"] = json!("0018");
                if different_category {
                    fulfillment["WuCategoryId"] = json!("22222222-2222-2222-2222-222222222222");
                }
                edge["FulfillmentData"] = json!(fulfillment.to_string());
                s.edge["Payload"]["Skus"].as_array_mut().unwrap().push(edge);
            }
            let mut selected = EncryptedAccount::new();
            selected.failure = Some("sku-ambiguous");
            let result = execute_encrypted_command(&f, None, &mut selected, None).await;
            if different_category {
                assert_eq!(result, Err("eligibility-ambiguous"));
                assert_eq!(f.state.lock().unwrap().payload_requests, 0);
                assert!(!f.dest().exists());
                // An explicit authorized SKU resolves a genuinely different binding.
                assert_eq!(execute_encrypted_command(&f, None, &mut selected, Some("0010")).await, Ok(()));
            } else {
                assert_eq!(result, Ok(()));
                let metadata: Value = serde_json::from_slice(&fs::read(f.dest().join(".xodus-bundle.json")).unwrap()).unwrap();
                assert_eq!(metadata["store"]["sku"], "0010");
                assert_eq!(selected.inner.calls, 2); // Initial and final exact-SKU authorization.
                assert_eq!(selected.issued, 1);
                assert_eq!(f.state.lock().unwrap().payload_requests, 1);
                assert!(crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).is_ok());
            }
        }
    }
}

#[tokio::test]
async fn encrypted_store_validates_microsoft_delivery_routes_before_transport() {
    for (origin, accepted) in [
        ("http://tlu.dl.delivery.mp.microsoft.com", true),
        ("http://dl.delivery.mp.microsoft.com", true),
        ("https://catalog.sf.tlu.dl.delivery.mp.microsoft.com", true),
        ("https://storeapps.sf.tlu.dl.delivery.mp.microsoft.com", true),
        ("http://catalog.sf.tlu.dl.delivery.mp.microsoft.com", false),
        ("https://account@tlu.dl.delivery.mp.microsoft.com", false),
        ("https://catalog.sf.tlu.dl.delivery.mp.microsoft.com:80", false),
        ("https://catalog.sf.tlu.dl.delivery.mp.microsoft.com:444", false),
        ("https://dl.delivery.mp.microsoft.com.attacker.invalid", false),
    ] {
        let f = Fixture::new();
        encrypted_fixture(&f, include_bytes!("../tests/fixtures/encrypted/install.exbh"));
        f.state.lock().unwrap().locations = format!("<Locations><FileLocation><FileDigest>AAAAAAAAAAAAAAAAAAAAAAAAAAA=</FileDigest><Url>{origin}/payload?SECRET</Url></FileLocation></Locations>");
        let mut selected = EncryptedAccount::new();
        let result = execute_encrypted_command(&f, None, &mut selected, None).await;
        assert_eq!(result.is_ok(), accepted, "{origin}: {result:?}");
        assert_eq!(f.dest().exists(), accepted);
        assert_eq!(f.state.lock().unwrap().payload_requests, usize::from(accepted));
        assert_eq!(selected.issued, usize::from(accepted));
    }
}

fn mixed_fixture(f: &Fixture, scenario: &str) -> std::path::PathBuf {
    let path = f.dir.path().join("mixed.original");
    assert!(
        std::process::Command::new("python3")
            .arg("-B")
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/encrypted/mixed-install.py")
            )
            .arg(&path)
            .arg(scenario)
            .status()
            .unwrap()
            .success()
    );
    encrypted_fixture(f, &fs::read(path).unwrap())
}

#[tokio::test]
async fn encrypted_bundle_accepts_resource_members_without_architecture() {
    for local in [false, true] {
        let f = Fixture::new();
        let archive = mixed_fixture(&f, "resource-no-architecture");
        let result = execute_encrypted_command(&f, local.then_some(archive.as_path()), &mut EncryptedAccount::new(), None).await;
        assert_eq!(result, Ok(()));
        let receipt = crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap();
        assert_eq!(receipt["architecture"], "x64");
        assert_eq!(receipt["resourceCount"], 2);
    }
}

#[tokio::test]
async fn encrypted_bundle_rejects_missing_application_or_empty_resource_architecture() {
    for scenario in ["app-no-architecture", "resource-empty-architecture"] {
        let f = Fixture::new();
        mixed_fixture(&f, scenario);
        assert_eq!(execute_encrypted_command(&f, None, &mut EncryptedAccount::new(), None).await, Err("package-verification-failed"));
        assert!(!f.dest().exists());
    }
}

#[tokio::test]
async fn encrypted_bundle_validates_uap_resource_qualifier_namespaces() {
    for scenario in ["uap-scale", "alias-scale", "foreign-scale", "duplicate-scale"] {
        let f = Fixture::new();
        mixed_fixture(&f, scenario);
        let result = execute_encrypted_command(&f, None, &mut EncryptedAccount::new(), None).await;
        if matches!(scenario, "uap-scale" | "alias-scale") {
            assert_eq!(result, Ok(()), "{scenario}");
            let receipt = crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap();
            assert_eq!(receipt["resourceCount"], 2);
        } else {
            assert_eq!(result, Err("package-verification-failed"), "{scenario}");
            assert!(!f.dest().exists());
        }
    }
}

#[tokio::test]
async fn encrypted_bundle_supports_owned_file_and_binary_resource_packages() {
    for scenario in ["file-resource", "binary-resource", "unsafe-file-resource", "sparse-resource", "invalid-empty-slot"] {
        let f = Fixture::new();
        mixed_fixture(&f, scenario);
        let result = execute_encrypted_command(&f, None, &mut EncryptedAccount::new(), None).await;
        if matches!(scenario, "unsafe-file-resource" | "invalid-empty-slot") {
            assert_eq!(result, Err("package-verification-failed"));
            assert!(!f.dest().exists());
        } else {
            assert_eq!(result, Ok(()), "{scenario}");
            assert!(crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).is_ok());
            if scenario == "file-resource" {
                fs::write(f.dest().join("resources/0/unowned.dat"), b"unowned").unwrap();
                assert!(crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).is_err());
            }
        }
    }
}

#[tokio::test]
async fn encrypted_bundle_validates_standard_light_unplated_resource_qualifier() {
    for scenario in ["alternate-light", "alternate-invalid"] {
        let f = Fixture::new();
        mixed_fixture(&f, scenario);
        let result = execute_encrypted_command(&f, None, &mut EncryptedAccount::new(), None).await;
        assert_eq!(result.is_ok(), scenario == "alternate-light", "{scenario}: {result:?}");
        assert_eq!(f.dest().exists(), scenario == "alternate-light");
        if result.is_ok() {
            assert!(crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).is_ok());
        }
    }
}

#[tokio::test]
async fn encrypted_mixed_local_command_selects_application_and_hands_resources_to_runner() {
    for scenario in ["mixed", "plain-app", "neutral", "reordered", "store"] {
        let f = Fixture::new();
        let archive = mixed_fixture(&f, scenario);
        let original = fs::read(&archive).unwrap();
        execute_encrypted_command(
            &f,
            (scenario != "store").then_some(archive.as_path()),
            &mut EncryptedAccount::new(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(fs::read(archive).unwrap(), original);
        let source = f.dest();
        let receipt = crate::uwp_package::inspect_package(source.to_str().unwrap()).unwrap();
        assert_eq!(receipt["resourceCount"], 2);
        assert_eq!(
            receipt["architecture"],
            if scenario == "neutral" {
                "neutral"
            } else {
                "x64"
            }
        );
        let launch = crate::uwp_package::prepare_package_launch(source.to_str().unwrap()).unwrap();
        let runner = f.dir.path().join("resource-runner");
        let paths = (0..2)
            .map(|i| {
                format!(
                    "Z:{}",
                    source
                        .join(format!("resources/{i}"))
                        .to_str()
                        .unwrap()
                        .replace('/', "\\")
                )
            })
            .collect::<Vec<_>>()
            .join(";");
        let expected = [
            format!(
                "{:x}",
                Sha256::digest(include_bytes!("../tests/fixtures/resources/en.pri"))
            ),
            format!(
                "{:x}",
                Sha256::digest(include_bytes!("../tests/fixtures/resources/fr.pri"))
            ),
        ];
        fs::write(&runner, format!(r#"#!/usr/bin/env python3
import hashlib, os, pathlib, sys
assert sys.argv[1] == os.getcwd() + '/Game.exe'
assert os.environ['XODUS_RESOURCE_PATH'] == {paths:?}
paths = [pathlib.Path(p[2:].replace(chr(92), '/')) for p in os.environ['XODUS_RESOURCE_PATH'].split(';')]
actual = [hashlib.sha256((p / 'resources.pri').read_bytes()).hexdigest() for p in paths]
assert sorted(actual) == sorted({expected:?})
"#)).unwrap();
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            crate::uwp_package::launch_package(
                source.to_str().unwrap(),
                runner.to_str().unwrap(),
                launch["installation"]["installationId"].as_str().unwrap()
            ),
            ExitCode::SUCCESS
        );
    }
}

#[tokio::test]
async fn encrypted_mixed_command_rejects_invalid_graphs_and_preserves_destination() {
    for scenario in [
        "ambiguous",
        "app-identity",
        "resource-identity",
        "qualifier",
        "conflict",
        "id-conflict",
        "pri",
        "contents",
    ] {
        let f = Fixture::new();
        let archive = mixed_fixture(&f, scenario);
        assert!(
            execute_encrypted(&f, &archive, &mut EncryptedAccount::new())
                .await
                .is_err(),
            "{scenario}"
        );
        assert!(!f.dest().exists());
        assert!(fs::read_dir(f.dir.path()).unwrap().all(|e| {
            !e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".xodus")
        }));
    }
}

#[tokio::test]
async fn encrypted_mixed_command_requires_each_selected_inner_key_and_final_authorization() {
    for failure in [
        "missing-inner",
        "missing-resource",
        "wrong-resource",
        "cancel",
    ] {
        let f = Fixture::new();
        let archive = mixed_fixture(&f, "plain-app");
        let mut selected = EncryptedAccount::new();
        let control = Cancellation::default();
        if failure == "cancel" {
            selected.inner.cancel_on_final = Some(control.clone());
        } else {
            selected.failure = Some(failure);
        }
        let mut progress = Progress::new(false);
        let result = acquire_controlled(
            "9AAAAAAAAAAA",
            &f.dest(),
            None,
            Some(&f.tool()),
            &f.delivery,
            &mut selected,
            StoreScope { update: None,
                archive: archive.to_str(),
                ..download_scope()
            },
            &control,
            &mut progress,
        )
        .await;
        if failure == "missing-inner" {
            // The selected application is plaintext; an unrelated application key is unnecessary.
            result.unwrap();
        } else {
            assert!(result.is_err(), "{failure}");
            assert!(!f.dest().exists());
            assert!(fs::read_dir(f.dir.path()).unwrap().all(|e| {
                !e.unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".xodus")
            }));
            execute_encrypted(&f, &archive, &mut EncryptedAccount::new())
                .await
                .unwrap();
        }
        let receipt = crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap();
        assert_eq!(receipt["resourceCount"], 2);
        assert!(
            execute_encrypted(&f, &archive, &mut EncryptedAccount::new())
                .await
                .is_err()
        );
        assert_eq!(
            crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap(),
            receipt
        );
    }
}

#[tokio::test]
async fn encrypted_mixed_command_revalidates_resource_files_and_complete_graph() {
    for damage in [
        "missing",
        "modified",
        "omitted",
        "all-omitted",
        "bundle",
        "qualifier",
    ] {
        let f = Fixture::new();
        let archive = mixed_fixture(&f, "mixed");
        execute_encrypted(&f, &archive, &mut EncryptedAccount::new())
            .await
            .unwrap();
        let source = f.dest();
        let receipt = crate::uwp_package::inspect_package(source.to_str().unwrap()).unwrap();
        let metadata = source.join(".xodus-bundle.json");
        let mut state: Value = serde_json::from_slice(&fs::read(&metadata).unwrap()).unwrap();
        match damage {
            "missing" => fs::remove_file(source.join("resources/0/resources.pri")).unwrap(),
            "modified" => fs::write(source.join("resources/1/resources.pri"), b"changed").unwrap(),
            "omitted" => {
                state["resources"].as_array_mut().unwrap().pop();
            }
            "all-omitted" => {
                state["resources"] = json!([]);
            }
            "bundle" => fs::write(source.join("resource-bundle.xml"), b"changed").unwrap(),
            _ => {
                state["resources"][0]["qualifiers"] = json!([{"Language":"de-de"}]);
            }
        }
        fs::write(metadata, serde_json::to_vec(&state).unwrap()).unwrap();
        assert!(
            crate::uwp_package::inspect_package(source.to_str().unwrap()).is_err(),
            "{damage}"
        );
        assert!(
            crate::uwp_package::prepare_package_launch(source.to_str().unwrap()).is_err(),
            "{damage}"
        );
        let runner = f.dir.path().join("must-not-run");
        let marker = f.dir.path().join("ran");
        fs::write(
            &runner,
            format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
        )
        .unwrap();
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
        assert_ne!(
            crate::uwp_package::launch_package(
                source.to_str().unwrap(),
                runner.to_str().unwrap(),
                receipt["installationId"].as_str().unwrap()
            ),
            ExitCode::SUCCESS,
            "{damage}"
        );
        assert!(!marker.exists());
    }
}

#[tokio::test]
async fn standalone_encrypted_command_installs_inspects_and_runs() {
    for local in [true, false] {
        let f = Fixture::new();
        let archive = encrypted_fixture(&f, include_bytes!("../tests/fixtures/encrypted/install.exph"));
        let mut selected = EncryptedAccount::new();
        assert_eq!(execute_encrypted_command(&f, local.then_some(archive.as_path()), &mut selected, None).await, Ok(()));
        assert_eq!(selected.issued, 1);
        assert_eq!(f.state.lock().unwrap().payload_requests, usize::from(!local));
        let source = f.dest();
        let receipt = crate::uwp_package::inspect_package(source.to_str().unwrap()).unwrap();
        assert_eq!(receipt["packageFormat"], "EAPPX");
        assert_eq!(receipt["verificationPolicy"], "microsoft-delivery");
        assert_eq!(receipt["publisherSignatureVerified"], false);
        let launch = crate::uwp_package::prepare_package_launch(source.to_str().unwrap()).unwrap();
        let runner = f.dir.path().join("runner");
        fs::write(&runner, "#!/usr/bin/env python3\nimport sys\nfrom pathlib import Path\nassert Path(sys.argv[1]) == Path.cwd() / 'Game.exe'\nassert Path(sys.argv[1]).read_bytes() == b'synthetic executable'\n").unwrap();
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(crate::uwp_package::launch_package(source.to_str().unwrap(), runner.to_str().unwrap(), launch["installation"]["installationId"].as_str().unwrap()), ExitCode::SUCCESS);
        fs::write(source.join("app/Game.exe"), b"corrupt").unwrap();
        assert!(crate::uwp_package::inspect_package(source.to_str().unwrap()).is_err());
    }
}

fn standalone_catalog(f: &Fixture) {
    let mut state = f.state.lock().unwrap();
    state.sync = state.sync.replace("Example.Reader_2.3.4.5_neutral_~_8wekyb3d8bbwe", "Example.Reader_2.3.4.5_x64__8wekyb3d8bbwe").replace("IsAppxBundle=\"true\"", "IsAppxBundle=\"false\"");
    let package = &mut state.catalog["Product"]["DisplaySkuAvailabilities"][0]["Sku"]["Properties"]["Packages"][0];
    package["PackageFullName"] = json!("Example.Reader_2.3.4.5_x64__8wekyb3d8bbwe");
    package["PackageFormat"] = json!("EAppx");
    package["Architectures"] = json!(["x64"]);
}

#[tokio::test]
async fn standalone_encrypted_command_preserves_original_snapshot() {
    let f = Fixture::new();
    let archive = encrypted_fixture(&f, include_bytes!("../tests/fixtures/encrypted/install.exph"));
    let mut selected = EncryptedAccount::new();
    selected.replace = Some(archive.clone());
    assert_eq!(execute_encrypted(&f, &archive, &mut selected).await, Ok(()));
    assert!(crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).is_ok());
}

#[tokio::test]
async fn standalone_encrypted_command_refuses_invalid_inputs_without_publishing() {
    for failure in ["missing-inner", "wrong", "same-first", "refused", "digest", "version", "bundle"] {
        let f = Fixture::new();
        let bytes: &[u8] = if failure == "bundle" { include_bytes!("../tests/fixtures/encrypted/install.exbh") } else { include_bytes!("../tests/fixtures/encrypted/install.exph") };
        let archive = encrypted_fixture(&f, bytes);
        if failure == "bundle" { standalone_catalog(&f); }
        let mut selected = EncryptedAccount::new();
        if failure == "digest" {
            let mut changed = fs::read(&archive).unwrap();
            changed[0] ^= 1;
            fs::write(&archive, changed).unwrap();
        } else if failure == "version" {
            let mut state = f.state.lock().unwrap();
            state.catalog = serde_json::from_str(&state.catalog.to_string().replace("2.3.4.5", "2.3.4.6")).unwrap();
            state.sync = state.sync.replace("2.3.4.5", "2.3.4.6");
        } else {
            selected.failure = Some(failure);
        }
        assert!(execute_encrypted(&f, &archive, &mut selected).await.is_err(), "{failure}");
        assert!(!f.dest().exists(), "{failure}");
        assert_eq!(f.state.lock().unwrap().payload_requests, 0);
    }
}

#[tokio::test]
async fn standalone_x86_encrypted_command_uses_matching_frameworks_and_launches() {
    let f = Fixture::new();
    let archive = encrypted_fixture(&f, include_bytes!("../tests/fixtures/encrypted/install-x86.exph"));
    {
        let mut s = f.state.lock().unwrap();
        s.sync = s.sync.replace("2.3.4.5_x64__", "2.3.4.5_x86__");
        let package = &mut s.catalog["Product"]["DisplaySkuAvailabilities"][0]["Sku"]["Properties"]["Packages"][0];
        package["PackageFullName"] = json!("Example.Reader_2.3.4.5_x86__8wekyb3d8bbwe");
        package["Architectures"] = json!(["x86"]);
    }
    f.framework("Framework.A", "1.0.0.0", "x86", "");
    // A newer framework for a different architecture must never win selection.
    f.framework("Framework.A", "2.0.0.0", "x64", "");
    assert_eq!(execute_encrypted(&f, &archive, &mut EncryptedAccount::new()).await, Ok(()));
    let source = f.dest();
    let receipt = crate::uwp_package::inspect_package(source.to_str().unwrap()).unwrap();
    assert_eq!(receipt["architecture"], "x86");
    assert_eq!(receipt["frameworkCount"], 1);
    let launch = crate::uwp_package::prepare_package_launch(source.to_str().unwrap()).unwrap();
    let runner = f.dir.path().join("runner");
    fs::write(&runner, "#!/usr/bin/env python3\nimport os,sys\nfrom pathlib import Path\nassert Path(sys.argv[1]).name == 'Game.exe'\nmanifest=(Path.cwd().parent/'frameworks/0/AppxManifest.xml').read_text()\nassert 'ProcessorArchitecture=\"x86\"' in manifest\nassert 'Version=\"1.0.0.0\"' in manifest\nassert 'frameworks' in os.environ['WINEPATH']\n").unwrap();
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(crate::uwp_package::launch_package(source.to_str().unwrap(), runner.to_str().unwrap(), launch["installation"]["installationId"].as_str().unwrap()), ExitCode::SUCCESS);
}

#[tokio::test]
async fn encrypted_command_accepts_original_package_with_12400_footer_entries() {
    let f = Fixture::new();
    let generated = f.dir.path().join("many.exph");
    let generator = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/encrypted/install.py");
    assert!(std::process::Command::new("python3").arg("-B").arg(generator).arg("--many-files").arg(&generated).status().unwrap().success());
    let archive = encrypted_fixture(&f, &fs::read(&generated).unwrap());
    assert_eq!(execute_encrypted(&f, &archive, &mut EncryptedAccount::new()).await, Ok(()));
    let source = f.dest();
    let launch = crate::uwp_package::prepare_package_launch(source.to_str().unwrap()).unwrap();
    let runner = f.dir.path().join("runner");
    fs::write(&runner, "#!/usr/bin/env python3\nfrom pathlib import Path\nassert len(list(Path('Assets').glob('*.dat'))) == 12397\nassert Path('Game.exe').read_bytes() == b'synthetic executable'\n").unwrap();
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(crate::uwp_package::launch_package(source.to_str().unwrap(), runner.to_str().unwrap(), launch["installation"]["installationId"].as_str().unwrap()), ExitCode::SUCCESS);
}

#[tokio::test]
async fn encrypted_package_update_reacquires_keys_and_publishes_both_formats() {
    use clap::Parser;
    let generated = tempfile::tempdir().unwrap();
    // The independent Python/OpenSSL oracle creates the next version; the
    // backend under test never generates its own expected encrypted input.
    for name in ["generate.py", "install.py"] {
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/encrypted").join(name);
        fs::write(generated.path().join(name), fs::read_to_string(source).unwrap().replace("2.3.4.5", "2.3.4.6")).unwrap();
    }
    assert!(std::process::Command::new("python3").arg(generated.path().join("install.py")).status().unwrap().success());
    for (file, old_bytes) in [("install.exbh", include_bytes!("../tests/fixtures/encrypted/install.exbh").as_slice()),
        ("install.exph", include_bytes!("../tests/fixtures/encrypted/install.exph").as_slice())] {
        let f = Fixture::new();
        encrypted_fixture(&f, old_bytes);
        execute_encrypted_command(&f, None, &mut EncryptedAccount::new(), None).await.unwrap();
        let old = crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap();
        let newer = fs::read(generated.path().join(file)).unwrap();
        f.replace_bytes(newer);
        {
            let mut state = f.state.lock().unwrap();
            let package = &mut state.catalog["Product"]["DisplaySkuAvailabilities"][0]["Sku"]["Properties"]["Packages"][0];
            let full = package["PackageFullName"].as_str().unwrap().replace("2.3.4.5", "2.3.4.6");
            package["PackageFullName"] = json!(full);
            state.sync = state.sync.replace("2.3.4.5", "2.3.4.6");
        }
        let latest = crate::uwp_package::update::check_with(f.dest().to_str().unwrap(), "US", &f.delivery, &mut EncryptedAccount::new()).await.unwrap();
        assert_eq!(latest["installation"], old, "encrypted checks must return the complete inspection receipt");
        assert_eq!(latest["available"], true);
        let dest = f.dest(); let tool = f.tool();
        let args = crate::CliArgs::try_parse_from(["cli", "update-store-package", "9AAAAAAAAAAA", dest.to_str().unwrap(),
            "--installation-id", old["installationId"].as_str().unwrap(), "--package-tool", &tool]).unwrap();
        let mut selected = EncryptedAccount::new();
        let mut installer = ControlledInstaller { delivery: &f.delivery, account: &mut selected, result: None };
        crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await;
        assert_eq!(installer.result.unwrap(), Ok(()));
        assert_eq!(selected.issued, 1);
        let new = crate::uwp_package::inspect_package(dest.to_str().unwrap()).unwrap();
        assert_eq!(new["previousInstallationId"], old["installationId"]);
        assert_eq!(new["packageFormat"], old["packageFormat"]);
        assert_eq!(new["version"], "2.3.4.6");
    }
}
