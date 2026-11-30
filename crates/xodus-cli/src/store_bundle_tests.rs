use super::*;
use crate::store_delivery::Delivery;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
    thread,
};

struct Fixture {
    dir: tempfile::TempDir,
    delivery: Delivery,
    state: Arc<Mutex<State>>,
    worker: Option<thread::JoinHandle<()>>,
}
struct State {
    appx: bool,
    catalog: Value,
    edge: Value,
    sync: String,
    bytes: Vec<u8>,
    locations: String,
    frameworks: std::collections::BTreeMap<String, Vec<u8>>,
    stop: bool,
    payload_requests: usize,
    status: u16,
    transient: usize,
    truncate: bool,
    slow_payload: bool,
    interrupt_once: bool,
    allow_range: bool,
    bad_range: bool,
    ranges: Vec<u64>,
}
fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, bytes) in entries {
        zip.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(bytes).unwrap();
    }
    zip.finish().unwrap().into_inner()
}
impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let inner = zip(&[("AppxManifest.xml", br#"<Package><Identity Name="Test.App" Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US" Version="1.0.0.0" ProcessorArchitecture="x64"/><Applications><Application Id="App" Executable="bin/Test.exe"/></Applications></Package>"#),("bin/Test.exe",b"fixture")]);
        let bytes = zip(&[("AppxMetadata/AppxBundleManifest.xml",br#"<Bundle><Identity Name="Test.App" Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US" Version="2.0.0.0"/><Packages><Package Type="application" Architecture="x64" Version="1.0.0.0" FileName="app.appx"/></Packages></Bundle>"#),("app.appx", &inner)]);
        let hash = STANDARD.encode(Sha256::digest(&bytes));
        let publisher = "8wekyb3d8bbwe".to_string();
        let full = format!("Test.App_2.0.0.0_neutral_~_{publisher}");
        let sku = json!({"SkuId":"0010", "Properties":{"IsTrial":false,"Packages":[{"PackageFullName":full,"ContentId":"10000000-0000-0000-0000-000000000001","HashAlgorithm":"SHA256","Hash":hash,"PackageFormat":"AppxBundle"}]}});
        let catalog = json!({"Product":{"ProductId":"9AAAAAAAAAAA","DisplaySkuAvailabilities":[{"Sku":sku}]}});
        let fulfillment = json!({"ProductId":"9AAAAAAAAAAA","SkuId":"0010","PackageFamilyName":format!("Test.App_{publisher}"),"WuCategoryId":"10000000-0000-0000-0000-000000000002","WuBundleId":"10000000-0000-0000-0000-000000000003"});
        let edge = json!({"Payload":{"ProductId":"9AAAAAAAAAAA","Skus":[{"SkuId":"0010","FulfillmentData":fulfillment.to_string()}]}});
        let sync = format!(
            r#"<SyncUpdatesResponse><NewUpdates><UpdateInfo><ID>42</ID><Xml>&lt;UpdateIdentity UpdateID="10000000-0000-0000-0000-000000000004" RevisionNumber="1" /&gt;&lt;AppxMetadata IsAppxBundle="true" PackageMoniker="{full}" /&gt;</Xml></UpdateInfo></NewUpdates><ExtendedUpdates><Update><ID>42</ID><Xml>&lt;ExtendedProperties PackageIdentityName="Test.App" PackageContentId="10000000-0000-0000-0000-000000000001" /&gt;&lt;Files&gt;&lt;File InstallerSpecificIdentifier="{full}" Digest="AAAAAAAAAAAAAAAAAAAAAAAAAAA=" DigestAlgorithm="SHA1" Size="{}"&gt;&lt;AdditionalDigest Algorithm="SHA256"&gt;{hash}&lt;/AdditionalDigest&gt;&lt;/File&gt;&lt;/Files&gt;</Xml></Update></ExtendedUpdates></SyncUpdatesResponse>"#,
            bytes.len()
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State {
            appx: false,
            catalog,
            edge,
            sync,
            bytes,
            locations: format!(
                "<Locations><FileLocation><FileDigest>AAAAAAAAAAAAAAAAAAAAAAAAAAA=</FileDigest><Url>{base}/payload?SECRET</Url></FileLocation></Locations>"
            ),
            frameworks: Default::default(),
            stop: false,
            payload_requests: 0,
            status: 200,
            transient: 0,
            truncate: false,
            slow_payload: false,
            interrupt_once: false, allow_range: false, bad_range: false, ranges: Vec::new(),
        }));
        let shared = state.clone();
        let worker = thread::spawn(move || {
            loop {
                if shared.lock().unwrap().stop {
                    break;
                }
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(std::time::Duration::from_millis(2));
                    continue;
                };
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                    .unwrap();
                let mut request = Vec::new();
                loop {
                    let mut b = [0];
                    if stream.read(&mut b).unwrap_or(0) == 0 {
                        break;
                    }
                    request.push(b[0]);
                    if request.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                if !request.ends_with(b"\r\n\r\n") {
                    continue;
                }
                let header = String::from_utf8_lossy(&request);
                let length = header
                    .lines()
                    .find_map(|l| {
                        l.to_lowercase()
                            .strip_prefix("content-length: ")
                            .and_then(|n| n.parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                let mut body = vec![0; length];
                if stream.read_exact(&mut body).is_err() {
                    continue;
                }
                let path = header.split_whitespace().nth(1).unwrap();
                let mut s = shared.lock().unwrap();
                let mut status = 200;
                let mut bytes = match path {
                    "/edge" => s.edge.to_string().into_bytes(),
                    "/catalog" => s.catalog.to_string().into_bytes(),
                    "/GetCookie" => {
                        b"<Cookie><EncryptedData>synthetic</EncryptedData></Cookie>".to_vec()
                    }
                    "/SyncUpdates" => s.sync.as_bytes().to_vec(),
                    "/GetExtendedUpdateInfo2" => s.locations.as_bytes().to_vec(),
                    _ if path.starts_with("/payload") => {
                        assert!(!header.lines().any(|line| {
                            let lower = line.to_ascii_lowercase();
                            lower.starts_with("authorization:") || lower.starts_with("cookie:")
                        }), "account headers must never reach package delivery");
                        s.payload_requests += 1;
                        status = if s.transient > 0 {
                            s.transient -= 1;
                            503
                        } else {
                            s.status
                        };
                        s.frameworks
                            .get(path)
                            .cloned()
                            .unwrap_or_else(|| s.bytes.clone())
                    }
                    _ => panic!("unexpected test endpoint"),
                };
                let mut range_header = String::new();
                if path.starts_with("/payload") {
                    if let Some(start) = header.lines().find_map(|line| line.to_lowercase().strip_prefix("range: bytes=").and_then(|range| range.strip_suffix('-')).and_then(|n| n.parse::<u64>().ok())) {
                        s.ranges.push(start);
                        if s.allow_range {
                            status = 206;
                            range_header = format!("Content-Range: bytes {}-{}/{}\r\n", if s.bad_range { 0 } else { start }, bytes.len()-1, bytes.len());
                            bytes = bytes[start as usize..].to_vec();
                        }
                    }
                }
                let declared = bytes.len() + usize::from(s.truncate && path.starts_with("/payload"));
                if s.interrupt_once && path.starts_with("/payload") {
                    s.interrupt_once = false; bytes.truncate(bytes.len()/2);
                }
                let _ = write!(stream, "HTTP/1.1 {status} Fixture\r\nContent-Length: {declared}\r\n{range_header}Connection: close\r\n\r\n");
                let slow = s.slow_payload && path.starts_with("/payload");
                drop(s);
                if slow {
                    for chunk in bytes.chunks(16) {
                        if stream.write_all(chunk).is_err() { break; }
                        thread::sleep(std::time::Duration::from_millis(10));
                    }
                } else { let _ = stream.write_all(&bytes); }
            }
        });
        let mut delivery = Delivery::new().unwrap();
        delivery.base = Some(base);
        fs::write(dir.path().join("verifier"), "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(
            dir.path().join("verifier"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        Self {
            dir,
            delivery,
            state,
            worker: Some(worker),
        }
    }
    fn dest(&self) -> std::path::PathBuf {
        self.dir.path().join("installed")
    }
    fn tool(&self) -> String {
        self.dir.path().join("verifier").to_str().unwrap().into()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.state.lock().unwrap().stop = true;
        self.worker.take().unwrap().join().unwrap();
    }
}
struct SyntheticAccount {
    calls: usize,
    pending_on_final: bool,
    cancel_on_final: Option<Cancellation>,
    disconnect_on_final: Option<std::os::unix::net::UnixStream>,
    deny: Option<usize>,
    changed: bool,
    receipt: String,
    library: Value,
    change_on_final: bool,
    inspect_pending: Option<std::path::PathBuf>,
    change_after_payloads: Option<(Arc<Mutex<State>>, usize)>,
}
#[async_trait::async_trait(?Send)]
impl Account for SyntheticAccount {
    async fn authorize(&mut self, product: &str, sku: &str) -> crate::store_delivery::Result<()> {
        self.calls += 1;
        if self.calls == 2 {
            if let Some(control) = &self.cancel_on_final { control.cancel(); }
            drop(self.disconnect_on_final.take());
            if let Some(parent) = &self.inspect_pending {
                let stages: Vec<_> = fs::read_dir(parent)
                    .unwrap()
                    .filter_map(|e| {
                        let path = e.unwrap().path();
                        path.file_name()
                            .unwrap()
                            .to_string_lossy()
                            .starts_with(".xodus-bundle-staging-")
                            .then_some(path)
                    })
                    .collect();
                assert_eq!(stages.len(), 1);
                assert_eq!(
                    crate::uwp_package::launch(stages[0].to_str().unwrap(), "/bin/true"),
                    ExitCode::FAILURE
                );
            }
        }
        if self.pending_on_final && self.calls == 2 {
            std::future::pending::<()>().await;
        }
        if self.change_on_final && self.calls == 2 {
            self.changed = true;
        }
        self.validate()?;
        if self.deny == Some(self.calls) {
            return Err("eligibility-missing");
        }
        check_library(&self.library, product)?;
        let receipt: xodus::models::xgameruntime::xuser::StoreLicenseTokenResponse =
            quick_xml::de::from_str(&self.receipt).unwrap();
        check_collection(receipt.collection_metadata, product, sku)
    }
    fn validate(&self) -> crate::store_delivery::Result<()> {
        if self.changed
            || self
                .change_after_payloads
                .as_ref()
                .is_some_and(|(state, count)| state.lock().unwrap().payload_requests >= *count)
        {
            Err("account-changed")
        } else {
            Ok(())
        }
    }
}
fn account() -> SyntheticAccount {
    SyntheticAccount { pending_on_final:false, cancel_on_final:None, disconnect_on_final:None, calls:0,deny:None,changed:false,change_after_payloads:None, change_on_final:false, inspect_pending:None,
    library:json!({"entitlements":[{"productId":"9AAAAAAAAAAA","status":"Active","isTrial":false,"sharingSource":"None","special":false,"isPositron":false,"endDate":"2099-01-01T00:00:00Z"}]}),
    receipt: "<StoreLicenseTokenResponse><Hresult>0</Hresult><Token>PRIVATE_RECEIPT</Token><CollectionMetadata><Item><ProductId>9AAAAAAAAAAA</ProductId><SkuId>0010</SkuId><AcquiredDate>1600000000</AcquiredDate><StartDate>1600000000</StartDate><EndDate>4070908800</EndDate></Item></CollectionMetadata></StoreLicenseTokenResponse>".into() }
}

#[tokio::test]
async fn store_command_installs_and_runs_verified_neutral_outer_bundle() {
    use clap::Parser;
    let f = Fixture::new();
    let args = crate::CliArgs::try_parse_from([
        "xodus-cli",
        "install-store-bundle",
        "9AAAAAAAAAAA",
        f.dest().to_str().unwrap(),
        "--package-tool",
        &f.tool(),
    ])
    .unwrap();
    let mut selected = account();
    selected.inspect_pending = Some(f.dir.path().to_owned());
    let mut installer = ControlledInstaller {
        delivery: &f.delivery,
        account: &mut selected,
        result: None,
    };
    assert_eq!(
        crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await,
        Some(ExitCode::SUCCESS)
    );
    assert_eq!(installer.account.calls, 2);
    let installed: Value =
        serde_json::from_slice(&fs::read(f.dest().join(".xodus-bundle.json")).unwrap()).unwrap();
    assert_eq!(installed["schema"], 2);
    assert_eq!(installed["version"], "1.0.0.0");
    assert_eq!(
        installed["store"]["package_full_name"],
        format!("Test.App_2.0.0.0_neutral_~_{}", "8wekyb3d8bbwe".to_string())
    );
    assert!(!installed.to_string().contains("SECRET"));
    let runner = f.dir.path().join("runner");
    fs::write(
        &runner,
        "#!/bin/sh\nprintf '%s\\n%s\\n' \"${WINEPREFIX-}\" \"${WINEPATH-}\" > ../observed-env\ntest \"$WINE_APPX_LAUNCH_MODE\" = normal || exit 2\ntest \"$NEXUS_UWP_STORE_PRODUCT_ID\" = 9AAAAAAAAAAA || exit 4\ncase \"$WINE_APPX_LAUNCH_PACKAGE\" in Test.App_1.0.0.0_x64__*) ;; *) exit 3;; esac\ncase \"$1\" in */app/bin/Test.exe) exit 0;; *) exit 1;; esac\n",
    )
    .unwrap();
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
    let run = crate::CliArgs::try_parse_from([
        "xodus-cli",
        "run",
        f.dest().to_str().unwrap(),
        runner.to_str().unwrap(),
    ])
    .unwrap();
    assert_eq!(
        crate::dispatch_bundle_command(run.command.as_ref().unwrap(), &mut installer).await,
        Some(ExitCode::SUCCESS)
    );
    assert_eq!(
        fs::read_to_string(f.dest().join("observed-env")).unwrap(),
        format!(
            "{}\n{}\n",
            std::env::var("WINEPREFIX").unwrap_or_default(),
            std::env::var("WINEPATH").unwrap_or_default()
        )
    );
}

#[tokio::test]
async fn store_command_accepts_case_insensitive_fe3_identity_name() {
    let f = Fixture::new();
    {
        let mut state = f.state.lock().unwrap();
        state.sync = state.sync.replace(
            "PackageIdentityName=\"Test.App\"",
            "PackageIdentityName=\"TEST.APP\"",
        );
    }
    execute(&f, &mut account(), Some("2.0.0.0")).await.unwrap();
    let installed: Value =
        serde_json::from_slice(&fs::read(f.dest().join(".xodus-bundle.json")).unwrap()).unwrap();
    assert_eq!(installed["name"], "Test.App");
    assert_eq!(
        installed["store"]["package_full_name"],
        "Test.App_2.0.0.0_neutral_~_8wekyb3d8bbwe"
    );
    let runner = f.dir.path().join("runner");
    fs::write(&runner, "#!/bin/sh\ntest -f \"$1\"\n").unwrap();
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        crate::uwp_package::launch(f.dest().to_str().unwrap(), runner.to_str().unwrap()),
        ExitCode::SUCCESS
    );
}

async fn execute(
    f: &Fixture,
    account: &mut SyntheticAccount,
    version: Option<&str>,
) -> crate::store_delivery::Result<()> {
    use clap::Parser;
    let appx = f.state.lock().unwrap().appx;
    if appx { f.standalone_if_bundle(); }
    let destination = f.dest();
    let tool = f.tool();
    let mut argv = vec![
        "xodus-cli",
        if appx { "install-store-package" } else { "install-store-bundle" },
        "9AAAAAAAAAAA",
        destination.to_str().unwrap(),
        "--package-tool",
        &tool,
    ];
    if let Some(version) = version {
        argv.extend(["--version", version]);
    }
    let args = crate::CliArgs::try_parse_from(argv).unwrap();
    let mut installer = ControlledInstaller {
        delivery: &f.delivery,
        account,
        result: None,
    };
    let code = crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await;
    let result = installer.result.unwrap();
    assert_eq!(
        code,
        Some(if result.is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        })
    );
    result
}

fn clean(f: &Fixture) {
    assert!(!f.dest().exists());
    let names: Vec<_> = fs::read_dir(f.dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        names,
        vec![std::ffi::OsString::from("verifier")],
        "owned staging must be removed"
    );
}
#[tokio::test]
async fn store_command_requires_collection_and_final_same_account_authorization() {
    for appx in [false, true] {
        for mode in 0..9 {
            let f = Fixture::new();
        f.state.lock().unwrap().appx = appx;
            let mut a = account();
            let expected = match mode {
                0 => {
                    a.receipt="<StoreLicenseTokenResponse><Hresult>0</Hresult><Token>PRIVATE_RECEIPT</Token></StoreLicenseTokenResponse>".into();
                    "eligibility-missing"
                }
                1 => {
                    a.deny = Some(2);
                    "eligibility-missing"
                }
                2 => {
                    a.change_on_final = true;
                    "account-changed"
                }
                3 => {
                    a.library["entitlements"][0]["isTrial"] = json!(true);
                    "eligibility-unsupported"
                }
                4 => {
                    a.library["entitlements"][0]["special"] = json!(true);
                    "eligibility-unsupported"
                }
                5 => {
                    a.library["entitlements"][0]["endDate"] = json!("2001-01-01T00:00:00Z");
                    "eligibility-expired"
                }
                6 => {
                    a.receipt = a.receipt.replace("4070908800", "1600000001");
                    "eligibility-expired"
                }
                7 => {
                    a.receipt = a.receipt.replace("0010", "0011");
                    "product-sku-mismatch"
                }
                _ => {
                    let row = a.library["entitlements"][0].clone();
                    a.library["entitlements"].as_array_mut().unwrap().push(row);
                    "eligibility-missing"
                }
            };
            assert_eq!(
                execute(&f, &mut a, None).await,
                Err(expected),
                "mode {mode}"
            );
            clean(&f);
            if mode != 1 && mode != 2 {
                assert_eq!(f.state.lock().unwrap().payload_requests, 0);
            }
            execute(&f, &mut account(), None).await.unwrap();
        }
    }
}
#[tokio::test]
async fn store_command_evaluates_newest_without_downgrade_and_honors_explicit_outer_version() {
    let f = Fixture::new();
    {
        let mut s = f.state.lock().unwrap();
        let packages =
            s.catalog["Product"]["DisplaySkuAvailabilities"][0]["Sku"]["Properties"]["Packages"]
                .as_array_mut()
                .unwrap();
        let mut newest = packages[0].clone();
        newest["PackageFullName"] = json!(format!("Test.App_3.0.0.0_neutral_~_8wekyb3d8bbwe"));
        newest["PackageFormat"] = json!("EAppxBundle");
        packages.push(newest);
    }
    assert_eq!(
        execute(&f, &mut account(), None).await,
        Err("format-unsupported")
    );
    clean(&f);
    assert_eq!(
        execute(&f, &mut account(), Some("1.0.0.0")).await,
        Err("version-unavailable")
    );
    clean(&f);
    execute(&f, &mut account(), Some("2.0.0.0")).await.unwrap();
}
#[tokio::test]
async fn store_command_rejects_unbound_corrupt_and_ambiguous_deliveries() {
    for mode in 0..8 {
        let f = Fixture::new();
        {
            let mut s = f.state.lock().unwrap();
            match mode {
                0 => {
                    s.sync = s.sync.replace(
                        "PackageContentId=\"10000000-0000-0000-0000-000000000001\"",
                        "PackageContentId=\"20000000-0000-0000-0000-000000000001\"",
                    );
                }
                1 => {
                    s.bytes[100] ^= 1;
                }
                2 => {
                    s.locations = s.locations.replace(
                        "AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                        "BBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                    );
                }
                3 => {
                    s.catalog["Product"]["ProductId"] = json!("9BBBBBBBBBBB");
                }
                4 => {
                    s.catalog["Product"]["DisplaySkuAvailabilities"][0]["Sku"]["Properties"]["Packages"]
                        [0]["Hash"] = json!("");
                }
                5 => {
                    s.sync =
                        "<!DOCTYPE x [<!ENTITY secret SYSTEM 'file:///unused-xml-entity-fixture'>]><x/>".into();
                }
                6 => {
                    s.sync = s.sync.replace(
                        "PackageIdentityName=\"Test.App\"",
                        "PackageIdentityName=\"Other.App\"",
                    );
                }
                _ => {
                    let p=s.catalog["Product"]["DisplaySkuAvailabilities"][0]["Sku"]["Properties"]["Packages"][0].clone();
                    s.catalog["Product"]["DisplaySkuAvailabilities"][0]["Sku"]["Properties"]["Packages"].as_array_mut().unwrap().push(p);
                }
            }
        }
        assert!(
            execute(&f, &mut account(), None).await.is_err(),
            "mode {mode}"
        );
        clean(&f);
    }
}
#[tokio::test]
async fn store_command_never_accepts_local_unsigned_flags_or_failed_verification() {
    use clap::Parser;
    assert!(
        crate::CliArgs::try_parse_from([
            "cli",
            "install-store-bundle",
            "9AAAAAAAAAAA",
            "dest",
            "--allow-unsigned"
        ])
        .is_err()
    );
    assert!(
        crate::CliArgs::try_parse_from([
            "cli",
            "install-store-bundle",
            "9AAAAAAAAAAA",
            "dest",
            "--embedded-resources-only"
        ])
        .is_err()
    );
    let f = Fixture::new();
    fs::write(f.tool(), "#!/bin/sh\nexit 1\n").unwrap();
    assert_eq!(
        execute(&f, &mut account(), None).await,
        Err("package-verification-failed")
    );
    clean(&f);
}
#[tokio::test]
async fn store_command_reacquires_expired_urls_with_bounded_failure_and_clean_retry() {
    let f = Fixture::new();
    f.state.lock().unwrap().status = 403;
    assert_eq!(
        execute(&f, &mut account(), None).await,
        Err("delivery-interrupted")
    );
    assert_eq!(f.state.lock().unwrap().payload_requests, 3);
    clean(&f);
    f.state.lock().unwrap().status = 200;
    execute(&f, &mut account(), None).await.unwrap();
    assert!(execute(&f, &mut account(), None).await.is_err());
    assert_eq!(
        fs::read(f.dest().join("app/bin/Test.exe")).unwrap(),
        b"fixture"
    );
}

#[tokio::test]
async fn store_run_rejects_inconsistent_provenance_and_partial_state() {
    let f = Fixture::new();
    execute(&f, &mut account(), None).await.unwrap();
    let metadata = f.dest().join(".xodus-bundle.json");
    let mut installed: Value = serde_json::from_slice(&fs::read(&metadata).unwrap()).unwrap();
    installed["store"]["sha256"] = json!("0".repeat(64));
    fs::write(&metadata, serde_json::to_vec(&installed).unwrap()).unwrap();
    assert_eq!(
        crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
        ExitCode::FAILURE
    );
}

impl Fixture {
    fn replace_package(&self, manifest: &str, bundle: &str) {
        let inner = zip(&[
            ("AppxManifest.xml", manifest.as_bytes()),
            ("bin/Test.exe", b"fixture"),
        ]);
        let bytes = zip(&[
            ("AppxMetadata/AppxBundleManifest.xml", bundle.as_bytes()),
            ("app.appx", &inner),
        ]);
        self.replace_bytes(bytes);
    }
    fn replace_bytes(&self, bytes: Vec<u8>) {
        let mut state = self.state.lock().unwrap();
        let old_hash = STANDARD.encode(Sha256::digest(&state.bytes));
        let old_size = state.bytes.len();
        let hash = STANDARD.encode(Sha256::digest(&bytes));
        state.catalog["Product"]["DisplaySkuAvailabilities"][0]["Sku"]["Properties"]["Packages"]
            [0]["Hash"] = json!(hash);
        state.sync = state.sync.replace(&old_hash, &hash).replace(
            &format!("Size=\"{old_size}\""),
            &format!("Size=\"{}\"", bytes.len()),
        );
        state.bytes = bytes;
    }
}
const MANIFEST: &str = r#"<Package><Identity Name="Test.App" Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US" Version="1.0.0.0" ProcessorArchitecture="x64"/><Applications><Application Id="App" Executable="bin/Test.exe"/></Applications></Package>"#;
const BUNDLE: &str = r#"<Bundle><Identity Name="Test.App" Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US" Version="2.0.0.0"/><Packages><Package Type="application" Architecture="x64" Version="1.0.0.0" FileName="app.appx"/></Packages></Bundle>"#;
#[tokio::test]
async fn store_command_decodes_opc_members_and_launches_original_paths() {
    let f = Fixture::new();
    let manifest = MANIFEST.replace("bin/Test.exe", "bin/Test Game.exe");
    let app = zip(&[
        ("AppxManifest.xml", manifest.as_bytes()),
        ("bin/Test%20Game.exe", b"fixture"),
        ("Data/unity%20default%20resources", b"unity resource"),
        ("Data/%2520literal", b"literal percent"),
        ("Data/caf%C3%A9", b"unicode resource"),
    ]);
    let bundle = BUNDLE.replace("app.appx", "Test Game.appx");
    f.replace_bytes(zip(&[
        ("AppxMetadata/AppxBundleManifest.xml", bundle.as_bytes()),
        ("Test%20Game.appx", &app),
    ]));
    execute(&f, &mut account(), None).await.unwrap();
    let runner = f.dir.path().join("runner");
    fs::write(
        &runner,
        r#"#!/usr/bin/env python3
from pathlib import Path
import sys
exe = Path(sys.argv[1])
assert exe.name == 'Test Game.exe' and exe.read_bytes() == b'fixture'
assert Path('Data/unity default resources').read_bytes() == b'unity resource'
assert Path('Data/%20literal').read_bytes() == b'literal percent'
assert Path('Data/café').read_bytes() == b'unicode resource'
"#,
    )
    .unwrap();
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        crate::uwp_package::launch(f.dest().to_str().unwrap(), runner.to_str().unwrap()),
        ExitCode::SUCCESS
    );
}

#[tokio::test]
async fn store_command_rejects_unsafe_or_ambiguous_opc_names_before_readiness() {
    let cases: &[&[&str]] = &[
        &["Data/%2e%2e/escape"],
        &["%2Fabsolute"],
        &["Data/a%2fb"],
        &["Data/a%5Cb"],
        &["Data/C%3Afile"],
        &["Data/%00file"],
        &["Data/%0Afile"],
        &["Data/%FF"],
        &["Data/bad%"],
        &["Data/bad%2"],
        &["Data/bad%GG"],
        &["Data/a b", "Data/a%20b"],
        &["Data/a%20b", "Data/A b"],
    ];
    for outer in [false, true] {
        for names in cases {
            let f = Fixture::new();
            let mut entries = vec![
                ("AppxManifest.xml", MANIFEST.as_bytes()),
                ("bin/Test.exe", b"fixture".as_slice()),
            ];
            if !outer {
                entries.extend(names.iter().map(|name| (*name, b"extra".as_slice())));
            }
            let app = zip(&entries);
            let mut entries = vec![
                ("AppxMetadata/AppxBundleManifest.xml", BUNDLE.as_bytes()),
                ("app.appx", app.as_slice()),
            ];
            if outer {
                entries.extend(names.iter().map(|name| (*name, b"extra".as_slice())));
            }
            f.replace_bytes(zip(&entries));
            assert_eq!(
                execute(&f, &mut account(), None).await,
                Err("package-verification-failed"),
                "outer={outer}, names={names:?}"
            );
            clean(&f);
        }
    }
}

#[tokio::test]
async fn store_command_rejects_signed_but_wrong_identity_frameworks_and_separate_resources() {
    for mode in 0..6 {
        let f = Fixture::new();
        let (manifest,bundle)=match mode {
            0=>(MANIFEST.replace("Test.App","Wrong.App"),BUNDLE.into()),
            1=>(MANIFEST.into(),BUNDLE.replace("CN=Microsoft Corporation","CN=Wrong Publisher")),
            2=>(MANIFEST.replace("x64","x86"),BUNDLE.into()),
            3=>(MANIFEST.replace("<Applications>","<Dependencies><PackageDependency Name=\"Framework\" Publisher=\"CN=Test\" MinVersion=\"1.0.0.0\"/></Dependencies><Applications>"),BUNDLE.into()),
            4=>(MANIFEST.into(),BUNDLE.replace("</Packages>","<Package Type=\"resource\" FileName=\"resources.appx\"/></Packages>")),
            _=>(MANIFEST.into(),BUNDLE.replace("2.0.0.0","3.0.0.0")),
        };
        f.replace_package(&manifest, &bundle);
        assert_eq!(
            execute(&f, &mut account(), None).await,
            Err(if mode == 3 {
                "framework-unresolved"
            } else {
                "package-verification-failed"
            }),
            "mode {mode}"
        );
        clean(&f);
    }
}
#[tokio::test]
async fn store_command_bounds_metadata_and_interrupted_downloads() {
    for mode in 0..3 {
        let f = Fixture::new();
        {
            let mut state = f.state.lock().unwrap();
            match mode {
                0 => state.sync = format!("<x>{}</x>", " ".repeat(16 * 1024 * 1024)),
                1 => state.sync = format!("{}{}", "<x>".repeat(70), "</x>".repeat(70)),
                _ => state.truncate = true,
            }
        }
        assert!(execute(&f, &mut account(), None).await.is_err());
        clean(&f);
        if mode == 2 {
            assert_eq!(f.state.lock().unwrap().payload_requests, 3);
        }
    }
    let f = Fixture::new();
    f.state.lock().unwrap().transient = 1;
    execute(&f, &mut account(), None).await.unwrap();
    assert_eq!(f.state.lock().unwrap().payload_requests, 2);
}
#[tokio::test]
async fn store_command_competing_writers_publish_once_and_preserve_unrelated_files() {
    let f = Fixture::new();
    fs::write(f.dir.path().join("unrelated"), b"keep").unwrap();
    let mut first = account();
    let mut second = account();
    let (a, b) = tokio::join!(
        execute(&f, &mut first, None),
        execute(&f, &mut second, None)
    );
    assert_ne!(a.is_ok(), b.is_ok());
    assert_eq!(
        fs::read(f.dest().join("app/bin/Test.exe")).unwrap(),
        b"fixture"
    );
    assert_eq!(fs::read(f.dir.path().join("unrelated")).unwrap(), b"keep");
    assert_eq!(fs::read_dir(f.dir.path()).unwrap().count(), 3);
}

struct ControlledInstaller<'a, A: Account> {
    delivery: &'a Delivery,
    account: &'a mut A,
    result: Option<crate::store_delivery::Result<()>>,
}
#[async_trait::async_trait(?Send)]
impl<A: Account> Installer for ControlledInstaller<'_, A> {
    async fn install(
        &mut self,
        product: &str,
        destination: &str,
        version: Option<&str>,
        tool: Option<&str>,
        scope: StoreScope<'_>,
    ) -> ExitCode {
        let result = install_with(
            product,
            Path::new(destination),
            version,
            tool,
            self.delivery,
            self.account,
            scope,
        )
        .await;
        self.result = Some(result);
        exit(result)
    }
}

#[tokio::test]
async fn store_command_cancellation_drops_only_owned_staging_and_allows_retry() {
    let f = Fixture::new();
    fs::write(f.dir.path().join("unrelated"), b"keep").unwrap();
    let mut account = account();
    let result =
        tokio::time::timeout(std::time::Duration::ZERO, execute(&f, &mut account, None)).await;
    assert!(result.is_err());
    assert!(!f.dest().exists());
    assert_eq!(fs::read_dir(f.dir.path()).unwrap().count(), 2);
    execute(&f, &mut account, None).await.unwrap();
}

const PUBLISHER: &str =
    "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US";
fn dependency(name: &str, version: &str) -> String {
    format!(r#"<PackageDependency Name="{name}" Publisher="{PUBLISHER}" MinVersion="{version}"/>"#)
}
impl Fixture {
    fn require(&self, dependencies: &str) {
        self.replace_package(
            &MANIFEST.replace(
                "<Applications>",
                &format!("<Dependencies>{dependencies}</Dependencies><Applications>"),
            ),
            BUNDLE,
        );
    }
    fn framework(&self, name: &str, version: &str, arch: &str, dependencies: &str) {
        let manifest = format!(
            r#"<Package><Identity Name="{name}" Publisher="{PUBLISHER}" Version="{version}" ProcessorArchitecture="{arch}"/><Properties><Framework>true</Framework></Properties><Dependencies>{dependencies}</Dependencies></Package>"#
        );
        self.framework_manifest(name, version, arch, &manifest);
    }
    fn framework_manifest(&self, name: &str, version: &str, arch: &str, manifest: &str) {
        let bytes = zip(&[
            ("AppxManifest.xml", manifest.as_bytes()),
            ("Framework.dll", name.as_bytes()),
        ]);
        let mut s = self.state.lock().unwrap();
        let index = s.frameworks.len() + 100;
        let digest = STANDARD.encode([index as u8; 20]);
        let hash = STANDARD.encode(Sha256::digest(&bytes));
        let full = format!("{name}_{version}_{arch}__8wekyb3d8bbwe");
        let info = format!(
            r#"<UpdateInfo><ID>{index}</ID><Xml>&lt;UpdateIdentity UpdateID="10000000-0000-0000-0000-{index:012}" RevisionNumber="1" /&gt;&lt;AppxMetadata IsAppxBundle="false" PackageMoniker="{full}" /&gt;</Xml></UpdateInfo>"#
        );
        let update = format!(
            r#"<Update><ID>{index}</ID><Xml>&lt;ExtendedProperties PackageIdentityName="{name}" PackageContentId="20000000-0000-0000-0000-{index:012}" /&gt;&lt;Files&gt;&lt;File InstallerSpecificIdentifier="{full}" Digest="{digest}" DigestAlgorithm="SHA1" Size="{}"&gt;&lt;AdditionalDigest Algorithm="SHA256"&gt;{hash}&lt;/AdditionalDigest&gt;&lt;/File&gt;&lt;/Files&gt;</Xml></Update>"#,
            bytes.len()
        );
        s.sync = s
            .sync
            .replace("</NewUpdates>", &format!("{info}</NewUpdates>"))
            .replace("</ExtendedUpdates>", &format!("{update}</ExtendedUpdates>"));
        let base = self.delivery.base.as_ref().unwrap();
        let path = format!("/payload/framework-{index}");
        s.locations = s.locations.replace("</Locations>", &format!("<FileLocation><FileDigest>{digest}</FileDigest><Url>{base}{path}</Url></FileLocation></Locations>"));
        s.frameworks.insert(path, bytes);
    }
}

#[tokio::test]
async fn store_command_installs_transitive_frameworks_and_run_uses_owned_layouts() {
    for appx in [false, true] {
        use clap::Parser;
        let f = Fixture::new();
            f.state.lock().unwrap().appx = appx;
        f.require(&dependency("Framework.A", "1.0.0.0"));
        f.framework(
            "Framework.A",
            "1.0.0.0",
            "neutral",
            &dependency("Framework.B", "2.0.0.0"),
        );
        f.framework("Framework.B", "1.0.0.0", "x64", "");
        f.framework("Framework.B", "2.0.0.0", "neutral", "");
        f.framework("Framework.B", "2.0.0.0", "x64", "");
        execute(&f, &mut account(), None).await.unwrap();
        let state: Value =
            serde_json::from_slice(&fs::read(f.dest().join(".xodus-bundle.json")).unwrap()).unwrap();
        assert_eq!(state["schema"], 3);
        assert_eq!(state["frameworks"].as_array().unwrap().len(), 2);
        assert_eq!(state["frameworks"][1]["version"], "2.0.0.0");
        assert_eq!(state["frameworks"][1]["architecture"], "x64");
        assert!(state["frameworks"][1]["store"]["update_id"].is_string());
        assert!(!state.to_string().contains("SECRET"));
        for (index, name) in [(0, "Framework.A"), (1, "Framework.B")] {
            assert_eq!(
                fs::read_to_string(f.dest().join(format!("frameworks/{index}/Framework.dll"))).unwrap(),
                name
            );
        }
        let runner = f.dir.path().join("runner");
        fs::write(&runner, r#"#!/usr/bin/env python3
import os
from pathlib import Path
import sys
paths = os.environ['WINEPATH'].split(';')
for index, expected in enumerate([b'Framework.A', b'Framework.B']):
    path = Path(paths[index].removeprefix('Z:').replace(chr(92), '/'))
    assert (path / 'Framework.dll').read_bytes() == expected
assert sys.argv[1].endswith('/app/bin/Test.exe')
Path('../observed-env').write_text(os.environ.get('WINEPREFIX', '') + '\n' + os.environ['WINEPATH'] + '\n')
"#).unwrap();
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
        let args = crate::CliArgs::try_parse_from([
            "cli",
            "run",
            f.dest().to_str().unwrap(),
            runner.to_str().unwrap(),
        ])
        .unwrap();
        let mut a = account();
        let mut installer = ControlledInstaller {
            delivery: &f.delivery,
            account: &mut a,
            result: None,
        };
        assert_eq!(
            crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await,
            Some(ExitCode::SUCCESS)
        );
        let observed = fs::read_to_string(f.dest().join("observed-env")).unwrap();
        assert_eq!(
            observed.lines().next().unwrap(),
            std::env::var("WINEPREFIX").unwrap_or_default()
        );
        for i in 0..2 {
            assert!(observed.contains(&format!(
                    "Z:{}",
                    f.dest()
                        .join(format!("frameworks/{i}"))
                        .to_str()
                        .unwrap()
                        .replace('/', "\\")
                )));
        }
        assert!(
            observed
                .trim_end()
                .ends_with(&std::env::var("WINEPATH").unwrap_or_default())
        );
        fs::write(f.dest().join("frameworks/1/Framework.dll"), "damaged").unwrap();
        assert_eq!(
            crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await,
            Some(ExitCode::FAILURE)
        );
    }
}

#[tokio::test]
async fn store_command_rejects_incompatible_framework_candidates_and_manifest_identities() {
    for appx in [false, true] {
        for mode in 0..9 {
            let f = Fixture::new();
            f.state.lock().unwrap().appx = appx;
            f.require(&dependency("Framework.A", "2.0.0.0"));
            let manifest = format!(
                r#"<Package><Identity Name="Framework.A" Publisher="{PUBLISHER}" Version="2.0.0.0" ProcessorArchitecture="x64"/><Properties><Framework>true</Framework></Properties></Package>"#
            );
            match mode {
                0 => f.framework("Wrong.Name", "2.0.0.0", "x64", ""),
                1 => f.framework("Framework.A", "1.0.0.0", "x64", ""),
                2 => f.framework("Framework.A", "2.0.0.0", "x86", ""),
                3 => f.framework_manifest("Framework.A", "2.0.0.0", "x64", &manifest.replace(PUBLISHER, "CN=Wrong")),
                4 => f.framework_manifest("Framework.A", "2.0.0.0", "x64", &manifest.replace("Framework.A", "Wrong.Name")),
                5 => f.framework_manifest("Framework.A", "2.0.0.0", "x64", &manifest.replace("2.0.0.0", "1.0.0.0")),
                6 => f.framework_manifest("Framework.A", "2.0.0.0", "x64", &manifest.replace("x64", "x86")),
                7 => f.framework_manifest("Framework.A", "2.0.0.0", "x64", &manifest.replace("<Framework>true</Framework>", "<Framework>false</Framework>")),
                _ => f.framework_manifest("Framework.A", "2.0.0.0", "x64", &manifest.replace("</Properties>", "</Properties><Dependencies><MainPackageDependency Name=\"Other\"/></Dependencies>")),
            }
            assert_eq!(
                execute(&f, &mut account(), None).await,
                Err(if mode < 3 {
                    "framework-unresolved"
                } else {
                    "framework-verification-failed"
                }),
                "mode {mode}"
            );
            clean(&f);
        }
    }
}

#[tokio::test]
async fn store_command_rejects_invalid_framework_graphs_without_ready_partial_installations() {
    for appx in [false, true] {
        for mode in 0..6 {
            let f = Fixture::new();
            f.state.lock().unwrap().appx = appx;
            f.require(&dependency("Framework.A", "1.0.0.0"));
            let edge = match mode {
                0 => dependency("Missing", "1.0.0.0"),
                1 => dependency("Framework.A", "1.0.0.0"),
                2 => dependency("Framework.B", "1.0.0.0"),
                3 => dependency("Framework.A", "1.0.0.0").replace(PUBLISHER, "CN=Conflicting"),
                4 => dependency("Framework.B", "3.0.0.0"),
                _ => dependency("Framework.B", "not-a-version"),
            };
            f.framework("Framework.A", "1.0.0.0", "x64", &edge);
            if mode == 2 {
                f.framework(
                    "Framework.B",
                    "1.0.0.0",
                    "neutral",
                    &dependency("Framework.A", "1.0.0.0"),
                );
            }
            if mode == 4 {
                f.framework("Framework.B", "2.0.0.0", "x64", "");
            }
            assert!(
                execute(&f, &mut account(), None).await.is_err(),
                "mode {mode}"
            );
            clean(&f);
            f.require("");
            execute(&f, &mut account(), None).await.unwrap();
        }
    }
}

#[tokio::test]
async fn store_command_collapses_equivalent_framework_delivery_aliases() {
    for lowest_first in [false, true] {
        let f = Fixture::new();
        f.require(&dependency("Framework.A", "1.0.0.0"));
        f.framework("Framework.A", "1.0.0.0", "x64", "");
        f.framework("Framework.A", "1.0.0.0", "x64", "");
        {
            let mut state = f.state.lock().unwrap();
            state.sync = state
                .sync
                .replace(
                    "PackageContentId=\"20000000-0000-0000-0000-000000000101\"",
                    "PackageContentId=\"20000000-0000-0000-0000-000000000100\"",
                )
                .replace(
                    &format!("Digest=\"{}\"", STANDARD.encode([101u8; 20])),
                    &format!("Digest=\"{}\"", STANDARD.encode([100u8; 20])),
                );
            let ids = if lowest_first {
                [
                    "a0000000-0000-0000-0000-000000000001",
                    "f0000000-0000-0000-0000-000000000001",
                ]
            } else {
                [
                    "f0000000-0000-0000-0000-000000000001",
                    "a0000000-0000-0000-0000-000000000001",
                ]
            };
            for (index, id) in [100, 101].into_iter().zip(ids) {
                state.sync = state.sync.replace(
                    &format!("UpdateID=\"10000000-0000-0000-0000-{index:012}\""),
                    &format!("UpdateID=\"{id}\""),
                );
            }
        }
        execute(&f, &mut account(), None).await.unwrap();
        let state: Value =
            serde_json::from_slice(&fs::read(f.dest().join(".xodus-bundle.json")).unwrap())
                .unwrap();
        assert_eq!(state["frameworks"].as_array().unwrap().len(), 1);
        assert_eq!(
            state["frameworks"][0]["store"]["update_id"],
            "a0000000-0000-0000-0000-000000000001"
        );
        assert_eq!(
            fs::read(f.dest().join("frameworks/0/Framework.dll")).unwrap(),
            b"Framework.A"
        );
        assert_eq!(
            crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
            ExitCode::SUCCESS
        );
    }
}

#[tokio::test]
async fn store_command_rejects_conflicting_framework_alias_bindings() {
    for mode in 0..5 {
        let f = Fixture::new();
        f.require(&dependency("Framework.A", "1.0.0.0"));
        f.framework("Framework.A", "1.0.0.0", "x64", "");
        {
            let mut state = f.state.lock().unwrap();
            let start = state.sync.find("<UpdateInfo><ID>100</ID>").unwrap();
            let end =
                start + state.sync[start..].find("</UpdateInfo>").unwrap() + "</UpdateInfo>".len();
            let mut info = state.sync[start..end]
                .replace("<ID>100</ID>", "<ID>101</ID>")
                .replace(
                    "UpdateID=\"10000000-0000-0000-0000-000000000100\"",
                    "UpdateID=\"10000000-0000-0000-0000-000000000101\"",
                );
            let start = state.sync.find("<Update><ID>100</ID>").unwrap();
            let end = start + state.sync[start..].find("</Update>").unwrap() + "</Update>".len();
            let mut update = state.sync[start..end].replace("<ID>100</ID>", "<ID>101</ID>");
            let bytes = state.frameworks.values().next().unwrap();
            update = match mode {
                0 => update.replace(
                    "PackageContentId=\"20000000-0000-0000-0000-000000000100\"",
                    "PackageContentId=\"20000000-0000-0000-0000-000000000999\"",
                ),
                1 => update.replace(
                    &STANDARD.encode(Sha256::digest(bytes)),
                    &STANDARD.encode([13u8; 32]),
                ),
                2 => update.replace(
                    &format!("Size=\"{}\"", bytes.len()),
                    &format!("Size=\"{}\"", bytes.len() + 1),
                ),
                3 => update.replace(
                    &format!("Digest=\"{}\"", STANDARD.encode([100u8; 20])),
                    &format!("Digest=\"{}\"", STANDARD.encode([101u8; 20])),
                ),
                _ => {
                    info = info.replace(
                        "PackageMoniker=\"Framework.A_",
                        "PackageMoniker=\"Wrong.Framework_",
                    );
                    update
                }
            };
            state.sync = state
                .sync
                .replace("</NewUpdates>", &format!("{info}</NewUpdates>"))
                .replace("</ExtendedUpdates>", &format!("{update}</ExtendedUpdates>"));
        }
        assert!(
            execute(&f, &mut account(), None).await.is_err(),
            "mode {mode}"
        );
        clean(&f);
    }
}

#[tokio::test]
async fn store_command_rejects_corrupt_ambiguous_and_verifier_rejected_frameworks_and_retries() {
    for appx in [false, true] {
        for mode in 0..4 {
            let f = Fixture::new();
            f.state.lock().unwrap().appx = appx;
            f.require(&dependency("Framework.A", "1.0.0.0"));
            f.framework("Framework.A", "1.0.0.0", "x64", "");
            if appx { f.standalone(); }
            let original = f.state.lock().unwrap().frameworks.clone();
            let sync = f.state.lock().unwrap().sync.clone();
            match mode {
                0 => {
                    f.state
                        .lock()
                        .unwrap()
                        .frameworks
                        .values_mut()
                        .next()
                        .unwrap()[100] ^= 1;
                }
                1 => {
                    fs::write(f.tool(), "#!/bin/sh\n[ \"$1\" = unbundle ]\n").unwrap();
                }
                2 => {
                    f.framework("Framework.A", "1.0.0.0", "x64", "");
                }
                _ => {
                    let mut s = f.state.lock().unwrap();
                    s.sync = s.sync.replace(
                        "PackageIdentityName=\"Framework.A\"",
                        "PackageIdentityName=\"Wrong.Name\"",
                    );
                }
            }
            assert!(
                execute(&f, &mut account(), None).await.is_err(),
                "mode {mode}"
            );
            clean(&f);
            {
                let mut s = f.state.lock().unwrap();
                s.frameworks = original;
                s.sync = sync;
            }
            fs::write(f.tool(), "#!/bin/sh\nexit 0\n").unwrap();
            execute(&f, &mut account(), None).await.unwrap();
        }
    }
}

#[tokio::test]
async fn store_command_account_change_during_framework_transfer_cleans_up_and_allows_retry() {
    for appx in [false, true] {
        let f = Fixture::new();
            f.state.lock().unwrap().appx = appx;
        f.require(&dependency("Framework.A", "1.0.0.0"));
        f.framework(
            "Framework.A",
            "1.0.0.0",
            "x64",
            &dependency("Framework.B", "1.0.0.0"),
        );
        f.framework("Framework.B", "1.0.0.0", "neutral", "");
        let mut selected = account();
        selected.change_after_payloads = Some((f.state.clone(), 2));
        assert_eq!(
            execute(&f, &mut selected, None).await,
            Err("account-changed")
        );
        clean(&f);
        let mut selected = account();
        selected.inspect_pending = Some(f.dir.path().to_owned());
        execute(&f, &mut selected, None).await.unwrap();
    }
}

#[tokio::test]
async fn store_command_merges_shared_transitive_minimum_versions_and_run_rejects_missing_inventory()
{
    for appx in [false, true] {
        let f = Fixture::new();
            f.state.lock().unwrap().appx = appx;
        f.require(&(dependency("Framework.A", "1.0.0.0") + &dependency("Framework.B", "1.0.0.0")));
        f.framework(
            "Framework.A",
            "1.0.0.0",
            "x64",
            &dependency("Framework.C", "1.0.0.0"),
        );
        f.framework(
            "Framework.B",
            "1.0.0.0",
            "neutral",
            &dependency("Framework.C", "2.0.0.0"),
        );
        f.framework("Framework.C", "1.0.0.0", "x64", "");
        f.framework("Framework.C", "2.0.0.0", "x64", "");
        execute(&f, &mut account(), None).await.unwrap();
        let metadata = f.dest().join(".xodus-bundle.json");
        let state: Value = serde_json::from_slice(&fs::read(&metadata).unwrap()).unwrap();
        assert_eq!(state["frameworks"].as_array().unwrap().len(), 3);
        assert_eq!(state["frameworks"][2]["name"], "Framework.C");
        assert_eq!(state["frameworks"][2]["version"], "2.0.0.0");
        for mode in 0..3 {
            let mut damaged = state.clone();
            match mode {
                0 => {
                    damaged["frameworks"].as_array_mut().unwrap().pop();
                }
                1 => {
                    damaged["frameworks"][2]["store"]["package_full_name"] =
                        json!("Framework.C_3.0.0.0_x64__8wekyb3d8bbwe");
                }
                _ => {
                    damaged["frameworks"][2]["store"]["category_id"] =
                        json!("99999999-0000-0000-0000-000000000000");
                }
            }
            fs::write(&metadata, serde_json::to_vec(&damaged).unwrap()).unwrap();
            assert_eq!(
                crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
                ExitCode::FAILURE
            );
        }
        fs::write(metadata, serde_json::to_vec(&state).unwrap()).unwrap();
        assert_eq!(
            crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
            ExitCode::SUCCESS
        );
    }
}

#[tokio::test]
async fn store_command_bounds_framework_closure_and_rejects_duplicate_declarations() {
    for appx in [false, true] {
        for mode in 0..2 {
            let f = Fixture::new();
            f.state.lock().unwrap().appx = appx;
            if mode == 0 {
                let requirements: String = (0..32)
                    .map(|i| dependency(&format!("Framework.A{i:02}"), "1.0.0.0"))
                    .collect();
                f.require(&requirements);
                f.framework(
                    "Framework.A00",
                    "1.0.0.0",
                    "x64",
                    &dependency("Framework.Excess", "1.0.0.0"),
                );
            } else {
                f.require(
                    &(dependency("Framework.A", "1.0.0.0") + &dependency("Framework.A", "2.0.0.0")),
                );
            }
            assert_eq!(
                execute(&f, &mut account(), None).await,
                Err("framework-graph-invalid")
            );
            clean(&f);
        }
    }
}

impl Fixture {
    fn application_index(&self, index: &[u8]) {
        let app = zip(&[
            ("AppxManifest.xml", MANIFEST.as_bytes()),
            ("bin/Test.exe", b"fixture"),
            ("resources.pri", index),
            ("Assets/test%20image.png", b"synthetic image"),
            ("Assets/big%20image.png", b"unused large image"),
        ]);
        let manifest = resource_manifest();
        let resource = zip(&[
            ("AppxManifest.xml", manifest.as_bytes()),
            (
                "resources.pri",
                include_bytes!("../tests/fixtures/resources/en.pri"),
            ),
        ]);
        let bundle = BUNDLE.replace("</Packages>", &format!("{RESOURCE}</Packages>"));
        self.replace_bytes(zip(&[
            ("AppxMetadata/AppxBundleManifest.xml", bundle.as_bytes()),
            ("app.appx", &app),
            ("resource.appx", &resource),
        ]));
    }
    fn resources(&self, resource_manifest: &str, declaration: &str) {
        self.resources_for_application(
            resource_manifest,
            declaration,
            MANIFEST,
            include_bytes!("../tests/fixtures/resources/en.pri"),
        );
    }
    fn resources_for_application(
        &self,
        resource_manifest: &str,
        declaration: &str,
        application_manifest: &str,
        index: &[u8],
    ) {
        let app = zip(&[
            ("AppxManifest.xml", application_manifest.as_bytes()),
            ("bin/Test.exe", b"fixture"),
        ]);
        let resource = zip(&[
            ("AppxManifest.xml", resource_manifest.as_bytes()),
            ("Strings/value.txt", b"separate resource value"),
            ("resources.pri", index),
        ]);
        let bundle = BUNDLE.replace("</Packages>", &format!("{declaration}</Packages>"));
        self.replace_bytes(zip(&[
            ("AppxMetadata/AppxBundleManifest.xml", bundle.as_bytes()),
            ("app.appx", &app),
            ("resource.appx", &resource),
        ]));
    }
}
fn resource_manifest() -> String {
    format!(
        r#"<Package><Identity Name="Test.App" Publisher="{PUBLISHER}" Version="1.0.0.0" ProcessorArchitecture="neutral" ResourceId="lang.en"/><Properties><ResourcePackage>true</ResourcePackage></Properties><Resources><Resource Language="en-US"/></Resources></Package>"#
    )
}
const RESOURCE: &str = r#"<Package Type="resource" Architecture="neutral" Version="1.0.0.0" ResourceId="lang.en" FileName="resource.appx"><Resources><Resource Language="en-US"/></Resources></Package>"#;
const RESOURCE_DESKTOP: &str = r#"<Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.10586.0" MaxVersionTested="10.0.10586.0"/></Dependencies>"#;
#[tokio::test]
async fn store_command_accepts_default_neutral_resource_architecture() {
    let f = Fixture::new();
    f.resources(
        &resource_manifest().replace(" ProcessorArchitecture=\"neutral\"", ""),
        &RESOURCE.replace(" Architecture=\"neutral\"", ""),
    );
    execute(&f, &mut account(), None).await.unwrap();
    let state: Value =
        serde_json::from_slice(&fs::read(f.dest().join(".xodus-bundle.json")).unwrap()).unwrap();
    assert_eq!(state["resources"][0]["architecture"], "neutral");
    assert_eq!(
        crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
        ExitCode::SUCCESS
    );
}

#[tokio::test]
async fn store_command_accepts_resource_desktop_compatibility_declaration() {
    let f = Fixture::new();
    let manifest =
        resource_manifest().replace("</Package>", &format!("{RESOURCE_DESKTOP}</Package>"));
    f.resources(&manifest, RESOURCE);
    execute(&f, &mut account(), None).await.unwrap();
    assert_eq!(
        crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
        ExitCode::SUCCESS
    );
}

#[tokio::test]
async fn store_command_preserves_resources_and_run_consumes_layouts() {
    let f = Fixture::new();
    f.resources(&resource_manifest(), RESOURCE);
    execute(&f, &mut account(), None).await.unwrap();
    let state: Value =
        serde_json::from_slice(&fs::read(f.dest().join(".xodus-bundle.json")).unwrap()).unwrap();
    assert_eq!(state["schema"], 4);
    assert_eq!(state["resources"][0]["resource_id"], "lang.en");
    let runner = f.dir.path().join("runner");
    fs::write(
        &runner,
        r#"#!/usr/bin/env python3
import os
from pathlib import Path
paths = os.environ['XODUS_RESOURCE_PATH'].split(';')
assert len(paths) == 1
root = Path(paths[0].removeprefix('Z:').replace(chr(92), '/'))
assert (root / 'Strings/value.txt').read_text() == 'separate resource value'
"#,
    )
    .unwrap();
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        crate::uwp_package::launch(f.dest().to_str().unwrap(), runner.to_str().unwrap()),
        ExitCode::SUCCESS
    );
    fs::write(f.dest().join("resources/0/Strings/value.txt"), "changed").unwrap();
    assert_eq!(
        crate::uwp_package::launch(f.dest().to_str().unwrap(), runner.to_str().unwrap()),
        ExitCode::FAILURE
    );
}

#[tokio::test]
async fn store_command_rejects_invalid_resource_arrangements_without_publication() {
    for mode in 0..15 {
        let f = Fixture::new();
        let manifest = resource_manifest();
        let (manifest, declaration) = match mode {
            0 => (manifest.replace("Test.App", "Other.App"), RESOURCE.into()),
            1 => (manifest.replace(PUBLISHER, "CN=Wrong"), RESOURCE.into()),
            2 => (manifest.replace("1.0.0.0", "3.0.0.0"), RESOURCE.into()),
            3 => (manifest.replace("neutral", "x86"), RESOURCE.into()),
            4 => (manifest.replace("lang.en", "lang.fr"), RESOURCE.into()),
            5 => (manifest.replace("en-US", "fr-FR"), RESOURCE.into()),
            6 => (
                manifest.replace("<ResourcePackage>true", "<ResourcePackage>false"),
                RESOURCE.into(),
            ),
            7 => (
                manifest,
                RESOURCE.replace("Language=\"en-US\"", "Unknown=\"value\""),
            ),
            8 => (manifest, RESOURCE.replace("neutral", "mips")),
            9 => (manifest, format!("{RESOURCE}{RESOURCE}")),
            10 => (manifest, RESOURCE.replace("resource.appx", "missing.appx")),
            11 => (manifest.replace("</Package>", "<Dependencies><PackageDependency Name=\"Forbidden.Framework\"/></Dependencies></Package>"), RESOURCE.into()),
            12 => (manifest.replace("</Package>", &format!("{}</Package>", RESOURCE_DESKTOP.replace("Windows.Desktop", "Windows.Xbox"))), RESOURCE.into()),
            13 => (manifest.replace("</Package>", &format!("{}</Package>", RESOURCE_DESKTOP.replace("MinVersion=\"10.0.10586.0\"", "MinVersion=\"bad\""))), RESOURCE.into()),
            _ => (manifest.replace("</Package>", &format!("{RESOURCE_DESKTOP}{RESOURCE_DESKTOP}</Package>")), RESOURCE.into()),
        };
        f.resources(&manifest, &declaration);
        assert!(
            execute(&f, &mut account(), None).await.is_err(),
            "mode {mode}"
        );
        clean(&f);
        f.resources(&resource_manifest(), RESOURCE);
        execute(&f, &mut account(), None).await.unwrap();
    }
}

#[tokio::test]
async fn store_command_resources_preserve_final_authorization_and_run_inventory_validation() {
    let f = Fixture::new();
    f.resources(&resource_manifest(), RESOURCE);
    let mut selected = account();
    selected.change_after_payloads = Some((f.state.clone(), 1));
    assert_eq!(
        execute(&f, &mut selected, None).await,
        Err("account-changed")
    );
    clean(&f);
    execute(&f, &mut account(), None).await.unwrap();
    let metadata = f.dest().join(".xodus-bundle.json");
    let state: Value = serde_json::from_slice(&fs::read(&metadata).unwrap()).unwrap();
    for mode in 0..5 {
        let mut changed = state.clone();
        match mode {
            0 => changed["resources"] = json!([]),
            1 => changed["resources"][0]["layout"] = json!("app"),
            2 => changed["resources"][0]["resource_id"] = json!("unrelated"),
            3 => changed["resources"][0]["files"] = json!([]),
            _ => changed["resources"][0]["qualifiers"] = json!([{"Language":"fr-FR"}]),
        }
        fs::write(&metadata, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert_eq!(
            crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
            ExitCode::FAILURE,
            "mode {mode}"
        );
    }
    fs::write(metadata, serde_json::to_vec(&state).unwrap()).unwrap();
    fs::remove_file(f.dest().join("resources/0/Strings/value.txt")).unwrap();
    assert_eq!(
        crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
        ExitCode::FAILURE
    );
}

#[tokio::test]
async fn store_command_resource_lookup_with_supplied_runtime() {
    let (Ok(wine), Ok(exe)) = (
        std::env::var("XODUS_TEST_WINE"),
        std::env::var("XODUS_TEST_RESOURCE_EXE"),
    ) else {
        return;
    };
    let f = Fixture::new();
    let device = fs::read(
        std::env::var("XODUS_TEST_RESOURCE_DEVICE")
            .expect("resource runtime test requires the controlled D3D device DLL"),
    )
    .unwrap();
    f.resource_variants_executable(&fs::read(exe).unwrap(), Some(&device));
    execute(&f, &mut account(), None).await.unwrap();
    assert_eq!(
        crate::uwp_package::launch(f.dest().to_str().unwrap(), &wine),
        ExitCode::SUCCESS
    );
}

#[tokio::test]
async fn store_command_interrupted_resource_preparation_is_never_ready_and_retries_cleanly() {
    let f = Fixture::new();
    f.resources(&resource_manifest(), RESOURCE);
    let mut selected = account();
    selected.pending_on_final = true;
    selected.inspect_pending = Some(f.dir.path().to_owned());
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            execute(&f, &mut selected, None)
        )
        .await
        .is_err()
    );
    assert_eq!(selected.calls, 2);
    clean(&f);
    execute(&f, &mut account(), None).await.unwrap();
}

impl Fixture {
    fn resource_variants(&self) {
        self.resource_variants_executable(b"fixture", None);
    }
    fn resource_variants_executable(&self, executable: &[u8], device: Option<&[u8]>) {
        let manifest = MANIFEST.replace(
            "<Package>",
            "<Package xmlns=\"http://schemas.microsoft.com/appx/manifest/foundation/windows10\">",
        );
        let mut entries: Vec<(&str, &[u8])> = vec![
            ("AppxManifest.xml", manifest.as_bytes()),
            ("bin/Test.exe", executable),
            (
                "resources.pri",
                include_bytes!("../tests/fixtures/resources/application.pri"),
            ),
            ("Assets/test%20image.png", b"synthetic image"),
            ("Assets/big%20image.png", b"unused large image"),
        ];
        if let Some(device) = device {
            entries.push(("bin/d3d11.dll", device));
        }
        let app = zip(&entries);
        let mut members = vec![("app.appx".to_string(), app)];
        let mut declarations = String::new();
        for (index, (key, value, arch, pri)) in [
            (
                "Language",
                "en-US",
                "neutral",
                include_bytes!("../tests/fixtures/resources/sentinels.pri").as_slice(),
            ),
            (
                "Language",
                "fr-FR",
                "x64",
                include_bytes!("../tests/fixtures/resources/fr.pri").as_slice(),
            ),
            (
                "Scale",
                "100",
                "neutral",
                include_bytes!("../tests/fixtures/resources/scale100.pri").as_slice(),
            ),
            (
                "DXFeatureLevel",
                "DX11",
                "x64",
                include_bytes!("../tests/fixtures/resources/dx11.pri").as_slice(),
            ),
            (
                "Scale",
                "200",
                "neutral",
                include_bytes!("../tests/fixtures/resources/scale200.pri").as_slice(),
            ),
            (
                "DXFeatureLevel",
                "DX9",
                "neutral",
                include_bytes!("../tests/fixtures/resources/dx9.pri").as_slice(),
            ),
            (
                "Language",
                "de-DE",
                "x86",
                include_bytes!("../tests/fixtures/resources/base.pri").as_slice(),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("variant{index}");
            let manifest = resource_manifest()
                .replace("lang.en", &id)
                .replace("neutral", arch)
                .replace("Language=\"en-US\"", &format!("{key}=\"{value}\""));
            let declaration = RESOURCE
                .replace("lang.en", &id)
                .replace("neutral", arch)
                .replace("Language=\"en-US\"", &format!("{key}=\"{value}\""))
                .replace("resource.appx", &format!("resource{index}.appx"));
            declarations.push_str(&declaration);
            members.push((
                format!("resource{index}.appx"),
                zip(&[
                    ("AppxManifest.xml", manifest.as_bytes()),
                    ("resources.pri", pri),
                ]),
            ));
        }
        let bundle = BUNDLE.replace("</Packages>", &format!("{declarations}</Packages>"));
        members.push((
            "AppxMetadata/AppxBundleManifest.xml".into(),
            bundle.into_bytes(),
        ));
        self.replace_bytes(zip(&members
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
            .collect::<Vec<_>>()));
    }
}

#[tokio::test]
async fn store_command_installs_all_supported_resource_variants_and_rejects_omitted_layouts() {
    let f = Fixture::new();
    f.resource_variants();
    execute(&f, &mut account(), None).await.unwrap();
    let metadata = f.dest().join(".xodus-bundle.json");
    let state: Value = serde_json::from_slice(&fs::read(&metadata).unwrap()).unwrap();
    assert_eq!(state["resources"].as_array().unwrap().len(), 6);
    for i in 0..6 {
        assert!(
            f.dest()
                .join(format!("resources/{i}/resources.pri"))
                .is_file()
        );
    }
    assert!(!f.dest().join("resources/6").exists());
    assert_eq!(
        crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
        ExitCode::SUCCESS
    );
    let mut changed = state.clone();
    changed["resources"].as_array_mut().unwrap().pop();
    fs::write(&metadata, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert_eq!(
        crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
        ExitCode::FAILURE
    );
    fs::write(&metadata, serde_json::to_vec(&state).unwrap()).unwrap();
    fs::write(f.dest().join("resource-bundle.xml"), "changed").unwrap();
    assert_eq!(
        crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
        ExitCode::FAILURE
    );
}

#[tokio::test]
async fn store_command_resources_and_frameworks_share_schema_and_launch_validation() {
    let f = Fixture::new();
    let manifest = MANIFEST.replace(
        "<Applications>",
        &format!(
            "<Dependencies>{}</Dependencies><Applications>",
            dependency("Framework.A", "1.0.0.0")
        ),
    );
    f.resources_for_application(
        &resource_manifest(),
        RESOURCE,
        &manifest,
        include_bytes!("../tests/fixtures/resources/en.pri"),
    );
    f.framework("Framework.A", "1.0.0.0", "x64", "");
    execute(&f, &mut account(), None).await.unwrap();
    let state: Value =
        serde_json::from_slice(&fs::read(f.dest().join(".xodus-bundle.json")).unwrap()).unwrap();
    assert_eq!(state["schema"], 4);
    assert_eq!(state["frameworks"].as_array().unwrap().len(), 1);
    assert_eq!(state["resources"].as_array().unwrap().len(), 1);
    assert_eq!(
        crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
        ExitCode::SUCCESS
    );
    let receipt = crate::uwp_package::inspect(f.dest().to_str().unwrap()).unwrap();
    assert_eq!(receipt["packageFormat"], "APPXBUNDLE");
    assert_eq!(receipt["productId"], "9AAAAAAAAAAA");
    assert_eq!(receipt["frameworkCount"], 1);
    assert_eq!(receipt["resourceCount"], 1);
    assert_eq!(receipt["installationId"].as_str().unwrap().len(), 64);
    assert_eq!(receipt, crate::uwp_package::inspect(f.dest().to_str().unwrap()).unwrap());
    fs::write(f.dest().join("frameworks/0/Framework.dll"), b"changed").unwrap();
    assert!(crate::uwp_package::inspect(f.dest().to_str().unwrap()).is_err());

}

#[tokio::test]
async fn store_command_prepares_embedded_file_and_binary_resource_values() {
    for index in [
        include_bytes!("../tests/fixtures/resources/app-file.pri").as_slice(),
        include_bytes!("../tests/fixtures/resources/app-binary.pri").as_slice(),
        include_bytes!("../tests/fixtures/resources/target-size.pri").as_slice(),
        include_bytes!("../tests/fixtures/resources/alternate-form.pri").as_slice(),
    ] {
        let f = Fixture::new();
        f.application_index(index);
        execute(&f, &mut account(), None).await.unwrap();
        assert_eq!(
            crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
            ExitCode::SUCCESS
        );
        fs::write(f.dest().join("app/Assets/test image.png"), "changed").unwrap();
        assert_eq!(
            crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
            ExitCode::FAILURE
        );
    }
}

#[tokio::test]
async fn store_command_preserves_index_paths_without_inventing_missing_payloads() {
    let f = Fixture::new();
    f.application_index(include_bytes!(
        "../tests/fixtures/resources/file-missing.pri"
    ));
    execute(&f, &mut account(), None).await.unwrap();
    assert!(!f.dest().join("app/Assets/missing.png").exists());
    assert_eq!(
        crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
        ExitCode::SUCCESS
    );
}

#[tokio::test]
async fn store_run_rejects_unowned_files_at_previously_absent_index_paths() {
    for name in [
        "Assets/MISSING.png",
        "Assets/missing.png.",
        "Assets/missing.png ",
        "Assets./missing.png",
        "Assets /missing.png",
    ] {
        for link in [false, true] {
            let f = Fixture::new();
            f.application_index(include_bytes!(
                "../tests/fixtures/resources/file-missing.pri"
            ));
            execute(&f, &mut account(), None).await.unwrap();
            let path = f.dest().join("app").join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            if link {
                let outside = f.dir.path().join("outside-resource");
                fs::write(&outside, "outside").unwrap();
                std::os::unix::fs::symlink(&outside, &path).unwrap();
            } else {
                fs::write(&path, "unverified resource").unwrap();
            }
            assert_eq!(
                crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
                ExitCode::FAILURE
            );
        }
    }
}

#[tokio::test]
async fn store_run_rejects_unowned_unicode_aliases_and_unindexed_additions() {
    // Rust whole-string lowercase applies final sigma; Wine compares individual
    // uppercase UTF-16 characters. Ownership cannot depend on matching that fold.
    assert_ne!("Assets/ΟΣ".to_lowercase(), "Assets/οσ".to_lowercase());
    for name in ["Assets/οσ", "Unindexed/new payload", "Assets/unrelated"] {
        let f = Fixture::new();
        f.application_index(include_bytes!(
            "../tests/fixtures/resources/file-unicode-alias.pri"
        ));
        execute(&f, &mut account(), None).await.unwrap();
        assert_eq!(
            crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
            ExitCode::SUCCESS
        );
        let path = f.dest().join("app").join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "unverified resource").unwrap();
        assert_eq!(
            crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
            ExitCode::FAILURE
        );
    }
}

#[tokio::test]
async fn store_command_rejects_unsafe_or_unsupported_application_resources() {
    for index in [
        include_bytes!("../tests/fixtures/resources/file-traversal.pri").as_slice(),
        include_bytes!("../tests/fixtures/resources/file-absolute.pri"),
        include_bytes!("../tests/fixtures/resources/file-drive.pri"),
        include_bytes!("../tests/fixtures/resources/file-nul.pri"),
        include_bytes!("../tests/fixtures/resources/file-utf8.pri"),
        include_bytes!("../tests/fixtures/resources/file-unterminated.pri"),
        include_bytes!("../tests/fixtures/resources/file-trailing-dot.pri"),
        include_bytes!("../tests/fixtures/resources/file-trailing-space.pri"),
        include_bytes!("../tests/fixtures/resources/file-directory-dot.pri"),
        include_bytes!("../tests/fixtures/resources/file-directory-space.pri"),
        include_bytes!("../tests/fixtures/resources/file-short-leaf.pri"),
        include_bytes!("../tests/fixtures/resources/file-short-parent.pri"),
        include_bytes!("../tests/fixtures/resources/target-invalid.pri"),
        include_bytes!("../tests/fixtures/resources/alternate-invalid.pri"),
        include_bytes!("../tests/fixtures/resources/referenced-empty-qualifier.pri"),
    ] {
        let f = Fixture::new();
        f.application_index(index);
        assert_eq!(
            execute(&f, &mut account(), None).await,
            Err("package-verification-failed")
        );
        clean(&f);
    }
}

#[tokio::test]
async fn store_command_accepts_unused_pri_sentinels_and_type_declarations() {
    let f = Fixture::new();
    f.resources_for_application(
        &resource_manifest(),
        RESOURCE,
        MANIFEST,
        include_bytes!("../tests/fixtures/resources/sentinels.pri"),
    );
    execute(&f, &mut account(), None).await.unwrap();
    assert_eq!(
        crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"),
        ExitCode::SUCCESS
    );
}

#[tokio::test]
async fn store_command_rejects_unsupported_resource_indexes_before_readiness() {
    for index in [
        include_bytes!("../tests/fixtures/resources/unsupported-qualifier.pri").as_slice(),
        include_bytes!("../tests/fixtures/resources/invalid-schema.pri").as_slice(),
        include_bytes!("../tests/fixtures/resources/invalid-decision.pri").as_slice(),
        b"not a PRI index".as_slice(),
        include_bytes!("../tests/fixtures/resources/external.pri"),
        include_bytes!("../tests/fixtures/resources/schema-reference.pri"),
        include_bytes!("../tests/fixtures/resources/file-value.pri"),
        include_bytes!("../tests/fixtures/resources/referenced-empty-decision.pri"),
    ] {
        let f = Fixture::new();
        f.resources_for_application(&resource_manifest(), RESOURCE, MANIFEST, index);
        assert!(execute(&f, &mut account(), None).await.is_err());
        clean(&f);
    }
}

#[tokio::test]
async fn store_command_rejects_case_equivalent_resource_selections() {
    let f = Fixture::new();
    f.resource_variants();
    let original = f.state.lock().unwrap().bytes.clone();
    let mut outer = zip::ZipArchive::new(std::io::Cursor::new(original)).unwrap();
    let mut members = Vec::new();
    for i in 0..outer.len() {
        let mut member = outer.by_index(i).unwrap();
        let name = member.name().to_owned();
        let mut bytes = Vec::new();
        member.read_to_end(&mut bytes).unwrap();
        if name.ends_with(".xml") {
            bytes = String::from_utf8(bytes)
                .unwrap()
                .replace("fr-FR", "en-us")
                .into_bytes();
        } else if name == "resource1.appx" {
            let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
            let mut entries = Vec::new();
            for j in 0..archive.len() {
                let mut entry = archive.by_index(j).unwrap();
                let entry_name = entry.name().to_owned();
                let mut payload = Vec::new();
                entry.read_to_end(&mut payload).unwrap();
                if entry_name == "AppxManifest.xml" {
                    payload = String::from_utf8(payload)
                        .unwrap()
                        .replace("fr-FR", "en-us")
                        .into_bytes();
                }
                entries.push((entry_name, payload));
            }
            bytes = zip(&entries
                .iter()
                .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
                .collect::<Vec<_>>());
        }
        members.push((name, bytes));
    }
    f.replace_bytes(zip(&members
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect::<Vec<_>>()));
    assert!(execute(&f, &mut account(), None).await.is_err());
    clean(&f);
}

#[tokio::test]
async fn store_command_rejects_a_changed_selected_package_before_authorization() {
    for appx in [false, true] {
        use clap::Parser;
        let f = Fixture::new();
        f.state.lock().unwrap().appx = appx;
        if appx { f.standalone(); }
        let args = crate::CliArgs::try_parse_from(["xodus-cli", if appx { "install-store-package" } else { "install-store-bundle" }, "9AAAAAAAAAAA",
            f.dest().to_str().unwrap(), "--package-tool", &f.tool(), "--market", "ES",
            "--selected-content-id", "ffffffff-ffff-4fff-8fff-ffffffffffff"]).unwrap();
        let mut selected = account();
        let mut installer = ControlledInstaller { delivery: &f.delivery, account: &mut selected, result: None };
        assert_eq!(crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await, Some(ExitCode::FAILURE));
        assert_eq!(installer.result, Some(Err("selected-content-mismatch")));
        assert!(!f.dest().exists());
    }
}

#[tokio::test]
async fn store_command_honors_selected_content_instead_of_automatically_choosing_newest() {
    for appx in [false, true] {
        use clap::Parser;
        let f = Fixture::new();
        f.state.lock().unwrap().appx = appx;
        let selected_id;
        {
            let mut state = f.state.lock().unwrap();
            let packages = state.catalog["Product"]["DisplaySkuAvailabilities"][0]["Sku"]["Properties"]["Packages"].as_array_mut().unwrap();
            selected_id = packages[0]["ContentId"].as_str().unwrap().to_owned();
            let mut newer = packages[0].clone();
            newer["ContentId"] = json!("ffffffff-ffff-4fff-8fff-ffffffffffff");
            let original = newer["PackageFullName"].as_str().unwrap();
            let version = original.split('_').nth(1).unwrap();
            let full = original.replace(version, "9.0.0.0");
            newer["PackageFullName"] = json!(full);
            packages.push(newer);
            let mut other = state.catalog["Product"]["DisplaySkuAvailabilities"][0].clone();
            other["Sku"]["SkuId"] = json!("0020");
            other["Sku"]["Properties"]["Packages"][0]["ContentId"] = json!("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee");
            state.catalog["Product"]["DisplaySkuAvailabilities"].as_array_mut().unwrap().push(other);
        }
        if appx { f.standalone(); }
        let args = crate::CliArgs::try_parse_from(["xodus-cli", if appx { "install-store-package" } else { "install-store-bundle" }, "9AAAAAAAAAAA",
            f.dest().to_str().unwrap(), "--package-tool", &f.tool(), "--selected-content-id", &selected_id]).unwrap();
        let mut selected = account();
        let mut installer = ControlledInstaller { delivery: &f.delivery, account: &mut selected, result: None };
        assert_eq!(crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await, Some(ExitCode::SUCCESS));
        assert!(installer.result.unwrap().is_ok());
    }
}

#[tokio::test]
async fn store_cancellation_stops_verifier_children_preserves_user_files_and_allows_retry() {
    let f = Fixture::new();
    fs::write(f.dir.path().join("user-save"), b"keep").unwrap();
    let pids = f.dir.path().join("verifier-pids");
    fs::write(f.tool(), format!("#!/bin/sh\nsleep 3 &\necho \"$$ $!\" > '{}'\nwait\n", pids.display())).unwrap();
    let control = Cancellation::default();
    let signal = control.clone();
    let marker = pids.clone();
    let worker = thread::spawn(move || {
        for _ in 0..500 {
            if marker.exists() { signal.cancel(); return; }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("verifier did not start");
    });
    let result = acquire_controlled("9AAAAAAAAAAA", &f.dest(), None, Some(&f.tool()), &f.delivery,
        &mut account(), StoreScope { update: None, selected_sku: None, archive: None, accept_appx: true, market: "US", content_id: None, progress_json: false, progress_version: 1, control_stdin: false },
        &control, &mut Progress::new(false)).await;
    worker.join().unwrap();
    assert!(result.is_err(), "cancelled verification cannot publish readiness");
    assert!(!f.dest().exists());
    for pid in fs::read_to_string(pids).unwrap().split_whitespace() {
        let stopped = || fs::read_to_string(format!("/proc/{pid}/stat"))
            .map_or(true, |stat| stat.split_whitespace().nth(2).is_some_and(|state| state == "Z" || state == "X"));
        // Group signals are delivered to each descendant independently. Reaping
        // the direct child need not coincide with a descendant's /proc update.
        for _ in 0..100 {
            if stopped() { break; }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(stopped(), "owned verifier still running: {pid}");
    }
    assert_eq!(fs::read(f.dir.path().join("user-save")).unwrap(), b"keep");
    assert!(fs::read_dir(f.dir.path()).unwrap().all(|entry| !entry.unwrap().file_name().to_string_lossy().starts_with(".xodus-")));
    fs::write(f.tool(), "#!/bin/sh\nexit 0\n").unwrap();
    execute(&f, &mut account(), None).await.unwrap();
}

#[derive(Clone)]
struct ProgressCapture(Arc<Mutex<Vec<u8>>>);
impl Write for ProgressCapture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> { self.0.lock().unwrap().extend_from_slice(bytes); Ok(bytes.len()) }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

#[tokio::test]
async fn store_progress_measures_all_required_package_bytes_without_guessing_dependency_totals() {
    for resources in [false, true] {
        let f = Fixture::new();
        if resources { f.resource_variants(); }
        else { f.require(&dependency("Test.Framework", "1.0.0.0")); f.framework("Test.Framework", "1.0.0.0", "x64", ""); }
        let expected: u64 = {
            let state = f.state.lock().unwrap();
            state.bytes.len() as u64 + state.frameworks.values().map(|bytes| bytes.len() as u64).sum::<u64>()
        };
        let output = Arc::new(Mutex::new(Vec::new()));
        let mut progress = Progress::with_output(Some(Box::new(ProgressCapture(output.clone()))));
        acquire_controlled("9AAAAAAAAAAA", &f.dest(), None, Some(&f.tool()), &f.delivery,
            &mut account(), StoreScope { update: None, selected_sku: None, archive: None, accept_appx: true, market: "US", content_id: None, progress_json: true, progress_version: 1, control_stdin: false },
            &Cancellation::default(), &mut progress).await.unwrap();
        let text = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let records: Vec<Value> = text.lines().map(|line| serde_json::from_str(line.strip_prefix("NEXUS_BUNDLE_PROGRESS ").unwrap()).unwrap()).collect();
        assert!(records.iter().any(|record| record["phase"] == "downloading" && record["completedBytes"].as_u64().unwrap() > 0));
        assert!(records.iter().any(|record| record["phase"] == "finalizing"));
        assert_eq!(records.last().unwrap()["completedBytes"], expected);
        assert!(records.iter().all(|record| record["totalBytes"].is_null()));
        assert!(records.windows(2).all(|pair| pair[0]["sequence"].as_u64() < pair[1]["sequence"].as_u64()));
        assert!(!text.contains("SECRET")); assert!(!text.contains("PRIVATE_RECEIPT"));
        assert!(crate::uwp_package::inspect(f.dest().to_str().unwrap()).is_ok());
    }
}

#[tokio::test]
async fn store_cancellation_during_final_authorization_removes_staging_and_retries() {
    for appx in [false, true] {
        let f = Fixture::new();
            f.state.lock().unwrap().appx = appx;
        f.resource_variants();
        if appx { f.standalone(); }
        let control = Cancellation::default();
        let mut selected = account();
        selected.pending_on_final = true;
        selected.cancel_on_final = Some(control.clone());
        let result = acquire_controlled("9AAAAAAAAAAA", &f.dest(), None, Some(&f.tool()), &f.delivery,
            &mut selected, StoreScope { update: None, selected_sku: None, archive: None, accept_appx: true, market: "US", content_id: None, progress_json: false, progress_version: 1, control_stdin: false },
            &control, &mut Progress::new(false)).await;
        assert_eq!(result, Err("installation-interrupted"));
        assert_eq!(selected.calls, 2);
        assert!(!f.dest().exists());
        assert!(fs::read_dir(f.dir.path()).unwrap().all(|entry| !entry.unwrap().file_name().to_string_lossy().starts_with(".xodus-")));
        execute(&f, &mut account(), None).await.unwrap();
        assert!(crate::uwp_package::inspect(f.dest().to_str().unwrap()).is_ok());
    }
}

#[tokio::test]
async fn store_package_progress_reports_main_and_framework_sizes_without_claiming_total_install_percentage() {
    for appx in [false, true] {
        let f = Fixture::new();
        f.require(&dependency("Test.Framework", "1.0.0.0"));
        f.framework("Test.Framework", "1.0.0.0", "x64", "");
        if appx { f.standalone(); }
        let output = Arc::new(Mutex::new(Vec::new()));
        let mut progress = Progress::with_output(Some(Box::new(ProgressCapture(output.clone())))).with_version(2);
        acquire_controlled("9AAAAAAAAAAA", &f.dest(), None, Some(&f.tool()), &f.delivery,
            &mut account(), StoreScope { update: None, selected_sku: None, archive: None, accept_appx: true, market: "US", content_id: None, progress_json: true, progress_version: 1, control_stdin: false },
            &Cancellation::default(), &mut progress).await.unwrap();
        let text = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let records: Vec<Value> = text.lines().map(|line| serde_json::from_str(line.strip_prefix("NEXUS_BUNDLE_PROGRESS ").unwrap()).unwrap()).collect();
        for kind in ["game", "framework"] {
            assert!(records.iter().any(|record| record["phase"] == "downloading" && record["package"]["kind"] == kind
                && record["package"]["completedBytes"] == record["package"]["totalBytes"] && record["package"]["totalBytes"].as_u64().unwrap() > 0));
        }
        assert!(records.iter().all(|record| record["schema"] == 2 && record["totalBytes"].is_null()));
        assert!(records.iter().any(|r| r["finalization"]["stage"] == "extracting" && r["finalization"]["totalBytes"].as_u64().is_some_and(|n| n > 0) && r["finalization"]["completedBytes"] == r["finalization"]["totalBytes"]), "finalization must expose measured extraction progress");
        assert!(records.iter().filter(|record| record["phase"] == "finalizing").all(|record| record["package"].is_null() && record["canPause"] == false));
    }
}

fn progress_records(output: &Arc<Mutex<Vec<u8>>>) -> Vec<Value> {
    String::from_utf8(output.lock().unwrap().clone()).unwrap().lines()
        .map(|line| serde_json::from_str(line.strip_prefix("NEXUS_BUNDLE_PROGRESS ").unwrap()).unwrap()).collect()
}
async fn wait_progress(output: &Arc<Mutex<Vec<u8>>>, predicate: impl Fn(&Value) -> bool) -> Value {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Some(record) = progress_records(output).last().filter(|record| predicate(record)) { return record.clone(); }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }).await.expect("progress acknowledgment")
}

#[tokio::test]
async fn store_live_controls_pause_transfer_then_resume_cancel_or_stop_on_owner_disconnect() {
    for appx in [false, true] {
        use std::os::unix::net::UnixStream;
        for action in ["resume", "cancel", "disconnect"] {
            let f = Fixture::new();
            if appx {
                f.standalone();
                // Retain a transfer long enough for throttled progress and Pause.
                let mut seed = 17u32;
                let padding: Vec<u8> = (0..2048).map(|_| {
                    seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5;
                    seed as u8
                }).collect();
                f.replace_bytes(zip(&[("AppxManifest.xml", MANIFEST.as_bytes()),
                    ("bin/Test.exe", b"fixture"), ("padding", &padding)]));
            }
            f.state.lock().unwrap().slow_payload = true;
            let output = Arc::new(Mutex::new(Vec::new()));
            let (reader, writer) = UnixStream::pair().unwrap(); let mut writer = Some(writer);
            let control = Cancellation::default();
            let mut progress = Progress::with_output(Some(Box::new(ProgressCapture(output.clone())))).with_version(2).with_controls(reader, control.clone());
            let mut selected = account();
            let dest = f.dest(); let tool = f.tool();
            let install = acquire_controlled("9AAAAAAAAAAA", &dest, None, Some(&tool), &f.delivery,
                &mut selected, StoreScope { update: None, selected_sku: None, archive: None, accept_appx: true, market: "US", content_id: None, progress_json: true, progress_version: 1, control_stdin: false }, &control, &mut progress);
            let commands = async {
                wait_progress(&output, |r| r["phase"] == "downloading" && r["package"]["completedBytes"].as_u64().unwrap_or(0) > 0).await;
                writer.as_mut().unwrap().write_all(b"{\"schema\":1,\"command\":\"pause\"}\n").unwrap();
                let paused = wait_progress(&output, |r| r["paused"] == true).await;
                assert_eq!(paused["bytesPerSecond"], 0);
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                assert_eq!(progress_records(&output).last().unwrap()["completedBytes"], paused["completedBytes"]);
                assert!(!dest.exists());
                match action {
                    "resume" => { writer.as_mut().unwrap().write_all(b"{\"schema\":1,\"command\":\"resume\"}\n").unwrap(); },
                    "cancel" => control.cancel(),
                    _ => drop(writer.take()),
                }
            };
            let (result, ()) = tokio::join!(install, commands);
            if action == "resume" { result.unwrap(); assert!(crate::uwp_package::inspect(dest.to_str().unwrap()).is_ok()); }
            else { assert!(result.is_err()); assert!(!dest.exists()); }
        }
    }
}

#[tokio::test]
async fn store_package_progress_survives_transport_reconnect_and_validates_resumed_ranges() {
    for appx in [false, true] {
        for (ranges, bad_range) in [(true, false), (false, false), (true, true)] {
            let f = Fixture::new();
            if appx { f.standalone(); }
            let full = f.state.lock().unwrap().bytes.len() as u64;
            { let mut state = f.state.lock().unwrap(); state.interrupt_once = true; state.allow_range = ranges; state.bad_range = bad_range; }
            let output = Arc::new(Mutex::new(Vec::new()));
            let mut progress = Progress::with_output(Some(Box::new(ProgressCapture(output.clone())))).with_version(2);
            let result = acquire_controlled("9AAAAAAAAAAA", &f.dest(), None, Some(&f.tool()), &f.delivery,
                &mut account(), StoreScope { update: None, selected_sku: None, archive: None, accept_appx: true, market: "US", content_id: None, progress_json: true, progress_version: 2, control_stdin: false },
                &Cancellation::default(), &mut progress).await;
            assert_eq!(f.state.lock().unwrap().ranges, [full / 2]);
            if bad_range { assert_eq!(result, Err("delivery-range-mismatch")); assert!(!f.dest().exists()); }
            else {
                result.unwrap();
                let records = progress_records(&output);
                assert_eq!(records.last().unwrap()["completedBytes"], if ranges { full } else { full + full / 2 });
                assert!(records.iter().filter(|r| !r["package"].is_null()).all(|r| r["package"]["completedBytes"].as_u64() <= r["package"]["totalBytes"].as_u64()));
                assert!(crate::uwp_package::inspect(f.dest().to_str().unwrap()).is_ok());
            }
        }
    }
}

#[tokio::test]
async fn store_control_owner_eof_stops_verifier_work_and_final_authorization() {
    for appx in [false, true] {
        use std::os::unix::net::UnixStream;
        for stage in ["verification", "authorization"] {
            let f = Fixture::new();
            if appx { f.standalone(); }
            let control = Cancellation::default();
            let (reader, writer) = UnixStream::pair().unwrap();
            let mut progress = Progress::new(false).with_version(2).with_controls(reader, control.clone());
            let mut selected = account();
            let worker = if stage == "verification" {
                let marker = f.dir.path().join("verifier-started");
                fs::write(f.tool(), format!("#!/bin/sh\necho ready > '{}'\nsleep 1\n", marker.display())).unwrap();
                Some(thread::spawn(move || {
                    for _ in 0..500 {
                        if marker.exists() { drop(writer); return; }
                        thread::sleep(std::time::Duration::from_millis(10));
                    }
                    panic!("verifier never started");
                }))
            } else { selected.pending_on_final = true; selected.disconnect_on_final = Some(writer); None };
            let result = tokio::time::timeout(std::time::Duration::from_secs(2), acquire_controlled("9AAAAAAAAAAA", &f.dest(), None, Some(&f.tool()), &f.delivery,
                &mut selected, StoreScope { update: None, selected_sku: None, archive: None, accept_appx: true, market: "US", content_id: None, progress_json: true, progress_version: 2, control_stdin: true },
                &control, &mut progress)).await;
            if let Some(worker) = worker { worker.join().unwrap(); }
            assert_eq!(result, Ok(Err("installation-interrupted")), "stage {stage}");
            assert!(!f.dest().exists());
            assert!(fs::read_dir(f.dir.path()).unwrap().all(|entry| !entry.unwrap().file_name().to_string_lossy().starts_with(".xodus-")));
        }
    }
}


#[tokio::test]
async fn store_launch_preparation_binds_verified_session_identity_without_accounts() {
    for appx in [false, true] {
        let f = Fixture::new();
        f.state.lock().unwrap().appx = appx;
        let inner = zip(&[("AppxManifest.xml", MANIFEST.as_bytes()), ("bin/Test.exe", b"fixture"),
            ("bin/xboxservices.config", br#"{"TitleId":4660}"#)]);
        f.replace_bytes(zip(&[("AppxMetadata/AppxBundleManifest.xml", BUNDLE.as_bytes()), ("app.appx", &inner)]));
        execute(&f, &mut account(), None).await.unwrap();
        let prepared = crate::uwp_package::prepare_launch(f.dest().to_str().unwrap()).unwrap();
        assert_eq!(prepared["schema"], 1);
        assert_eq!(prepared["protocol"], "store-bundle-launch-v1");
        assert_eq!(prepared["installation"], crate::uwp_package::inspect(f.dest().to_str().unwrap()).unwrap());
        assert_eq!(prepared["sessionContexts"], json!([
            {"package":"Test.App_8wekyb3d8bbwe","title":4660,"client":"S-1-15-2-2059152811-1260073765-2115919958-3398636637-792671514-864992621-4216190390","credential_mode":"app-scoped"},
            {"package":"Test.App_8wekyb3d8bbwe","title":4660,"credential_mode":"user-only"},
        ]));
        assert_eq!(crate::uwp_package::launch_store(f.dest().to_str().unwrap(), "/bin/true", prepared["installation"]["installationId"].as_str().unwrap()), ExitCode::SUCCESS);
        assert_eq!(crate::uwp_package::launch_store(f.dest().to_str().unwrap(), "/must-not-execute", &"0".repeat(64)), ExitCode::FAILURE);
        fs::write(f.dest().join("app/bin/xboxservices.config"), b"changed").unwrap();
        assert!(crate::uwp_package::prepare_launch(f.dest().to_str().unwrap()).is_err());
    }
}

#[tokio::test]
async fn store_launch_preparation_does_not_invent_an_xbox_identity() {
    let f=Fixture::new();execute(&f,&mut account(),None).await.unwrap();
    let prepared=crate::uwp_package::prepare_launch(f.dest().to_str().unwrap()).unwrap();
    assert_eq!(prepared["sessionContexts"],json!([]));
}


#[tokio::test]
async fn store_launch_preparation_matches_packaged_client_policy_and_title_formats() {
    for appx in [false, true] {
        for (root, sibling, expected, fails) in [
            ("\u{feff}{\r\n\"TitleId\":1652981346,\r\n\"PrimaryServiceConfigId\":\"00000000-0000-0000-0000-000062867e62\"\r\n}\r\n", None, json!({"package":"Test.App_8wekyb3d8bbwe","title":1652981346,"credential_mode":"user-only"}), false),
            ("\u{feff}invalid", None, json!(null), true),
            (r#"{"TitleId":"1ABC","ClientId":"000000001234ABcd"}"#, None, json!({"package":"Test.App_8wekyb3d8bbwe","title":6844,"client":"000000001234ABcd","credential_mode":"app-scoped"}), false),
            (r#"{"TitleId":4660}"#, Some(r#"{"TitleId":"0x1234","ClientId":"000000001234ABcd"}"#), json!({"package":"Test.App_8wekyb3d8bbwe","title":4660,"client":"000000001234ABcd","credential_mode":"app-scoped"}), false),
            (r#"{"TitleId":4660,"ClientId":"000000001234ABcd"}"#, Some(r#"{"TitleId":4660,"ClientId":"000000001234ABce"}"#), json!(null), true),
            (r#"{"TitleId":4660}"#, Some(r#"{"TitleId":4661}"#), json!(null), true),
            (r#"{"TitleId":4660,"ClientId":"0000000000000000"}"#, None, json!(null), true),
        ] {
            let f=Fixture::new();
            f.state.lock().unwrap().appx = appx;
            let mut entries=vec![("AppxManifest.xml",MANIFEST.as_bytes()),("bin/Test.exe",b"fixture" as &[u8]),("xboxservices.config",root.as_bytes())];
            if let Some(sibling)=sibling {entries.push(("bin/xboxservices.config",sibling.as_bytes()));}
            let inner=zip(&entries);f.replace_bytes(zip(&[("AppxMetadata/AppxBundleManifest.xml",BUNDLE.as_bytes()),("app.appx",&inner)]));
            execute(&f,&mut account(),None).await.unwrap();
            let prepared=crate::uwp_package::prepare_launch(f.dest().to_str().unwrap());
            if fails {assert!(prepared.is_err());} else {
                let expected = if expected["credential_mode"] == "user-only" {
                    json!([
                        {"package":"Test.App_8wekyb3d8bbwe","title":expected["title"],"client":"S-1-15-2-2059152811-1260073765-2115919958-3398636637-792671514-864992621-4216190390","credential_mode":"app-scoped"},
                        expected,
                    ])
                } else { json!([expected]) };
                assert_eq!(prepared.unwrap()["sessionContexts"], expected);
            }
        }
    }
}

#[tokio::test]
async fn package_command_preserves_store_authorization_and_identity_bound_execution() {
    use clap::Parser;
    for install_command in ["install-store-bundle", "install-store-package"] {
        let f = Fixture::new();
        let manifest = MANIFEST.replace(
            "<Applications>",
            &format!(
                "<Dependencies>{}</Dependencies><Applications>",
                dependency("Framework.A", "1.0.0.0")
            ),
        );
        f.resources_for_application(
            &resource_manifest(),
            RESOURCE,
            &manifest,
            include_bytes!("../tests/fixtures/resources/en.pri"),
        );
        f.framework(
            "Framework.A",
            "1.0.0.0",
            "x64",
            &dependency("Framework.B", "1.0.0.0"),
        );
        f.framework("Framework.B", "1.0.0.0", "neutral", "");
        let tool = f.tool();
        let destination = f.dest();
        let source = destination.to_str().unwrap();
        let args = crate::CliArgs::try_parse_from([
            "xodus-cli",
            install_command,
            "9AAAAAAAAAAA",
            source,
            "--package-tool",
            &tool,
            "--market",
            "GB",
            "--selected-content-id",
            "10000000-0000-0000-0000-000000000001",
        ])
        .unwrap();
        let mut selected = account();
        selected.inspect_pending = Some(f.dir.path().to_owned());
        let mut installer = ControlledInstaller {
            delivery: &f.delivery,
            account: &mut selected,
            result: None,
        };
        assert_eq!(
            crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await,
            Some(ExitCode::SUCCESS)
        );
        assert_eq!(installer.account.calls, 2);
        for legacy_metadata in [false, true] {
            if legacy_metadata {
                let path = destination.join(".xodus-bundle.json");
                let mut state: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                state.as_object_mut().unwrap().remove("package_format");
                fs::write(path, serde_json::to_vec(&state).unwrap()).unwrap();
            }
            let legacy = crate::uwp_package::inspect(source).unwrap();
            let receipt = crate::uwp_package::inspect_package(source).unwrap();
            assert_eq!(receipt["packageFormat"], "APPXBUNDLE");
            assert_eq!(receipt["storeReady"], true);
            assert_eq!(receipt["frameworkCount"], 2);
            assert_eq!(receipt["resourceCount"], 1);
            assert_eq!(receipt["installationId"], legacy["installationId"]);
            assert_eq!(receipt["contentId"], "10000000-0000-0000-0000-000000000001");
            assert_eq!(receipt["productId"], "9AAAAAAAAAAA");
            let prepared = crate::uwp_package::prepare_package_launch(source).unwrap();
            assert_eq!(prepared["protocol"], "package-launch-v1");
            assert_eq!(prepared["installation"], receipt);
            for command in ["inspect-package", "prepare-package-launch"] {
                let args = crate::CliArgs::try_parse_from(["xodus-cli", command, source, "--json"])
                    .unwrap();
                assert_eq!(
                    crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await,
                    Some(ExitCode::SUCCESS)
                );
            }
            let runner = f.dir.path().join("package-runner");
            fs::write(
                &runner,
                "#!/bin/sh\ntest -f \"$1\" || exit 1\nprintf ran > ../package-observed\nexit 19\n",
            )
            .unwrap();
            fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
            let args = crate::CliArgs::try_parse_from([
                "xodus-cli",
                "run-package",
                source,
                runner.to_str().unwrap(),
                "--installation-id",
                receipt["installationId"].as_str().unwrap(),
            ])
            .unwrap();
            assert_eq!(
                crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await,
                Some(ExitCode::from(19))
            );
            assert_eq!(
                fs::read(destination.join("package-observed")).unwrap(),
                b"ran"
            );
            fs::remove_file(destination.join("package-observed")).unwrap();
            let args = crate::CliArgs::try_parse_from([
                "xodus-cli",
                "run-package",
                source,
                runner.to_str().unwrap(),
                "--installation-id",
                &"0".repeat(64),
            ])
            .unwrap();
            assert_eq!(
                crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await,
                Some(ExitCode::FAILURE)
            );
            assert!(!destination.join("package-observed").exists());
        }
        // Bundle declaration evidence remains mandatory through the neutral interface.
        fs::write(destination.join("resource-bundle.xml"), b"changed").unwrap();
        let args =
            crate::CliArgs::try_parse_from(["xodus-cli", "inspect-package", source, "--json"])
                .unwrap();
        assert_eq!(
            crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await,
            Some(ExitCode::FAILURE)
        );
    }
    let f = Fixture::new();
    let tool = f.tool();
    let destination = f.dest();
    let args = crate::CliArgs::try_parse_from([
        "xodus-cli",
        "install-store-package",
        "9AAAAAAAAAAA",
        destination.to_str().unwrap(),
        "--package-tool",
        &tool,
    ])
    .unwrap();
    let mut selected = account();
    selected.deny = Some(2);
    let mut installer = ControlledInstaller {
        delivery: &f.delivery,
        account: &mut selected,
        result: None,
    };
    assert_eq!(
        crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await,
        Some(ExitCode::FAILURE)
    );
    clean(&f);
}

#[tokio::test]
async fn store_commands_install_and_launch_case_resolved_x86_vfs_in_x64_bundle() {
    use clap::Parser;
    for command in ["install-store-bundle", "install-store-package"] {
        let f = Fixture::new();
        let mut executable = vec![0; 512];
        executable[..2].copy_from_slice(b"MZ");
        executable[60..64].copy_from_slice(&64u32.to_le_bytes());
        executable[64..68].copy_from_slice(b"PE\0\0");
        executable[68..70].copy_from_slice(&0x14cu16.to_le_bytes());
        executable[84..86].copy_from_slice(&224u16.to_le_bytes());
        executable[88..90].copy_from_slice(&0x10bu16.to_le_bytes());
        let manifest = MANIFEST.replace("bin/Test.exe", "BIN/Test.EXE");
        let app = zip(&[
            ("AppxManifest.xml", manifest.as_bytes()),
            ("bin/test.exe", &executable),
            ("VFS/SystemX86/runtime.dll", b"runtime-x86"),
            ("VFS/SystemX64/runtime.dll", b"runtime-x64"),
        ]);
        f.replace_bytes(zip(&[
            ("AppxMetadata/AppxBundleManifest.xml", BUNDLE.as_bytes()),
            ("app.appx", &app),
        ]));
        let args = crate::CliArgs::try_parse_from([
            "cli",
            command,
            "9AAAAAAAAAAA",
            f.dest().to_str().unwrap(),
            "--package-tool",
            &f.tool(),
        ])
        .unwrap();
        let mut selected = account();
        let mut installer = ControlledInstaller {
            delivery: &f.delivery,
            account: &mut selected,
            result: None,
        };
        assert_eq!(
            crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await,
            Some(ExitCode::SUCCESS)
        );
        let receipt = crate::uwp_package::inspect(f.dest().to_str().unwrap()).unwrap();
        assert_eq!(receipt["architecture"], "x64");
        assert_eq!(
            crate::uwp_package::prepare_launch(f.dest().to_str().unwrap()).unwrap()["sessionContexts"],
            json!([])
        );
        let runner = f.dir.path().join("runtime");
        fs::write(
            &runner,
            r#"#!/usr/bin/env python3
import os
from pathlib import Path
import sys
assert sys.argv[1].endswith('/app/bin/test.exe')
path = Path(os.environ['WINEPATH'].split(';')[0].removeprefix('Z:').replace(chr(92), '/'))
assert path.name == 'SystemX86'
assert (path / 'runtime.dll').read_bytes() == b'runtime-x86'
Path('../observed').write_text('ran')
"#,
        )
        .unwrap();
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
        let run = crate::CliArgs::try_parse_from([
            "cli",
            "run-package",
            f.dest().to_str().unwrap(),
            runner.to_str().unwrap(),
            "--installation-id",
            receipt["installationId"].as_str().unwrap(),
        ])
        .unwrap();
        assert_eq!(
            crate::dispatch_bundle_command(run.command.as_ref().unwrap(), &mut installer).await,
            Some(ExitCode::SUCCESS)
        );
        assert_eq!(fs::read(f.dest().join("observed")).unwrap(), b"ran");
        fs::remove_file(f.dest().join("observed")).unwrap();
        fs::write(f.dest().join("app/VFS/SystemX86/injected.dll"), b"unowned").unwrap();
        assert!(crate::uwp_package::inspect(f.dest().to_str().unwrap()).is_err());
        assert_eq!(
            crate::dispatch_bundle_command(run.command.as_ref().unwrap(), &mut installer).await,
            Some(ExitCode::FAILURE)
        );
        assert!(!f.dest().join("observed").exists());
    }
}

impl Fixture {
    fn standalone_if_bundle(&self) {
        let bundle = {
            let state = self.state.lock().unwrap();
            zip::ZipArchive::new(std::io::Cursor::new(&state.bytes)).unwrap().by_name("app.appx").is_ok()
        };
        if bundle { self.standalone(); }
    }
    // Convert the same controlled Store delivery into a standalone application.
    fn standalone(&self) {
        let bytes = {
            let state = self.state.lock().unwrap();
            let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&state.bytes)).unwrap();
            let mut bytes = Vec::new();
            archive.by_name("app.appx").unwrap().read_to_end(&mut bytes).unwrap();
            bytes
        };
        self.replace_bytes(bytes);
        let mut state = self.state.lock().unwrap();
        let package = &mut state.catalog["Product"]["DisplaySkuAvailabilities"][0]["Sku"]["Properties"]["Packages"][0];
        let old = package["PackageFullName"].as_str().unwrap().to_owned();
        let full = "Test.App_1.0.0.0_x64__8wekyb3d8bbwe";
        package["PackageFullName"] = json!(full);
        package["PackageFormat"] = json!("Appx");
        package["Architectures"] = json!(["x64"]);
        package["PlatformDependencies"] = json!([{"PlatformName":"Windows.Desktop"}]);
        state.catalog["Product"]["ProductType"] = json!("Game");
        let mut fulfillment: Value = serde_json::from_str(state.edge["Payload"]["Skus"][0]["FulfillmentData"].as_str().unwrap()).unwrap();
        fulfillment.as_object_mut().unwrap().remove("WuBundleId");
        state.edge["Payload"]["Skus"][0]["FulfillmentData"] = json!(fulfillment.to_string());
        state.sync = state.sync.replace(&old, full).replace("IsAppxBundle=\"true\"", "IsAppxBundle=\"false\"");
    }
}

#[tokio::test]
async fn store_appx_command_installs_inspects_prepares_and_runs_with_framework_closure() {
    use clap::Parser;
    let f = Fixture::new();
    f.require(&dependency("Framework.A", "1.0.0.0"));
    f.framework("Framework.A", "1.0.0.0", "x64", &dependency("Framework.B", "1.0.0.0"));
    f.framework("Framework.B", "1.0.0.0", "neutral", "");
    f.standalone();
    let dest = f.dest(); let tool = f.tool(); let source = dest.to_str().unwrap();
    let args = crate::CliArgs::try_parse_from(["xodus-cli", "install-store-package", "9AAAAAAAAAAA", source,
        "--package-tool", &tool, "--selected-content-id", "10000000-0000-0000-0000-000000000001"]).unwrap();
    let mut selected = account();
    let mut installer = ControlledInstaller { delivery: &f.delivery, account: &mut selected, result: None };
    assert_eq!(crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await, Some(ExitCode::SUCCESS));
    assert_eq!(installer.account.calls, 2);
    let receipt = crate::uwp_package::inspect_package(source).unwrap();
    assert_eq!(receipt["packageFormat"], "APPX");
    assert_eq!(receipt["storeReady"], true);
    assert_eq!(receipt["frameworkCount"], 2);
    assert_eq!(receipt["packageFullName"], "Test.App_1.0.0.0_x64__8wekyb3d8bbwe");
    let prepared = crate::uwp_package::prepare_package_launch(source).unwrap();
    assert_eq!(prepared["installation"], receipt);
    assert_eq!(prepared["sessionContexts"], json!([]));
    let runner = f.dir.path().join("runner");
    fs::write(&runner, "#!/bin/sh\ntest -f \"$1\" || exit 1\ntest -n \"$WINEPATH\" || exit 2\nexit 19\n").unwrap();
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
    let args = crate::CliArgs::try_parse_from(["xodus-cli", "run-package", source, runner.to_str().unwrap(), "--installation-id", receipt["installationId"].as_str().unwrap()]).unwrap();
    assert_eq!(crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await, Some(ExitCode::from(19)));
}

#[tokio::test]
async fn store_appx_rejects_bundle_bytes_under_standalone_catalog_identity() {
    let f = Fixture::new();
    f.replace_package(MANIFEST, &BUNDLE.replace("2.0.0.0", "1.0.0.0"));
    let bundle = f.state.lock().unwrap().bytes.clone();
    f.standalone();
    f.replace_bytes(bundle);
    let mut selected = account();
    let result = install_with("9AAAAAAAAAAA", &f.dest(), None, Some(&f.tool()), &f.delivery,
        &mut selected, StoreScope { update: None, selected_sku: None, archive: None, accept_appx: true, market: "US", content_id: None,
            progress_json: false, progress_version: 1, control_stdin: false }).await;
    assert!(result.is_err());
    clean(&f);
}

#[tokio::test]
async fn store_appx_failures_never_publish_and_permit_clean_retry() {
    for mode in 0..18 {
        let f = Fixture::new();
        f.standalone();
        f.state.lock().unwrap().appx = true;
        let original = f.state.lock().unwrap().bytes.clone();
        let mut selected = account();
        match mode {
            0..=6 => {
                let manifest = match mode {
                    0 => MANIFEST.replace("Test.App", "Wrong.App"),
                    1 => MANIFEST.replace("1.0.0.0", "9.0.0.0"),
                    2 => MANIFEST.replace("x64", "neutral"),
                    3 => MANIFEST.replace(PUBLISHER, "CN=Wrong"),
                    4 => MANIFEST.replace("<Applications>", "<Properties><Framework>true</Framework></Properties><Applications>"),
                    5 => MANIFEST.replace("<Applications>", "<Dependencies><ResourcePackageDependency Name=\"External\"/></Dependencies><Applications>"),
                    _ => MANIFEST.replace("<Applications>", "<Properties><ResourcePackage>true</ResourcePackage></Properties><Applications>"),
                };
                f.replace_bytes(zip(&[("AppxManifest.xml", manifest.as_bytes()), ("bin/Test.exe", b"fixture")]));
            }
            7 => f.replace_bytes(zip(&[("AppxManifest.xml", MANIFEST.as_bytes()), ("bin/Test.exe", b"fixture"), ("resources.pri", b"unsupported PRI")])),
            8 => f.state.lock().unwrap().bytes[100] ^= 1,
            9 => { let mut state = f.state.lock().unwrap(); state.sync = state.sync.replace("PackageContentId=\"10000000-0000-0000-0000-000000000001\"", "PackageContentId=\"ffffffff-ffff-4fff-8fff-ffffffffffff\""); }
            10 => selected.deny = Some(1),
            11 => selected.deny = Some(2),
            12 => selected.change_on_final = true,
            13 => fs::write(f.tool(), "#!/bin/sh\n[ \"$#\" = 0 ]\n").unwrap(),
            14 => f.replace_bytes(zip(&[("AppxManifest.xml", MANIFEST.as_bytes()), ("bin/Test.exe", b"fixture"), ("../escape", b"unsafe")])),
            15 => { let mut state = f.state.lock().unwrap(); state.catalog["Product"]["DisplaySkuAvailabilities"][0]["Sku"]["Properties"]["Packages"][0]["IsEncrypted"] = json!(true); }
            16 => { let mut state = f.state.lock().unwrap(); state.sync = state.sync.replace("IsAppxBundle=\"false\"", "IsAppxBundle=\"true\""); }
            _ => f.replace_bytes(zip(&[("AppxManifest.xml", MANIFEST.replace("<Identity ", "<Identity ResourceId=\"unexpected\" ").as_bytes()), ("bin/Test.exe", b"fixture")])),
        }
        assert!(execute(&f, &mut selected, None).await.is_err(), "mode {mode}");
        clean(&f);
        // Restore the same delivery's original evidence for a normal fresh Retry.
        let pristine = Fixture::new(); pristine.standalone();
        let source = pristine.state.lock().unwrap();
        {
            let mut state = f.state.lock().unwrap();
            state.bytes = original;
            state.catalog = source.catalog.clone();
            state.sync = source.sync.clone();
        }
        fs::write(f.tool(), "#!/bin/sh\nexit 0\n").unwrap();
        execute(&f, &mut account(), None).await.unwrap();
        assert_eq!(crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap()["storeReady"], true);
    }
}

#[tokio::test]
async fn store_appx_neutral_embedded_resources_and_integrity_are_preserved() {
    let f = Fixture::new();
    let manifest = MANIFEST.replace("x64", "neutral").replace("<Applications>", "<Resources><Resource Language=\"en-us\"/></Resources><Applications>");
    let inner = zip(&[("AppxManifest.xml", manifest.as_bytes()), ("bin/Test.exe", b"fixture"),
        ("resources.pri", include_bytes!("../tests/fixtures/resources/en.pri"))]);
    f.replace_bytes(zip(&[("AppxMetadata/AppxBundleManifest.xml", BUNDLE.as_bytes()), ("app.appx", &inner)]));
    f.standalone();
    {
        let mut state = f.state.lock().unwrap();
        let package = &mut state.catalog["Product"]["DisplaySkuAvailabilities"][0]["Sku"]["Properties"]["Packages"][0];
        package["PackageFullName"] = json!("Test.App_1.0.0.0_neutral__8wekyb3d8bbwe");
        package["Architectures"] = json!(["neutral"]);
        state.sync = state.sync.replace("_x64__", "_neutral__");
        state.appx = true;
    }
    execute(&f, &mut account(), None).await.unwrap();
    let destination = f.dest(); let source = destination.to_str().unwrap();
    let receipt = crate::uwp_package::inspect_package(source).unwrap();
    assert_eq!(receipt["packageFormat"], "APPX");
    assert_eq!(receipt["architecture"], "neutral");
    assert_eq!(fs::read(destination.join("app/resources.pri")).unwrap(), include_bytes!("../tests/fixtures/resources/en.pri"));
    // Fresh-install attempts preserve the working destination.
    assert!(execute(&f, &mut account(), None).await.is_err());
    assert_eq!(crate::uwp_package::inspect_package(source).unwrap(), receipt);
    let metadata = destination.join(".xodus-bundle.json");
    let bytes = fs::read(&metadata).unwrap();
    for field in ["package_full_name", "sha256", "content_id"] {
        let mut state: Value = serde_json::from_slice(&bytes).unwrap();
        state["store"][field] = json!("invalid");
        fs::write(&metadata, serde_json::to_vec(&state).unwrap()).unwrap();
        assert!(crate::uwp_package::inspect_package(source).is_err());
        assert_eq!(crate::uwp_package::launch_package(source, "/must-not-run", receipt["installationId"].as_str().unwrap()), ExitCode::FAILURE);
    }
    fs::write(&metadata, bytes).unwrap();
    fs::write(destination.join("app/resources.pri"), b"changed").unwrap();
    assert!(crate::uwp_package::inspect_package(source).is_err());
    assert!(crate::uwp_package::prepare_package_launch(source).is_err());
    assert_eq!(crate::uwp_package::launch_package(source, "/must-not-run", receipt["installationId"].as_str().unwrap()), ExitCode::FAILURE);
}

#[path = "encrypted_install_tests.rs"]
mod encrypted_tests;

#[tokio::test]
async fn store_delivery_accepts_game_archives_larger_than_16_gib() {
    for standalone in [false, true] {
        let f = Fixture::new();
        if standalone { f.standalone(); }
        let size = 56_650_000_000u64;
        {
            let mut state = f.state.lock().unwrap();
            let old = state.bytes.len();
            state.sync = state.sync.replace(&format!("Size=\"{old}\""), &format!("Size=\"{size}\""));
        }
        let result = f.delivery.discover_in_market("9AAAAAAAAAAA", None, "US", None, standalone).await;
        assert!(result.is_ok(), "large Store archive refused before download: {:?}", result.as_ref().err());
        let binding = result.unwrap();
        assert_eq!(binding.provenance.size, size);
        crate::store_delivery::validate_provenance(&binding.provenance, &binding.provenance.sha256,
            "Test.App", "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US").unwrap();
        assert_eq!(f.state.lock().unwrap().payload_requests, 0);
    }
}

#[tokio::test]
async fn store_delivery_rejects_zero_and_oversize_archives_before_download() {
    for size in [0, crate::package_limits::MAX_ARCHIVE + 1, u64::MAX] {
        let f = Fixture::new();
        {
            let mut state = f.state.lock().unwrap();
            let old = state.bytes.len();
            state.sync = state.sync.replace(&format!("Size=\"{old}\""), &format!("Size=\"{size}\""));
        }
        let result = f.delivery.discover_in_market("9AAAAAAAAAAA", None, "US", None, false).await;
        assert_eq!(result.err(), Some("delivery-size-mismatch"));
        assert_eq!(f.state.lock().unwrap().payload_requests, 0);
    }
}

fn offer_newer_bundle(f: &Fixture) {
    f.replace_package(MANIFEST, &BUNDLE.replace("Version=\"2.0.0.0\"", "Version=\"3.0.0.0\""));
    let mut state = f.state.lock().unwrap();
    state.catalog["Product"]["DisplaySkuAvailabilities"][0]["Sku"]["Properties"]["Packages"][0]["PackageFullName"] = json!("Test.App_3.0.0.0_neutral_~_8wekyb3d8bbwe");
    state.sync = state.sync.replace("Test.App_2.0.0.0", "Test.App_3.0.0.0");
}
async fn execute_update(f: &Fixture, selected: &mut SyntheticAccount, expected: &str) -> crate::store_delivery::Result<()> {
    use clap::Parser;
    let destination = f.dest();
    let tool = f.tool();
    let args = crate::CliArgs::try_parse_from(["xodus-cli", "update-store-package", "9AAAAAAAAAAA",
        destination.to_str().unwrap(), "--installation-id", expected, "--package-tool", &tool]).unwrap();
    let mut installer = ControlledInstaller { delivery: &f.delivery, account: selected, result: None };
    crate::dispatch_bundle_command(args.command.as_ref().unwrap(), &mut installer).await;
    installer.result.unwrap()
}

#[tokio::test]
async fn package_update_checks_outer_versions_and_atomically_keeps_old_game_and_saves() {
    let f = Fixture::new();
    execute(&f, &mut account(), None).await.unwrap();
    let old = crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap();
    let current = crate::uwp_package::update::check_with(f.dest().to_str().unwrap(), "US", &f.delivery, &mut account()).await.unwrap();
    assert_eq!(current["installation"], old, "update checks must return the inspection receipt, including readiness fields");
    assert_eq!(current["available"], false);
    assert_eq!(current["latestVersion"], "2.0.0.0");
    offer_newer_bundle(&f);
    let latest = crate::uwp_package::update::check_with(f.dest().to_str().unwrap(), "US", &f.delivery, &mut account()).await.unwrap();
    assert_eq!(latest["available"], true);
    assert_eq!(latest["latestVersion"], "3.0.0.0");
    fs::write(f.dest().join("my-save.dat"), b"original save").unwrap();
    execute_update(&f, &mut account(), old["installationId"].as_str().unwrap()).await.unwrap();
    let new = crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap();
    assert_eq!(new["previousInstallationId"], old["installationId"]);
    assert_ne!(new["installationId"], old["installationId"]);
    assert_eq!(new["version"], old["version"], "inner version can stay unchanged");
    let backup = fs::read_dir(f.dir.path()).unwrap().map(|entry| entry.unwrap().path())
        .find(|path| path.file_name().unwrap().to_string_lossy().starts_with(".xodus-update-backup-")).unwrap();
    assert_eq!(fs::read(backup.join("previous/my-save.dat")).unwrap(), b"original save");
    assert_eq!(crate::uwp_package::inspect_package(backup.join("previous").to_str().unwrap()).unwrap(), old);
    assert_eq!(crate::uwp_package::launch(f.dest().to_str().unwrap(), "/bin/true"), ExitCode::SUCCESS);
}

#[tokio::test]
async fn package_update_refuses_stale_identity_downgrade_corruption_and_failed_authorization() {
    for mode in 0..6 {
        let f = Fixture::new();
        execute(&f, &mut account(), None).await.unwrap();
        let old = crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap();
        let expected = old["installationId"].as_str().unwrap();
        if mode != 1 { offer_newer_bundle(&f); }
        let mut selected = account();
        if mode == 2 { selected.deny = Some(2); }
        if mode == 3 { f.state.lock().unwrap().bytes[100] ^= 1; }
        if mode == 4 { selected.change_on_final = true; }
        if mode == 5 { fs::write(f.dir.path().join("verifier"), "#!/bin/sh\nexit 1\n").unwrap(); }
        let stale = "0".repeat(64);
        assert!(execute_update(&f, &mut selected, if mode == 0 { &stale } else { expected }).await.is_err(), "mode {mode}");
        assert_eq!(crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap(), old, "mode {mode}");
        assert!(!fs::read_dir(f.dir.path()).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with(".xodus-update-backup-")));
    }
}

#[tokio::test]
async fn package_update_cancellation_and_concurrent_update_keep_live_installation() {
    let f = Fixture::new();
    execute(&f, &mut account(), None).await.unwrap();
    let old = crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap();
    let expected = old["installationId"].as_str().unwrap();
    offer_newer_bundle(&f);
    let update = crate::uwp_package::update::Update::begin(&f.dest(), "9AAAAAAAAAAA", expected).unwrap();
    assert!(crate::uwp_package::update::Update::begin(&f.dest(), "9AAAAAAAAAAA", expected).is_err());
    drop(update);
    let control = Cancellation::default();
    let mut selected = account(); selected.cancel_on_final = Some(control.clone());
    let mut progress = Progress::new(false);
    let scope = StoreScope { update: Some(expected), archive: None, selected_sku: None, accept_appx: true,
        progress_json: false, progress_version: 1, control_stdin: false, market: "US", content_id: None };
    assert!(acquire_or_update("9AAAAAAAAAAA", &f.dest(), None, Some(&f.tool()), &f.delivery, &mut selected, scope, &control, &mut progress).await.is_err());
    assert_eq!(crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap(), old);
    execute_update(&f, &mut account(), expected).await.unwrap();
}

#[tokio::test]
async fn package_update_publishes_newer_standalone_appx_and_frameworks() {
    let f = Fixture::new();
    f.require(&dependency("Framework.A", "1.0.0.0"));
    f.framework("Framework.A", "1.0.0.0", "x64", "");
    f.standalone(); f.state.lock().unwrap().appx = true;
    execute(&f, &mut account(), None).await.unwrap();
    let old = crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap();
    let manifest = MANIFEST.replace("Version=\"1.0.0.0\"", "Version=\"2.0.0.0\"")
        .replace("<Applications>", &format!("<Dependencies>{}</Dependencies><Applications>", dependency("Framework.A", "1.0.0.0")));
    f.replace_bytes(zip(&[("AppxManifest.xml", manifest.as_bytes()), ("bin/Test.exe", b"new executable")]));
    {
        let mut state = f.state.lock().unwrap();
        state.catalog["Product"]["DisplaySkuAvailabilities"][0]["Sku"]["Properties"]["Packages"][0]["PackageFullName"] = json!("Test.App_2.0.0.0_x64__8wekyb3d8bbwe");
        state.sync = state.sync.replace("Test.App_1.0.0.0", "Test.App_2.0.0.0");
    }
    let checked = crate::uwp_package::update::check_with(f.dest().to_str().unwrap(), "US", &f.delivery, &mut account()).await.unwrap();
    assert_eq!(checked["installation"], old, "APPX checks must include Store readiness");
    execute_update(&f, &mut account(), old["installationId"].as_str().unwrap()).await.unwrap();
    let new = crate::uwp_package::inspect_package(f.dest().to_str().unwrap()).unwrap();
    assert_eq!(new["packageFormat"], "APPX");
    assert_eq!(new["version"], "2.0.0.0");
    assert_eq!(new["frameworkCount"], 1);
    assert_eq!(new["previousInstallationId"], old["installationId"]);
}
