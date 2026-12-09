//! Observing an existing portable account is not permission to convert its records.
use std::{collections::BTreeMap, fs, path::{Path, PathBuf}, process::{Command, Output}};
use serde_json::{Value, json};
use xodus::tokens::store::TokenBackend;
use xodus_portable_provider::{PortableBackend, ProviderSelection, compose::profile_root};

const PROFILE: &str = "observation";
const USER: &str = "fixture@example.invalid";
const V2: &str = "user-accounts-v2";

fn cli(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
        .env_clear().env("HOME", home).env("XDG_STATE_HOME", home.join("state"))
        .args(["--credential-store", "portable", "--profile", PROFILE]).args(args).output().unwrap()
}
fn query(home: &Path, args: &[&str]) -> Value {
    let out = cli(home, args);
    assert!(out.status.success(), "local account query failed");
    serde_json::from_slice(&out.stdout).unwrap()
}
fn store(home: &Path) -> (PortableBackend, PathBuf) {
    let selection = ProviderSelection::parse(Some("portable"), Some(PROFILE)).unwrap().unwrap();
    let root = profile_root(&home.join("state/xodus"), PROFILE).unwrap();
    (PortableBackend::create(&selection, root.clone()).unwrap(), root)
}
// Keep only the already-encrypted fixture files in memory. Never print their bytes.
fn ciphertext(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fs::read_dir(root.join("ciphertext")).unwrap().map(|entry| {
        let path = entry.unwrap().path(); (path.clone(), fs::read(path).unwrap())
    }).collect()
}

#[test]
fn reading_account_and_saved_status_does_not_upgrade_the_encrypted_session() {
    let home = tempfile::tempdir().unwrap();
    let (backend, root) = store(home.path());
    backend.set("user-session", &serde_json::to_vec(&json!({"user":{"username":USER,"puid":"fixture"},"tokens":{"http://Passport.NET/STS":"fixture"}})).unwrap()).unwrap();
    let before = ciphertext(&root);
    assert_eq!(before.len(), 1);
    for cmd in [["account","--json"], ["saved-accounts","--json"], ["account","--json"]] {
        let state = query(home.path(), &cmd);
        if cmd[0] == "account" {
            assert_eq!(state, json!({"stored":true,"username":USER,"player":null}));
        } else { assert_eq!(state, json!({"enabled":false,"accounts":[],"active":USER})); }
        assert!(backend.get(V2).unwrap().is_none(), "An observation created an account record");
        assert!(ciphertext(&root) == before, "An observation changed a durable encrypted record");
    }
    assert_eq!(query(home.path(), &["saved-accounts","--enable","--json"])["enabled"], true);
    assert!(backend.get(V2).unwrap().is_some(), "An explicit account change must still be persisted");
    assert_eq!(query(home.path(), &["account","--json"])["username"], USER);
}

#[test]
fn saved_players_cli_switches_only_xbox_and_rejects_stale_requests() {
    use std::{collections::HashMap, sync::Arc};
    use xodus::{models::{secrets::{LegacyToken, Token, User}, soap::Timestamp}, tokens::{backend::MemoryBackend, PASSPORT_STS, TokenManager}};
    let home = tempfile::tempdir().unwrap();
    let (backend, root) = store(home.path());
    let manager = TokenManager::new(Arc::new(backend), Arc::new(MemoryBackend::default()));
    let identity=|name:&str| User {username:name.into(),puid:format!("fixture-{name}")};
    let tokens=|name:&str| HashMap::from([(PASSPORT_STS.into(),Token::Legacy(LegacyToken{
        key_name:None,token:format!("fixture-ticket-{name}"),binary_secret:None,tpm_key:None,
        lifetime:Timestamp{id:None,created:"2000-01-01T00:00:00Z".into(),expires:"2099-01-01T00:00:00Z".into()},
    }))]);
    manager.save_user_session(identity(USER),tokens("store")).unwrap();
    let read = || query(home.path(), &["saved-players","--json"]);
    let before = ciphertext(&root);
    let status = read();
    assert_eq!(status["players"]["enabled"],false);
    assert_eq!(ciphertext(&root),before);
    let scope=|view:&Value| format!("--scope={}",view["players"]["scope"].as_str().unwrap());
    let enabled=query(home.path(), &["saved-players","--json","--enable",&scope(&status)]);
    assert_eq!(enabled["players"]["enabled"],true);
    for player in ["one@example.invalid","two@example.invalid"] {
        manager.save_player_session(identity(player),tokens(player)).unwrap();
    }
    let ready=read();
    let before=ciphertext(&root);
    let use_first="--use=one@example.invalid";
    assert!(!cli(home.path(), &["saved-players","--json",use_first,&scope(&enabled)]).status.success());
    assert_eq!(ciphertext(&root),before);
    let switched=query(home.path(), &["saved-players","--json",use_first,&scope(&ready)]);
    assert_eq!(switched["players"]["active"],"one@example.invalid");
    assert_eq!(switched["players"]["store"],USER);
    assert!(!switched.to_string().contains("fixture-ticket"));
    let forgotten=query(home.path(), &["saved-players","--json","--forget=two@example.invalid",&scope(&switched)]);
    assert_eq!(forgotten["players"]["accounts"],json!(["one@example.invalid"]));
    assert_eq!(query(home.path(), &["account","--json"]), json!({"stored":true,"username":USER,"player":{"username":"one@example.invalid"}}));
}

#[test]
fn rejected_reauthentication_does_not_migrate_legacy_ciphertext() {
    let home = tempfile::tempdir().unwrap();
    let (backend, root) = store(home.path());
    backend.set("user-session", &serde_json::to_vec(&json!({"user":{"username":USER,"puid":"fixture"},"tokens":{"http://Passport.NET/STS":"fixture"}})).unwrap()).unwrap();
    let before = ciphertext(&root);
    assert_eq!(before.len(), 1);
    for args in [&["login", "--reauth"][..], &["login", "--reauth", "--player"][..]] {
        let result = cli(home.path(), args);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("NEXUS_CREDENTIAL_ERROR_V1 session-changed"));
        assert!(backend.get(V2).unwrap().is_none());
        assert!(ciphertext(&root) == before, "Rejected reauthentication changed encrypted records");
    }
}

#[test]
fn observing_fresh_or_damaged_store_never_creates_or_repairs_it() {
    let home = tempfile::tempdir().unwrap();
    assert_eq!(query(home.path(), &["account", "--json"])["stored"], false);
    assert!(!home.path().join("state").exists());
    for missing in ["store.lock", "profile.marker", "identity.key", "ciphertext"] {
        let slot = tempfile::tempdir().unwrap();
        let (_, root) = store(slot.path());
        assert_eq!(query(slot.path(), &["account", "--json"])["stored"], false);
        let path = root.join(missing);
        if missing == "ciphertext" { fs::remove_dir(&path).unwrap(); } else { fs::remove_file(&path).unwrap(); }
        let out = cli(slot.path(), &["account", "--json"]);
        assert!(!out.status.success() && out.stdout.is_empty() && !path.exists());
    }
}

#[test]
fn observer_shares_the_existing_writers_lock() {
    let home = tempfile::tempdir().unwrap();
    let (backend, _) = store(home.path());
    let guard = backend.mutation_lock().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
        .env_clear().env("HOME", home.path()).env("XDG_STATE_HOME", home.path().join("state"))
        .args(["--credential-store", "portable", "--profile", PROFILE, "account", "--json"])
        .stdout(std::process::Stdio::piped()).spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(150));
    assert!(child.try_wait().unwrap().is_none());
    backend.set("user-DA", &serde_json::to_vec(&json!({"username":USER,"puid":"fixture"})).unwrap()).unwrap();
    drop(guard);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert_eq!(serde_json::from_slice::<Value>(&out.stdout).unwrap()["username"], USER);
}

#[test]
fn observation_refuses_invalid_legacy_identity_and_never_falls_back_from_corrupt_v2() {
    let home = tempfile::tempdir().unwrap();
    let (backend, root) = store(home.path());
    backend.set("user-DA", br#"{"username":"","puid":"fixture"}"#).unwrap();
    for corrupt_v2 in [false, true] {
        if corrupt_v2 {
            backend.set("user-DA", br#"{"username":"valid","puid":"fixture"}"#).unwrap();
            backend.set(V2, b"invalid").unwrap();
        }
        let before = ciphertext(&root);
        let result = cli(home.path(), &["account","--json"]);
        assert!(!result.status.success() && result.stdout.is_empty());
        assert!(ciphertext(&root) == before, "Invalid data must not be rewritten");
    }
}

#[test]
fn read_only_library_refuses_missing_or_legacy_profile_without_writes() {
    let args = ["library", "--json", "--market", "CZ", "--read-only"];
    let home = tempfile::tempdir().unwrap();
    let out = cli(home.path(), &args);
    assert!(!out.status.success() && out.stdout.is_empty());
    assert!(!home.path().join("state").exists());

    let (backend, root) = store(home.path());
    backend.set("user-session", &serde_json::to_vec(&json!({"user":{"username":USER,"puid":"fixture"},"tokens":{"http://Passport.NET/STS":"fixture"}})).unwrap()).unwrap();
    let before = ciphertext(&root);
    let out = cli(home.path(), &args);
    assert!(!out.status.success() && out.stdout.is_empty());
    assert!(backend.get(V2).unwrap().is_none());
    assert!(ciphertext(&root) == before);
}

#[test]
fn read_only_library_missing_device_has_typed_fallback_and_never_writes() {
    use std::{collections::HashMap, sync::Arc};
    use xodus::{models::{secrets::{LegacyToken, Token, User}, soap::Timestamp},
        tokens::{backend::MemoryBackend, PASSPORT_STS, TokenManager}};
    let home = tempfile::tempdir().unwrap();
    let (backend, root) = store(home.path());
    let manager = TokenManager::new(Arc::new(backend), Arc::new(MemoryBackend::default()));
    let now = chrono::Utc::now();
    let token = |created: i64, expires: i64| Token::Legacy(LegacyToken {
        key_name: None, token: "only-a-fixture".into(), binary_secret: None, tpm_key: None,
        lifetime: Timestamp { id: None, created: (now + chrono::Duration::minutes(created)).to_rfc3339(),
            expires: (now + chrono::Duration::minutes(expires)).to_rfc3339() },
    });
    manager.save_user_session(User { username: USER.into(), puid: "fixture".into() },
        HashMap::from([(PASSPORT_STS.into(), token(-30, 30))])).unwrap();
    let active_operation = fs::File::open(home.path()).unwrap();
    active_operation.try_lock().unwrap();
    let args = ["library", "--json", "--market", "CZ", "--read-only"];
    let selection = ProviderSelection::parse(Some("portable"), Some(PROFILE)).unwrap().unwrap();
    let (snapshot, _) = PortableBackend::observe_store_session(&selection, root.clone()).unwrap();
    let canary = home.path().join("game-manifest-canary");
    fs::write(&canary, b"1.2.3.4").unwrap();
    let version = ["game-version", "--json", "--product", "AAA000000001", "--installed-version", "1.2.3.4"];
    for expired in [false, true] {
        if expired { manager.save_device_token(PASSPORT_STS.into(), token(-60, -30)).unwrap(); }
        let before = ciphertext(&root);
        assert_eq!(query(home.path(), &args), json!({"schema":1,"state":"needs-profile-lease","storeBinding":snapshot.cache_binding()}));
        assert_eq!(query(home.path(), &version), json!({"schema":1,"state":"session-unavailable"}));
        assert!(ciphertext(&root) == before);
        assert_eq!(fs::read(&canary).unwrap(), b"1.2.3.4");
    }
    let binding = ["library", "--json", "--read-only", "--binding-only"];
    assert_eq!(query(home.path(), &binding), json!({"schema":1,"storeBinding":snapshot.cache_binding()}));
    manager.save_user_session(User { username: USER.into(), puid: "fixture".into() },
        HashMap::from([(PASSPORT_STS.into(), token(-30, 30))])).unwrap();
    assert_ne!(query(home.path(), &binding)["storeBinding"], snapshot.cache_binding());
    assert!(matches!(PortableBackend::validate_observed_store_session(&selection, root, &snapshot),
        Err(xodus::tokens::store::TokenStoreError::SessionChanged)));
}

/// Cross-repository smoke: the Core binary must be built with a local bundle
/// lock pinning the backend from this test build. The fixture runs without a
/// network and deliberately omits the device token/registration.
#[test]
#[ignore = "requires an isolated native launcher build with the candidate backend pinned"]
fn pinned_core_serves_other_requests_while_store_reads_wait_for_local_observation() {
    use std::{collections::HashMap, io::{Read, Write}, os::unix::fs::DirBuilderExt, process::Stdio,
        sync::{Arc, mpsc}, thread, time::Duration};
    use xodus::{models::{secrets::{LegacyToken, Token, User}, soap::Timestamp},
        tokens::{backend::MemoryBackend, PASSPORT_STS, TokenManager}};
    let exe = PathBuf::from(std::env::var_os("NEXUS_CONCURRENCY_FIXTURE_CORE").expect("pinned Core fixture"));
    let profiles = PathBuf::from(std::env::var_os("NEXUS_CONCURRENCY_FIXTURE_PROFILES").expect("isolated bind-mounted profiles directory"));
    let slot = tempfile::Builder::new().prefix("candidate-parallel-").tempdir_in(profiles).unwrap();
    let profile = slot.path().join("service");
    fs::DirBuilder::new().mode(0o700).create(&profile).unwrap();
    let old_state = br#"{"settings":{"market":"CZ","firstRunCompleted":true,"interfaceLanguage":"en"}}"#;
    fs::write(profile.join("launcher-state.json"), old_state).unwrap();
    let selection = ProviderSelection::parse(Some("portable"), Some("native-test-profile")).unwrap().unwrap();
    let root = profile_root(&profile.join("portable-sdk/sdk/state/xodus"), &selection.profile).unwrap();
    let storage = Arc::new(PortableBackend::create(&selection, root.clone()).unwrap());
    let manager = TokenManager::new(storage.clone(), Arc::new(MemoryBackend::default()));
    let now = chrono::Utc::now();
    manager.save_user_session(User { username: USER.into(), puid:"fixture".into() }, HashMap::from([(PASSPORT_STS.into(), Token::Legacy(LegacyToken {
        key_name:None, token:"isolated-fixture".into(), binary_secret:None, tpm_key:None,
        lifetime:Timestamp { id:None, created:(now-chrono::Duration::minutes(1)).to_rfc3339(), expires:(now+chrono::Duration::minutes(10)).to_rfc3339() },
    }))])).unwrap();
    let before = ciphertext(&root);
    let held = fs::File::open(&profile).unwrap();
    held.try_lock().unwrap();

    struct KillOnFailure(std::process::Child);
    impl Drop for KillOnFailure {
        fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); }
    }
    let home = slot.path().join("home");
    fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
    let mut child = KillOnFailure(Command::new(exe).env_clear().env("HOME",&home).env("XDG_DATA_HOME",home.join("data"))
        .env("XDG_CONFIG_HOME",home.join("config")).env("XDG_STATE_HOME",home.join("state"))
        .arg("--rust-core").arg(&profile).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap());
    let mut input = child.0.stdin.take().unwrap();
    let mut output = child.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel::<Value>();
    let reader = thread::spawn(move || {
        let mut len = [0; 4];
        while output.read_exact(&mut len).is_ok() {
            let len = u32::from_be_bytes(len) as usize;
            assert!(len <= 1024 * 1024);
            let mut raw = vec![0; len];
            output.read_exact(&mut raw).unwrap();
            if tx.send(serde_json::from_slice(&raw).unwrap()).is_err() { break; }
        }
    });
    let mut request = |id, method, args| {
        let bytes = serde_json::to_vec(&json!({"v":1,"kind":"request","window":"main","id":id,"method":method,"args":args})).unwrap();
        input.write_all(&(bytes.len() as u32).to_be_bytes()).unwrap();
        input.write_all(&bytes).unwrap();
    };
    let next = || rx.recv_timeout(Duration::from_secs(8)).expect("Core response deadline");
    let response = || loop { let frame = next(); if frame["kind"] == "response" { break frame; } };
    assert_eq!(next()["kind"], "ready");
    request("account", "account-refresh", json!([]));
    assert_eq!(response()["ok"], true);

    // Both cold reads wait in the real account observer while the exclusive
    // operation lease is also held. The Core must still process unrelated work.
    let guard = storage.mutation_lock().unwrap();
    request("library", "account-library", json!(["all",null,true,null]));
    request("store", "store-access", json!([["AAA000000001"]]));
    request("snapshot", "get-snapshot", json!([]));
    assert_eq!(response()["id"], "snapshot");
    request("language", "update-settings", json!([{"interfaceLanguage":"de"}]));
    let saved = response();
    assert_eq!(saved["id"], "language");
    assert_eq!(saved["result"]["interfaceLanguage"], "de");
    drop(guard);
    let mut ids = Vec::new();
    for _ in 0..2 {
        let denied = response();
        assert_eq!(denied["error"]["code"], "LIBRARY_PROFILE_BUSY");
        ids.push(denied["id"].as_str().unwrap().to_owned());
    }
    ids.sort();
    assert_eq!(ids, ["library", "store"]);
    assert_eq!(fs::read(profile.join("launcher-state.json")).unwrap(), old_state);
    assert!(ciphertext(&root) == before);
    assert!(fs::File::open(&profile).unwrap().try_lock().is_err());
    request("shutdown", "shutdown", json!([]));
    assert_eq!(response()["id"], "shutdown");
    assert!(child.0.wait().unwrap().success());
    reader.join().unwrap();
}
