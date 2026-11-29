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
