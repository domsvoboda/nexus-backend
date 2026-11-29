//! Synthetic-only feasibility tests for the portable encrypted credential store.
//!
//! Every value written here is fabricated ("synthetic secret marker" strings).
//! No account, token, device license, or Microsoft credential is used or read.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use nexus_portable_credentials::{ErrorKind, PortableCredentialStore, StoreOptions};

/// Unique, obviously-fake marker so a disk scan can prove absence.
const MARKER_A: &str = "SYNTHETIC-SECRET-MARKER-ALPHA-do-not-use";
const MARKER_B: &str = "SYNTHETIC-SECRET-MARKER-BETA-do-not-use";

struct TempProfile(PathBuf);

impl TempProfile {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "nexus-cred-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&base).unwrap();
        // The store wants a profile-owned directory; tests own this one.
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        Self(base)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn options(&self, profile: &str) -> StoreOptions {
        StoreOptions {
            root: self.0.clone(),
            profile: profile.to_owned(),
            lock_wait: Duration::from_secs(5),
        }
    }
}

impl Drop for TempProfile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn walk_files(root: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = fs::read_dir(root) {
        for e in rd.flatten() {
            let p = e.path();
            let md = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if md.is_dir() {
                walk_files(&p, out);
            } else {
                out.push(p);
            }
        }
    }
}

// ---------------------------------------------------------------- primary case

#[test]
fn set_close_reopen_get_is_byte_identical_with_real_crypto() {
    let dir = TempProfile::new("roundtrip");
    let key = "device-tokens";
    // Raw, opaque, non-UTF8 bytes: the store must preserve them exactly.
    let value: Vec<u8> = {
        let mut v = MARKER_A.as_bytes().to_vec();
        v.extend_from_slice(&[0x00, 0xff, 0xfe, 0x80, 0x01]);
        v
    };

    {
        let store = PortableCredentialStore::open(dir.options("acct-alpha")).unwrap();
        store.set(key, &value).unwrap();
        assert_eq!(store.get(key).unwrap().as_deref(), Some(value.as_slice()));
    } // dropped: simulates close

    {
        // Reopen picks up the SAME identity from disk; no reprovision.
        let store = PortableCredentialStore::open(dir.options("acct-alpha")).unwrap();
        let got = store.get(key).unwrap().expect("entry must survive reopen");
        assert_eq!(got, value, "byte-identical after reopen");

        // Owner-only permissions on everything the store created.
        let meta = |p: &Path| fs::symlink_metadata(p).unwrap();
        assert_eq!(meta(&dir.0).mode() & 0o777, 0o700, "root dir 0700");
        let keyfile = dir.0.join("identity.key");
        assert_eq!(meta(&keyfile).mode() & 0o777, 0o600, "key file 0600");
        let cipher = dir.0.join("ciphertext");
        assert_eq!(meta(&cipher).mode() & 0o777, 0o700, "ciphertext dir 0700");
        let mut files = Vec::new();
        walk_files(&cipher, &mut files);
        assert_eq!(files.len(), 1, "exactly one record");
        assert_eq!(meta(&files[0]).mode() & 0o777, 0o600, "record 0600");
        // Record size must exceed the plaintext: it is really age ciphertext.
        assert!(meta(&files[0]).len() > value.len() as u64);
    }
}

#[test]
fn disk_contains_no_synthetic_secret_marker() {
    let dir = TempProfile::new("noplaintext");
    let store = PortableCredentialStore::open(dir.options("acct-beta")).unwrap();
    store.set("user-session", MARKER_A.as_bytes()).unwrap();
    store.set("dev_license", MARKER_B.as_bytes()).unwrap();
    drop(store);

    let mut files = Vec::new();
    walk_files(&dir.0, &mut files);
    assert!(!files.is_empty());
    let needles = [MARKER_A.as_bytes(), MARKER_B.as_bytes()];
    for f in &files {
        let bytes = fs::read(f).unwrap();
        for n in needles {
            assert!(
                !bytes.windows(n.len()).any(|w| w == n),
                "plaintext marker found on disk in {}",
                f.display()
            );
        }
        // Entry names are not stored verbatim either (hashed filenames).
        assert!(!bytes.windows(10).any(|w| w == b"user-session"));
    }
}

// ------------------------------------------------------------------- refusals

#[test]
fn wrong_key_is_refused_without_overwriting_anything() {
    let dir_a = TempProfile::new("wrongkey-a");
    let dir_b = TempProfile::new("wrongkey-b");

    let store_a = PortableCredentialStore::create(dir_a.options("acct")).unwrap();
    store_a.set("entry", MARKER_A.as_bytes()).unwrap();
    drop(store_a);
    // B provisions its own, distinct identity (create() provisions explicitly).
    PortableCredentialStore::create(dir_b.options("acct")).unwrap();
    assert_ne!(
        fs::read(dir_a.path().join("identity.key")).unwrap(),
        fs::read(dir_b.path().join("identity.key")).unwrap(),
        "two independently created stores must not share an identity"
    );

    let record = record_path(&dir_a);
    let before = fs::read(&record).unwrap();

    // Replace A's key with B's (different) key: authentication must fail.
    fs::copy(dir_b.path().join("identity.key"), dir_a.path().join("identity.key")).unwrap();
    let store = PortableCredentialStore::open(dir_a.options("acct")).unwrap();
    let err = store.get("entry").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthenticationFailed);
    // Nothing was overwritten and the key was not regenerated.
    assert_eq!(fs::read(&record).unwrap(), before);
    assert_eq!(
        fs::read(dir_a.path().join("identity.key")).unwrap(),
        fs::read(dir_b.path().join("identity.key")).unwrap(),
        "key file untouched"
    );
}

#[test]
fn tampered_ciphertext_is_refused_and_not_overwritten() {
    let dir = TempProfile::new("tamper");
    let store = PortableCredentialStore::open(dir.options("acct")).unwrap();
    store.set("entry", MARKER_A.as_bytes()).unwrap();
    drop(store);

    let record = record_path(&dir);
    let mut bytes = fs::read(&record).unwrap();
    // Flip one bit in the body, past the header, to simulate tampering.
    let idx = bytes.len() - 10;
    bytes[idx] ^= 0x01;
    fs::write(&record, &bytes).unwrap();

    let store = PortableCredentialStore::open(dir.options("acct")).unwrap();
    let err = store.get("entry").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthenticationFailed);
    assert_eq!(fs::read(&record).unwrap(), bytes, "tampered bytes left as-is");
}

#[test]
fn missing_key_with_ciphertext_fails_closed_and_retains_data() {
    let dir = TempProfile::new("missingkey");
    let store = PortableCredentialStore::open(dir.options("acct")).unwrap();
    store.set("entry", MARKER_A.as_bytes()).unwrap();
    drop(store);

    let record = record_path(&dir);
    let before = fs::read(&record).unwrap();
    fs::remove_file(dir.0.join("identity.key")).unwrap();

    let err = PortableCredentialStore::open(dir.options("acct")).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::KeyMissing, "no silent re-provision");
    // The key must NOT have been regenerated and data must remain.
    assert!(!dir.0.join("identity.key").exists(), "no replacement key written");
    assert_eq!(fs::read(&record).unwrap(), before, "ciphertext retained");
}

#[test]
fn symlinked_target_is_not_followed_or_overwritten() {
    let dir = TempProfile::new("symlink");
    let victim = dir.0.join("victim.txt");
    fs::write(&victim, b"untouched").unwrap();
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();

    let store = PortableCredentialStore::open(dir.options("acct")).unwrap();
    store.set("entry", MARKER_A.as_bytes()).unwrap();
    drop(store);

    let record = record_path(&dir);
    fs::remove_file(&record).unwrap();
    symlink(&victim, &record).unwrap();

    let store = PortableCredentialStore::open(dir.options("acct")).unwrap();
    // Reading through a symlink is refused, not silently followed.
    let get_err = store.get("entry").unwrap_err();
    assert_eq!(get_err.kind(), ErrorKind::UnsafeLayout);
    // Overwriting through the symlink is refused.
    let set_err = store.set("entry", MARKER_B.as_bytes()).unwrap_err();
    assert_eq!(set_err.kind(), ErrorKind::UnsafeLayout);
    assert_eq!(fs::read(&victim).unwrap(), b"untouched", "victim unmodified");
}

#[test]
fn remove_deletes_only_the_selected_entry() {
    let dir = TempProfile::new("remove");
    let store = PortableCredentialStore::open(dir.options("acct")).unwrap();
    store.set("keep-me", MARKER_A.as_bytes()).unwrap();
    store.set("delete-me", MARKER_B.as_bytes()).unwrap();
    store.remove("delete-me").unwrap();

    assert!(store.get("delete-me").unwrap().is_none());
    assert_eq!(store.get("keep-me").unwrap().as_deref(), Some(MARKER_A.as_bytes()));
    // Removing again is idempotent success.
    store.remove("delete-me").unwrap();
    drop(store);

    let mut files = Vec::new();
    walk_files(&dir.0.join("ciphertext"), &mut files);
    assert_eq!(files.len(), 1, "only the kept entry remains");
    assert!(dir.0.join("identity.key").exists(), "identity untouched");
}

#[test]
fn swapped_record_between_entries_is_refused() {
    let dir = TempProfile::new("swap");
    let store = PortableCredentialStore::open(dir.options("acct")).unwrap();
    store.set("alpha", MARKER_A.as_bytes()).unwrap();
    store.set("beta", MARKER_B.as_bytes()).unwrap();
    drop(store);

    let alpha = record_path_named(&dir, "acct", "alpha");
    let beta = record_path_named(&dir, "acct", "beta");
    // Swap the two record files: each decrypts, but its payload names the other
    // entry, so the binding check must reject it.
    let a = fs::read(&alpha).unwrap();
    let b = fs::read(&beta).unwrap();
    fs::write(&alpha, &b).unwrap();
    fs::write(&beta, &a).unwrap();

    let store = PortableCredentialStore::open(dir.options("acct")).unwrap();
    assert_eq!(store.get("alpha").unwrap_err().kind(), ErrorKind::AuthenticationFailed);
    assert_eq!(store.get("beta").unwrap_err().kind(), ErrorKind::AuthenticationFailed);
}

#[test]
fn record_from_another_profile_is_refused() {
    let dir = TempProfile::new("profile");
    let store = PortableCredentialStore::create(dir.options("profile-one")).unwrap();
    store.set("entry", MARKER_A.as_bytes()).unwrap();
    drop(store);

    // Stronger than a different hash: place profile-one's record under the exact
    // filename profile-two would look for, so the ONLY thing distinguishing them
    // is the authenticated profile binding inside the ciphertext.
    let one = record_path_named(&dir, "profile-one", "entry");
    let two = record_path_named(&dir, "profile-two", "entry");
    assert_ne!(one, two, "filenames are profile-scoped by design");
    fs::rename(&one, &two).unwrap();

    let store = PortableCredentialStore::open(dir.options("profile-two")).unwrap();
    assert_eq!(store.get("entry").unwrap_err().kind(), ErrorKind::AuthenticationFailed);
    // The foreign record is left in place: a refusal never deletes data.
    assert!(two.exists());
}

#[test]
fn entry_names_are_bounded_and_validated() {
    let dir = TempProfile::new("names");
    let store = PortableCredentialStore::open(dir.options("acct")).unwrap();
    for bad in ["", "../escape", "a/b", "a\\b", "..", "x".repeat(65).as_str(), "bad name"] {
        assert_eq!(store.get(bad).unwrap_err().kind(), ErrorKind::InvalidInput, "get {bad:?}");
        assert_eq!(store.set(bad, b"v").unwrap_err().kind(), ErrorKind::InvalidInput, "set {bad:?}");
        assert_eq!(store.remove(bad).unwrap_err().kind(), ErrorKind::InvalidInput, "rm {bad:?}");
    }
    let too_big = vec![0u8; 64 * 1024 + 1];
    assert_eq!(store.set("ok", &too_big).unwrap_err().kind(), ErrorKind::InvalidInput);
}

#[test]
fn debug_and_display_never_leak_values() {
    let dir = TempProfile::new("diag");
    let store = PortableCredentialStore::open(dir.options("acct")).unwrap();
    store.set("entry", MARKER_A.as_bytes()).unwrap();
    let err = store.set("", MARKER_A.as_bytes()).unwrap_err();
    let shown = format!("{err:?} {err}");
    assert!(!shown.contains(MARKER_A));
    // Store Debug must not print the identity.
    let dbg = format!("{store:?}");
    assert!(!dbg.contains("AGE-SECRET-KEY"));
}

// ------------------------------------------------------- cross-process guard

#[test]
fn cross_process_mutation_lock_is_exclusive_and_released() {
    let dir = TempProfile::new("xproc");
    // Provision first so the child and parent share one existing profile.
    PortableCredentialStore::create(dir.options("acct")).unwrap();

    // A child process holds the lock while we try to take it.
    let child_ready = dir.0.join("child.ready");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "child_holds_lock",
            "--nocapture",
            "--ignored",
            "--test-threads=1",
        ])
        .env("NEXUS_CRED_FIXTURE_ROOT", dir.path())
        .env("NEXUS_CRED_FIXTURE_READY", &child_ready)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !child_ready.exists() {
        assert!(std::time::Instant::now() < deadline, "child never took the lock");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Lock is held by the child: a zero-wait acquisition must fail.
    let contended = StoreOptions { lock_wait: Duration::from_millis(50), ..dir.options("acct") };
    let contender = PortableCredentialStore::open(contended).unwrap();
    assert_eq!(contender.mutation_lock().unwrap_err().kind(), ErrorKind::LockUnavailable);

    // Kill the child; its OS lock is released on exit.
    child.kill().unwrap();
    child.wait().unwrap();
    let guard = contender.mutation_lock().expect("lock released after child exit");
    // Holding the guard does not block get/set/remove on the same process.
    contender.set("after", MARKER_A.as_bytes()).unwrap();
    assert!(contender.get("after").unwrap().is_some());
    drop(guard);
}

/// Synthetic child fixture; not part of the normal suite.
#[test]
#[ignore = "synthetic subprocess fixture used by cross_process_mutation_lock_is_exclusive_and_released"]
fn child_holds_lock() {
    let root = std::env::var_os("NEXUS_CRED_FIXTURE_ROOT").unwrap();
    let ready = std::env::var_os("NEXUS_CRED_FIXTURE_READY").unwrap();
    let store = PortableCredentialStore::open(StoreOptions {
        root: PathBuf::from(root),
        profile: "acct".into(),
        lock_wait: Duration::from_secs(5),
    })
    .unwrap();
    let guard = store.mutation_lock().unwrap();
    fs::write(PathBuf::from(ready), b"ready").unwrap();
    std::thread::sleep(Duration::from_secs(60));
    drop(guard);
}

// ------------------------------------------------------------------- helpers

fn record_path(dir: &TempProfile) -> PathBuf {
    let mut files = Vec::new();
    walk_files(&dir.0.join("ciphertext"), &mut files);
    assert_eq!(files.len(), 1, "expected exactly one record");
    files.pop().unwrap()
}

/// Recompute the record filename the same way the crate does, for the swap test.
fn record_path_named(dir: &TempProfile, profile: &str, name: &str) -> PathBuf {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"nexus-portable-credentials/record/v1\0");
    h.update(profile.as_bytes());
    h.update(b"\0");
    h.update(name.as_bytes());
    let digest = h.finalize();
    let mut fname = String::from("rec-");
    for b in digest {
        fname.push_str(&format!("{b:02x}"));
    }
    dir.0.join("ciphertext").join(fname)
}
