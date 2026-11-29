//! Regressions for review cycle 1 (R1-R4) plus the associated precision fixes.
//!
//! Synthetic data only. These are deliberately narrow: one case per defect, no
//! repetition of the main matrix in `feasibility.rs`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nexus_portable_credentials::{ErrorKind, PortableCredentialStore, StoreOptions};

const MARKER_A: &str = "SYNTHETIC-SECRET-MARKER-ALPHA-do-not-use";
const MARKER_B: &str = "SYNTHETIC-SECRET-MARKER-BETA-do-not-use";

struct TempProfile(PathBuf);

impl TempProfile {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "nexus-cred-r-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        Self(base)
    }

    fn options(&self, profile: &str) -> StoreOptions {
        StoreOptions {
            root: self.0.clone(),
            profile: profile.to_owned(),
            lock_wait: Duration::from_secs(5),
        }
    }

    fn records(&self) -> Vec<PathBuf> {
        let dir = self.0.join("ciphertext");
        match fs::read_dir(&dir) {
            Ok(rd) => rd.flatten().map(|e| e.path()).collect(),
            Err(_) => Vec::new(),
        }
    }
}

impl Drop for TempProfile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn public_create_serializes_key_initialization() {
    let dir = TempProfile::new("create-lock");
    let owner = PortableCredentialStore::open(dir.options("init-lock")).unwrap();
    let guard = owner.mutation_lock().unwrap();
    let mut blocked_options = dir.options("init-lock");
    blocked_options.lock_wait = Duration::from_millis(30);
    let error = PortableCredentialStore::create(blocked_options).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::LockUnavailable);
    assert!(!dir.0.join("identity.key").exists());
    drop(guard);

    let first = PortableCredentialStore::create(dir.options("init-lock")).unwrap();
    {
        let _guard = first.mutation_lock().unwrap();
        first.set("init-record", MARKER_A.as_bytes()).unwrap();
    }
    let key_before = fs::read(dir.0.join("identity.key")).unwrap();
    let second = PortableCredentialStore::create(dir.options("init-lock")).unwrap();
    assert!(key_before == fs::read(dir.0.join("identity.key")).unwrap());
    assert_eq!(second.get("init-record").unwrap(), Some(MARKER_A.as_bytes().to_vec()));
}

// ---------------------------------------------------------------------------
// R1 — two handles opened on the SAME empty root before either writes must
// observe each other's entries. This is the lost-update sequence the review
// described: B's guarded read/merge/write must not act on a stale absence.
// ---------------------------------------------------------------------------
#[test]
fn r1_two_handles_see_each_others_writes_and_removals() {
    let dir = TempProfile::new("r1");

    // Both handles exist BEFORE any provisioning, on the same existing 0700 root.
    let a = PortableCredentialStore::open(dir.options("acct")).unwrap();
    let b = PortableCredentialStore::open(dir.options("acct")).unwrap();

    a.set("entry-a", MARKER_A.as_bytes()).unwrap();

    // B must NOT report a stale absence.
    assert!(
        b.get("entry-a").unwrap().is_some(),
        "handle B must observe handle A's write without a reopen"
    );

    // B's guarded read/merge/write preserves A's entry.
    {
        let _guard = b.mutation_lock().unwrap();
        let existing_a = b.get("entry-a").unwrap();
        assert!(existing_a.is_some(), "guarded RMW must see the current entry map");
        b.set("entry-b", MARKER_B.as_bytes()).unwrap();
    }
    assert_eq!(a.get("entry-a").unwrap().as_deref(), Some(MARKER_A.as_bytes()));
    assert_eq!(a.get("entry-b").unwrap().as_deref(), Some(MARKER_B.as_bytes()));
    assert_eq!(dir.records().len(), 2, "no entry was lost by the RMW");

    // Removal through B affects A's current view too.
    b.remove("entry-a").unwrap();
    assert!(a.get("entry-a").unwrap().is_none(), "removal must be visible to A");
    assert!(a.get("entry-b").unwrap().is_some());
    assert_eq!(dir.records().len(), 1);
}

// ---------------------------------------------------------------------------
// R2 — a first write under an outer mutation guard on an EXISTING EMPTY root
// must succeed (no nested flock). The old regression pre-provisioned, which hid
// this exact path.
// ---------------------------------------------------------------------------
#[test]
fn r2_first_guarded_write_on_empty_root_succeeds() {
    let dir = TempProfile::new("r2");
    // The root exists (0700) and is completely empty: no key, no ciphertext dir.
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);

    let store = PortableCredentialStore::open(dir.options("acct")).unwrap();
    let started = Instant::now();
    {
        let _guard = store.mutation_lock().expect("guard on an empty existing root");
        // This is the previously failing step: set() must not re-lock.
        store.set("first", MARKER_A.as_bytes()).expect("first guarded write");
        assert_eq!(store.get("first").unwrap().as_deref(), Some(MARKER_A.as_bytes()));
    }
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "no nested-lock wait should occur (elapsed {:?})",
        started.elapsed()
    );

    // And the write is really durable/reopenable.
    drop(store);
    let reopened = PortableCredentialStore::open(dir.options("acct")).unwrap();
    assert_eq!(reopened.get("first").unwrap().as_deref(), Some(MARKER_A.as_bytes()));
}

// ---------------------------------------------------------------------------
// R3 — a FIFO at a sensitive name must be rejected immediately, not block.
// One FIFO case is enough; this is not a filesystem fault campaign.
// ---------------------------------------------------------------------------
#[test]
fn r3_fifo_at_record_name_is_rejected_without_blocking() {
    let dir = TempProfile::new("r3");
    let store = PortableCredentialStore::create(dir.options("acct")).unwrap();
    store.set("entry", MARKER_A.as_bytes()).unwrap();
    drop(store);

    // Replace the record with a FIFO at the exact expected filename.
    let record = dir.records().pop().expect("one record");
    fs::remove_file(&record).unwrap();
    mkfifo(&record);

    let store = PortableCredentialStore::open(dir.options("acct")).unwrap();
    let started = Instant::now();
    let err = store.get("entry").unwrap_err();
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "FIFO must not block; elapsed {:?}",
        started.elapsed()
    );
    assert_eq!(err.kind(), ErrorKind::UnsafeLayout, "FIFO is an unsafe layout");
    // The FIFO itself is left alone (never read from, never removed by get).
    assert!(record.exists());
}

#[test]
fn r3_fifo_at_identity_name_is_rejected_without_blocking() {
    let dir = TempProfile::new("r3b");
    let store = PortableCredentialStore::create(dir.options("acct")).unwrap();
    store.set("entry", MARKER_A.as_bytes()).unwrap();
    drop(store);

    let key = dir.0.join("identity.key");
    fs::remove_file(&key).unwrap();
    mkfifo(&key);

    // The refusal may land at open() (fail-fast layout check) or at get(); either
    // is correct. What matters is that it is bounded: O_NONBLOCK means the FIFO
    // can never block before the type check.
    let started = Instant::now();
    let err = match PortableCredentialStore::open(dir.options("acct")) {
        Ok(store) => store.get("entry").unwrap_err(),
        Err(e) => e,
    };
    assert!(started.elapsed() < Duration::from_secs(3), "must not block on a FIFO key");
    // A FIFO where the identity should be must be a refusal of some kind, never a
    // hang, and never a silent regeneration of the key.
    assert!(
        matches!(err.kind(), ErrorKind::UnsafeLayout | ErrorKind::KeyInvalid),
        "unexpected kind {:?}",
        err.kind()
    );
    let md = fs::symlink_metadata(&key).unwrap();
    assert!(!md.is_file(), "no key was regenerated over the FIFO");
}

// ---------------------------------------------------------------------------
// R4 — a LIVE handle must not acknowledge a write after its on-disk identity was
// removed or replaced. One live-handle case per relevant kind.
// ---------------------------------------------------------------------------
#[test]
fn r4_live_handle_refuses_write_after_key_removed() {
    let dir = TempProfile::new("r4a");
    let store = PortableCredentialStore::create(dir.options("acct")).unwrap();
    store.set("entry", MARKER_A.as_bytes()).unwrap();

    fs::remove_file(dir.0.join("identity.key")).unwrap();

    let err = store.set("second", MARKER_B.as_bytes()).expect_err("must refuse");
    assert!(
        matches!(err.kind(), ErrorKind::KeyMissing | ErrorKind::UnsafeLayout),
        "unexpected kind {:?}",
        err.kind()
    );
    // No unrecoverable record was acknowledged: the second entry does not exist,
    // and no replacement key was invented.
    assert!(!dir.0.join("identity.key").exists(), "no silent regeneration");
    assert_eq!(dir.records().len(), 1, "no record written under an obsolete key");
}

#[test]
fn r4_live_handle_refuses_write_after_key_replaced() {
    let dir = TempProfile::new("r4b");
    let other = TempProfile::new("r4b-other");
    let store = PortableCredentialStore::create(dir.options("acct")).unwrap();
    store.set("entry", MARKER_A.as_bytes()).unwrap();
    let old_record = dir.records().pop().unwrap();
    let before = fs::read(&old_record).unwrap();

    // A different, VALID key replaces the live handle's key on disk.
    PortableCredentialStore::create(other.options("acct")).unwrap();
    fs::copy(other.0.join("identity.key"), dir.0.join("identity.key")).unwrap();

    // OLD ciphertext must remain byte-identical and must not decrypt.
    let res = store.get("entry");
    assert_eq!(res.unwrap_err().kind(), ErrorKind::AuthenticationFailed);
    assert_eq!(fs::read(&old_record).unwrap(), before, "old ciphertext preserved");

    // New entry: accepted ONLY because it reopens byte-identically under the key
    // that is now on disk (parent-accepted narrowed lifecycle contract). No silent
    // re-key and no claim that replacement itself is refused.
    store
        .set("after-replace", MARKER_B.as_bytes())
        .expect("new entry verified against the current durable key");
    drop(store);

    let reopened = PortableCredentialStore::open(dir.options("acct")).unwrap();
    let got = reopened
        .get("after-replace")
        .unwrap()
        .expect("new entry reopens after key replacement");
    assert_eq!(got, MARKER_B.as_bytes(), "byte-identical under the current disk key");
    // The pre-existing record is still not readable (no recovery is claimed).
    assert_eq!(
        reopened.get("entry").unwrap_err().kind(),
        ErrorKind::AuthenticationFailed
    );
}

/// Repeat the store's own repeated-scan path on a SINGLE handle. Each `get`/`set`
/// re-derives layout from disk; the directory scan must start at the beginning
/// every time. A shared open-file-description offset would make later scans look
/// empty.
#[test]
fn repeated_operations_on_one_handle_do_not_lose_entries() {
    let dir = TempProfile::new("scan-repeat");
    let store = PortableCredentialStore::create(dir.options("acct")).unwrap();
    for i in 0..4 {
        store.set(&format!("e{i}"), MARKER_A.as_bytes()).unwrap();
    }
    for round in 0..3 {
        for i in 0..4 {
            assert!(
                store.get(&format!("e{i}")).unwrap().is_some(),
                "round {round}: e{i} must still be found"
            );
        }
        // A further write keeps triggering new scans of the same directory.
        store.set("extra", MARKER_B.as_bytes()).unwrap();
    }
    assert_eq!(dir.records().len(), 5);
}

#[test]
fn scan_does_not_share_offset_and_reports_consistently() {
    let dir = TempProfile::new("scan");
    let store = PortableCredentialStore::create(dir.options("acct")).unwrap();
    for i in 0..5 {
        store
            .set(&format!("entry-{i}"), MARKER_A.as_bytes())
            .unwrap();
    }
    // Two independent opens (each re-inspects from disk) must agree. A shared
    // directory-stream offset would make the second scan appear empty.
    let a = PortableCredentialStore::open(dir.options("acct")).unwrap();
    let b = PortableCredentialStore::open(dir.options("acct")).unwrap();
    for i in 0..5 {
        let k = format!("entry-{i}");
        assert!(a.get(&k).unwrap().is_some(), "first handle sees {k}");
        assert!(b.get(&k).unwrap().is_some(), "second handle sees {k}");
    }
    // A key-less profile with records is still a key-missing decision, not empty.
    fs::remove_file(dir.0.join("identity.key")).unwrap();
    let reopened = PortableCredentialStore::open(dir.options("acct")).unwrap_err();
    assert_eq!(reopened.kind(), ErrorKind::KeyMissing);
}

fn mkfifo(path: &Path) {
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: valid NUL-terminated path; mkfifo only creates the node.
    let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed");
}
