//! Stage 1 of the feasibility proof: the smallest possible REAL-crypto roundtrip.
//!
//! Synthetic data only. If this does not pass, nothing larger in this crate is
//! worth building.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::time::Duration;

use nexus_portable_credentials::{PortableCredentialStore, StoreOptions};

const MARKER: &[u8] = b"SYNTHETIC-SECRET-MARKER-ALPHA-do-not-use";

fn scratch(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!(
        "nexus-cred-rt-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&base).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
    base
}

fn options(root: &PathBuf) -> StoreOptions {
    StoreOptions {
        root: root.clone(),
        profile: "acct-alpha".into(),
        lock_wait: Duration::from_secs(5),
    }
}

#[test]
fn small_set_close_reopen_get_byte_identical() {
    let root = scratch("roundtrip");
    // Raw opaque bytes, including non-UTF8 and NUL: must round-trip exactly.
    let value: Vec<u8> = {
        let mut v = MARKER.to_vec();
        v.extend_from_slice(&[0x00, 0xff, 0x80, 0x01]);
        v
    };

    {
        let store = PortableCredentialStore::create(options(&root)).unwrap();
        store.set("device-tokens", &value).unwrap();
        assert_eq!(store.get("device-tokens").unwrap().as_deref(), Some(value.as_slice()));
    } // closed

    {
        let store = PortableCredentialStore::open(options(&root)).unwrap();
        let got = store.get("device-tokens").unwrap().expect("entry must survive reopen");
        assert_eq!(got, value, "byte-identical after reopen");
    }

    // Permissions: dirs 0700, files 0600, and the record really is ciphertext.
    let mode = |p: &std::path::Path| fs::symlink_metadata(p).unwrap().mode() & 0o777;
    assert_eq!(mode(&root), 0o700);
    assert_eq!(mode(&root.join("identity.key")), 0o600);
    let cipher = root.join("ciphertext");
    assert_eq!(mode(&cipher), 0o700);
    let records: Vec<_> = fs::read_dir(&cipher).unwrap().flatten().map(|e| e.path()).collect();
    assert_eq!(records.len(), 1);
    assert_eq!(mode(&records[0]), 0o600);
    let on_disk = fs::read(&records[0]).unwrap();
    assert!(on_disk.len() > value.len(), "record must be larger than plaintext");
    assert!(!on_disk.windows(MARKER.len()).any(|w| w == MARKER), "no plaintext marker");
    // age v1 text or binary header marker proves the real format was used.
    assert!(
        on_disk.starts_with(b"age-encryption.org/v1") || on_disk.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----"),
        "record is not an age file"
    );

    let _ = fs::remove_dir_all(&root);
}
