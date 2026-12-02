use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

use super::*;

struct Scratch(std::path::PathBuf);
impl Scratch {
    fn new() -> Self {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("msixvc2-stage-test-{}-{nonce}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        Self(root)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        // Exclusive synthetic test root, never supplied by a user/package.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn confined_stage_refuses_existing_names_and_symlinks() {
    let scratch = Scratch::new();
    let parent = File::open(&scratch.0).unwrap();
    let parent_inside = scratch.0.join("fresh");
    let root = StageDir::create(&parent, "fresh").unwrap();
    assert!(StageDir::create(&parent, "fresh").is_err());
    assert!(StageDir::create(&parent, "../other").is_err());
    let outside = scratch.0.join("outside");
    std::fs::create_dir(&outside).unwrap();
    symlink(&outside, parent_inside.join("Redirect")).unwrap();
    assert!(root.new_file("Redirect/not-written").is_err());
    assert!(!outside.join("not-written").exists());
    assert!(root.new_file("../outside/not-written").is_err());
    assert!(root.new_file("Game\\config.xml").is_err());
    write_sync(&root, "Folder With Space/Game Data.bin", b"bytes").unwrap();
    assert!(root.new_file("Folder With Space/Game Data.bin").is_err());
    assert_eq!(
        std::fs::read(parent_inside.join("Folder With Space/Game Data.bin")).unwrap(),
        b"bytes"
    );
    assert_eq!(
        std::fs::metadata(parent_inside.join("Folder With Space"))
            .unwrap()
            .permissions()
            .mode()
            & 0o077,
        0
    );
}

#[test]
fn launcher_reservation_is_private_empty_and_claimed_only_once() {
    let scratch = Scratch::new();
    let dir = File::open(&scratch.0).unwrap();
    let dirty = scratch.0.join("foreign.bin");
    std::fs::write(&dirty, b"untouched").unwrap();
    assert!(StageDir::claim_reserved(&dir).is_err());
    assert!(!scratch.0.join(STAGE_METADATA).exists());
    assert_eq!(std::fs::read(&dirty).unwrap(), b"untouched");
    let clean = scratch.0.join("empty-reservation");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&clean)
        .unwrap();
    let fresh = File::open(&clean).unwrap();
    let claim = StageDir::claim_reserved(&fresh).unwrap();
    assert!(StageDir::claim_reserved(&fresh).is_err());
    drop(claim);
    assert!(StageDir::claim_reserved(&fresh).is_err());
    assert!(clean.join(STAGE_METADATA).is_dir());
}

#[test]
fn completion_marker_never_replaces_existing_digest_or_clears_blocker() {
    let scratch = Scratch::new();
    let parent = File::open(&scratch.0).unwrap();
    let root = StageDir::create(&parent, "fresh").unwrap();
    let path = scratch.0.join("fresh");
    write_sync(&root, BARRIER, b"blocked").unwrap();
    assert!(!path.join(COMPLETED).exists());
    write_sync(&root, RECEIPT, b"verified").unwrap();
    root.finish().unwrap();
    root.publish(COMPLETED, "abc").unwrap();
    assert!(root.publish(COMPLETED, "bad").is_err());
    assert_eq!(std::fs::read(path.join(COMPLETED)).unwrap(), b"abc");
    assert_eq!(std::fs::read(path.join(BARRIER)).unwrap(), b"blocked");
    assert!(!path.join(".xodus-streaming.msixvc").exists());
}
