use super::*;
use std::os::unix::fs::symlink;

#[test]
fn destination_admits_only_unused_owner_controlled_child() {
    let scratch = tempfile::tempdir().unwrap();
    let parent = scratch.path().join("private");
    std::fs::create_dir(&parent).unwrap();
    std::fs::create_dir(parent.join("existing")).unwrap();
    symlink(&parent, scratch.path().join("alias")).unwrap();
    symlink("missing", parent.join("dangling")).unwrap();
    assert!(stage_parent(&parent, "fresh").is_ok());
    assert!(stage_parent(&parent, "existing").is_err());
    assert!(stage_parent(&parent, "dangling").is_err());
    assert!(stage_parent(&parent, "../fresh").is_err());
    assert!(stage_parent(&scratch.path().join("alias"), "fresh").is_err());
    assert!(!parent.join("fresh").exists());
    let fd = stage_parent(&parent, "fresh").unwrap();
    let file = anonymous_cache(&fd).unwrap();
    assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 2);
    assert!(file.metadata().unwrap().is_file());
    assert!(ensure_space(&fd, u64::MAX, 0).is_err());
}

#[test]
fn input_is_bounded_regular_and_does_not_follow_links() {
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("input");
    std::fs::write(&path, b"four").unwrap();
    symlink(&path, scratch.path().join("alias")).unwrap();
    assert_eq!(read_input(&path, 4).unwrap(), b"four");
    assert!(read_input(&path, 3).is_err());
    assert!(read_input(&scratch.path().join("alias"), 4).is_err());
    assert!(read_input(scratch.path(), 4).is_err());
}

#[tokio::test]
#[ignore = "requires original signed retail descriptors and current DER CRLs at MSIXVC2_FIXTURE_DIR"]
async fn authenticated_cli_preflight_binds_store_identity_before_profile_or_output() {
    let scratch = tempfile::tempdir().unwrap();
    let root = PathBuf::from(std::env::var_os("MSIXVC2_FIXTURE_DIR").unwrap());
    for (name, store, content, count, bytes) in [
        (
            "morrowind.msixvc",
            "BXVCFBJBNS17",
            "64ec2e44-0e42-4e80-b9d5-9a0395f5ff63",
            212,
            812_381_424,
        ),
        (
            "fuzion.msixvc",
            "C2P985H1H42H",
            "bc3ea99f-9654-445f-8e1c-100b0ce16047",
            217,
            750_228_096,
        ),
    ] {
        let mut options = Options {
            descriptor: root.join(name),
            store_id: store.into(),
            content_id: Uuid::parse_str(content).unwrap(),
            root_crl: Some(root.join("opc-root.crl.der")),
            intermediate_crl: Some(root.join("opc-pca.crl.der")),
            parent: scratch.path().into(),
            name: "fresh".into(),
        };
        let (_, prepared) = prepare(&options).await.unwrap();
        assert_eq!(prepared.stats().file_count, count);
        assert_eq!(cdn::BoxDownload::plan(&prepared).unwrap().byte_len(), bytes);
        options.store_id = "000000000000".into();
        assert!(matches!(prepare(&options).await, Err(Failure::SignedPlan)));
        assert!(!scratch.path().join("fresh").exists());
    }
}

#[tokio::test]
#[ignore = "requires Microsoft PKI network and the signed Morrowind fixture"]
async fn automatic_current_revocation_lists_verify_real_morrowind() {
    let scratch = tempfile::tempdir().unwrap();
    let root = PathBuf::from(std::env::var_os("MSIXVC2_FIXTURE_DIR").unwrap());
    let options = Options {
        descriptor: root.join("morrowind.msixvc"),
        store_id: "BXVCFBJBNS17".into(),
        content_id: Uuid::parse_str("64ec2e44-0e42-4e80-b9d5-9a0395f5ff63").unwrap(),
        root_crl: None,
        intermediate_crl: None,
        parent: scratch.path().into(),
        name: "fresh".into(),
    };
    let (_, prepared) = prepare(&options).await.unwrap();
    assert_eq!(prepared.stats().file_count, 212);
    assert_eq!(
        cdn::BoxDownload::plan(&prepared).unwrap().byte_len(),
        812_381_424
    );
    assert!(!scratch.path().join("fresh").exists());
}
