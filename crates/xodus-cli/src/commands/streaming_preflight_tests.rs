use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn streaming_repair_selection_includes_short_ciphertext_even_with_matching_package_metadata() {
    for (size, included) in [(0usize,true),(5000,true),(8191,true),(8192,false),(9000,false)] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("Game.exe");
        let bytes = vec![9u8;size];
        std::fs::write(&path,&bytes).unwrap();
        let make = || HashMap::from([("Game.exe".to_owned(),SegmentFile {offset:0,length:5000,keep_encrypted:true,data_hashs:vec![[7;20]]})]);
        assert_eq!(!pending_files(root.path(),&make(),&make()).unwrap().is_empty(),included);
        assert_eq!(std::fs::read(&path).unwrap(),bytes);
    }
    let root = tempfile::tempdir().unwrap();
    let make = || HashMap::from([("Missing.exe".to_owned(),SegmentFile {offset:0,length:5000,keep_encrypted:true,data_hashs:vec![[7;20]]})]);
    assert_eq!(pending_files(root.path(),&make(),&make()).unwrap().len(),1);
}

#[test]
fn streaming_repair_selection_preserves_unchanged_files_and_only_targets_current_package() {
    let root = tempfile::tempdir().unwrap();
    for file in ["Game.exe","Dlc.exe","Plain.bin","OtherGame.exe","Save.sav"] {
        std::fs::write(root.path().join(file),vec![3u8;8192]).unwrap();
    }
    let make = || HashMap::from([
        ("Game.exe".to_owned(),SegmentFile {offset:0,length:5000,keep_encrypted:true,data_hashs:vec![[7;20]]}),
        ("Plain.bin".to_owned(),SegmentFile {offset:0,length:5000,keep_encrypted:false,data_hashs:vec![[7;20]]}),
    ]);
    assert!(pending_files(root.path(),&make(),&make()).unwrap().is_empty());
    let local = make();
    let mut changed = make();
    changed.get_mut("Game.exe").unwrap().data_hashs[0]=[8;20];
    assert_eq!(pending_files(root.path(),&changed,&local).unwrap()[0].0,"Game.exe");
    let mut resized=make();resized.get_mut("Plain.bin").unwrap().length=0;
    assert_eq!(pending_files(root.path(),&resized,&local).unwrap()[0].0,"Plain.bin");
    for file in ["Game.exe","Dlc.exe","Plain.bin","OtherGame.exe","Save.sav"] {
        assert_eq!(std::fs::read(root.path().join(file)).unwrap(),vec![3u8;8192]);
    }
}

#[test]
fn streaming_repair_selection_rejects_nonfile_and_symlinked_encrypted_paths() {
    let root=tempfile::tempdir().unwrap();
    let make=||HashMap::from([("Game.exe".to_owned(),SegmentFile {offset:0,length:5000,keep_encrypted:true,data_hashs:vec![[7;20]]})]);
    std::fs::create_dir(root.path().join("Game.exe")).unwrap();
    assert!(pending_files(root.path(),&make(),&make()).is_err());
    std::fs::remove_dir(root.path().join("Game.exe")).unwrap();
    let outside=tempfile::NamedTempFile::new().unwrap();
    std::os::unix::fs::symlink(outside.path(),root.path().join("Game.exe")).unwrap();
    assert!(pending_files(root.path(),&make(),&make()).is_err());
}

#[tokio::test]
async fn streaming_metadata_failure_returns_error_without_panic_or_touching_existing_game() {
    for response in [
        "HTTP/1.1 403 Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
    ] {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("game.exe"), b"existing-game").unwrap();
        std::fs::write(root.path().join("dlc.bin"), b"existing-dlc").unwrap();
        std::fs::write(
            root.path().join(".xodus-streaming.msixvc"),
            b"existing-marker",
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = vec![];
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
            }
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        let client = reqwest::Client::new();
        let tokens = TokenManager::with_memory();
        let code = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            run(
                &client,
                &tokens,
                format!("http://{address}/?token=PRIVATE-SECRET"),
                root.path().to_string_lossy().into(),
                true,
                Some(1),
                None,
                true,
                false,
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(code, ExitCode::FAILURE);
        for (file, expected) in [
            ("game.exe", "existing-game"),
            ("dlc.bin", "existing-dlc"),
            (".xodus-streaming.msixvc", "existing-marker"),
        ] {
            assert_eq!(
                std::fs::read(root.path().join(file)).unwrap(),
                expected.as_bytes()
            );
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn streaming_legacy_refuses_msixvc2_stage_before_cache_or_lock() {
    let root = tempfile::tempdir().unwrap();
    let meta = root.path().join(msixvc::msixvc2::STAGE_METADATA);
    std::fs::create_dir(&meta).unwrap();
    std::fs::write(meta.join("receipt.json"), b"kept").unwrap();
    let (progress, _) = tokio::sync::mpsc::channel(1);
    let (_, pause) = tokio::sync::watch::channel(false);
    let code = run_reader(
        &reqwest::Client::new(), &TokenManager::with_memory(), root.path().to_string_lossy().into(),
        false, None, None, &b"legacy prefix"[..], 13, "file://legacy", &progress, pause, None,
    ).await;
    assert_eq!(code, ExitCode::FAILURE);
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
    assert_eq!(std::fs::read(meta.join("receipt.json")).unwrap(), b"kept");
}

#[tokio::test]
#[ignore = "requires an original publisher MSIXVC2 descriptor at NEXUS_MSIXVC2_FIXTURE"]
async fn streaming_msixvc2_preserves_existing_installation_and_xvd_cache() {
    let source = std::env::var("NEXUS_MSIXVC2_FIXTURE").expect("explicit real fixture path");
    let fixture = std::path::Path::new(&source);
    assert!(fixture.is_absolute() && fixture.is_file());
    let mut input = File::open(fixture).await.unwrap();
    let len = input.metadata().await.unwrap().len();
    let result = crate::msixvc2_metadata::inspect_input(
        &mut input, len, crate::msixvc2_metadata::ReadTiming::LocalFile,
    ).await.unwrap();
    let crate::msixvc2_metadata::Input::Msixvc2 { snapshot, .. } = result else {
        panic!("real descriptor was not recognized");
    };
    assert_eq!(snapshot, std::fs::read(fixture).unwrap());

    let root = tempfile::tempdir().unwrap();
    let files: [(&str, &[u8]); 4] = [
        ("Game.exe", b"old main game"),
        ("save.sav", b"old save"),
        (".xodus-streaming.msixvc", b"old completed marker"),
        (".xodus-streaming-tmp.msixvc", b"existing temporary cache"),
    ];
    for (name, value) in files {
        std::fs::write(root.path().join(name), value).unwrap();
    }
    let code = run(
        &reqwest::Client::new(),
        &TokenManager::with_memory(),
        format!("file://{source}"),
        root.path().to_string_lossy().into(),
        true,
        Some(1),
        None,
        true,
        false,
        None,
    )
    .await;
    assert_eq!(code, ExitCode::FAILURE);
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), files.len());
    for (name, value) in files {
        assert_eq!(std::fs::read(root.path().join(name)).unwrap(), value);
    }
}

#[test]
fn streaming_update_preserves_uninstalled_optional_archive_placeholders() {
    let root=tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("optional.ucas"),[]).unwrap();
    let files=HashMap::from([("optional.ucas".to_owned(),SegmentFile{offset:0,length:8192,keep_encrypted:false,data_hashs:vec![[7;20];2]})]);
    assert!(pending_files(root.path(),&files,&files).unwrap().is_empty());
    assert_eq!(std::fs::metadata(root.path().join("optional.ucas")).unwrap().len(),0);
}
