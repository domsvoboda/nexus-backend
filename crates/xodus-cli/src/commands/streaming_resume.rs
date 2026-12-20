//! Durable checkpoints for the exact package layout, never CDN URLs/tokens.
use msixvc::streaming::resume_digest;
use msixvc::xvd::SegmentFile;
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, BufRead, Read, Seek, SeekFrom, Write},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

const JOURNAL_NAME: &str = ".nexus-streaming-v1.jsonl";
// Match the native launcher. A Linux output path fits in PATH_MAX even when
// its JSON spelling needs up to six bytes per path byte, plus record fields.
const MAX_RECORD: usize = 32 * 1024;

pub(super) struct Journal {
    root: PathBuf,
    identity: String,
    entries: HashMap<String, Checkpoint>,
}

pub(super) struct Identity(String);

struct Checkpoint {
    offset: u64,
    tail: String,
}

#[derive(PartialEq, Eq)]
struct JournalStamp {
    inode: (u64, u64),
    len: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl JournalStamp {
    fn read(info: &fs::Metadata) -> io::Result<Self> {
        if !info.is_file() || info.nlink() != 1 {
            return Err(io::Error::other("unsafe package checkpoint file"));
        }
        Ok(Self {
            inode: (info.dev(), info.ino()),
            len: info.len(),
            modified: (info.mtime(), info.mtime_nsec()),
            changed: (info.ctime(), info.ctime_nsec()),
        })
    }
}

/// A checked replay is read-only until the caller has checked every root.
struct Replay {
    journal: Journal,
    original: Option<JournalStamp>,
}

impl Replay {
    fn finish(self) -> io::Result<Journal> {
        self.journal.compact(self.original)?;
        Ok(self.journal)
    }
}

/// A data sync completed on this exact output inode before its journal entry.
/// Fields are private so callers cannot claim that unsynced bytes are durable.
pub(super) struct SyncedCheckpoint {
    offset: u64,
    device: u64,
    inode: u64,
}

impl SyncedCheckpoint {
    #[cfg(test)]
    pub(super) fn position(&self) -> u64 { self.offset }
}

pub(super) async fn sync_output(file: &mut tokio::fs::File, offset: u64) -> io::Result<SyncedCheckpoint> {
    use std::os::unix::fs::MetadataExt;
    use tokio::io::AsyncWriteExt;
    file.flush().await?;
    file.sync_data().await?;
    let meta = file.metadata().await?;
    if !meta.is_file() || meta.len() < offset {
        return Err(io::Error::other("checkpoint output is incomplete"));
    }
    Ok(SyncedCheckpoint { offset, device:meta.dev(), inode:meta.ino() })
}

/// Preserve completed ciphertext pages, trim only uncommitted data. Return the
/// logical offset to resume from, which can rewind an old truncated final page.
pub(super) async fn prepare_output(
    file: &mut tokio::fs::File,
    mut offset: u64,
    content: &SegmentFile,
) -> io::Result<u64> {
    use tokio::io::AsyncSeekExt;
    let stored_length = content.stored_length()?;
    let page_size = msixvc::layout::PAGE_SIZE as u64;
    if offset > content.length || (offset != content.length && offset % page_size != 0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid download checkpoint offset"));
    }
    let actual = file.metadata().await?.len();
    if actual < offset {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "checkpoint file changed during download preparation"));
    }
    let physical = if offset == content.length && content.keep_encrypted {
        if actual >= stored_length {
            stored_length
        } else {
            // Older resumes trimmed off required ciphertext. Fetch the final
            // full page again; extending with zeroes would corrupt decryption.
            offset = content.length / page_size * page_size;
            offset
        }
    } else {
        offset
    };
    file.set_len(physical).await?;
    file.seek(SeekFrom::Start(physical)).await?;
    Ok(offset)
}

#[tokio::test]
async fn streaming_resume_completed_encrypted_image_preserves_ciphertext_tail() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("game.exe");
    let bytes: Vec<u8> = (0..8192).map(|n| (n % 251) as u8).collect();
    fs::write(&path, &bytes).unwrap();
    let layout = HashMap::from([("game.exe".to_owned(), SegmentFile {
        offset: 0, length: 5000, keep_encrypted: true, data_hashs: vec![],
    })]);
    let mut journal = Journal::open(root.path(), "synthetic-package", &layout).unwrap();
    journal.checkpoint("game.exe", 5000).unwrap();
    let logical = journal.offset("game.exe", 5000);
    assert_eq!(logical, 5000);
    let mut output = tokio::fs::OpenOptions::new().write(true).open(&path).await.unwrap();
    assert_eq!(prepare_output(&mut output, logical, &layout["game.exe"]).await.unwrap(), logical);
    assert_eq!(fs::metadata(&path).unwrap().len(), 8192, "completed encrypted files need the full final ciphertext page");
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[tokio::test]
async fn streaming_updated_file_is_trimmed_even_when_its_expected_length_is_zero_or_complete() {
    for offset in [0, 4] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("updated.bin");
        std::fs::write(&path, b"old-content").unwrap();
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .await
            .unwrap();
        let content = SegmentFile { offset: 0, length: offset, keep_encrypted: false, data_hashs: vec![] };
        assert_eq!(prepare_output(&mut file, offset, &content).await.unwrap(), offset);
        assert_eq!(
            std::fs::read(path).unwrap(),
            &b"old-content"[..offset as usize]
        );
    }
}

#[tokio::test]
async fn streaming_resume_ciphertext_layout_preserves_only_committed_pages_and_never_zero_fills() {
    use tokio::io::AsyncSeekExt;
    for (length, actual, checkpoint, encrypted, expected_offset, expected_len) in [
        (1, 4096, 1, true, 1, 4096),
        (4095, 4096, 4095, true, 4095, 4096),
        (4096, 4096, 4096, true, 4096, 4096),
        (4097, 8192, 4097, true, 4097, 8192),
        (5000, 9000, 5000, true, 5000, 8192),
        (5000, 5000, 5000, true, 4096, 4096),
        (5000, 7000, 5000, true, 4096, 4096),
        (1, 1, 1, true, 0, 0),
        (5000, 8192, 4096, true, 4096, 4096),
        (5000, 8192, 0, true, 0, 0),
        (5000, 8192, 5000, false, 5000, 5000),
        (0, 8192, 0, true, 0, 0),
        (0, 8192, 0, false, 0, 0),
    ] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("fixture");
        let bytes: Vec<u8> = (0..actual).map(|n| (n % 251) as u8).collect();
        fs::write(&path, &bytes).unwrap();
        let content = SegmentFile { offset: 0, length, keep_encrypted: encrypted, data_hashs: vec![] };
        let mut file = tokio::fs::OpenOptions::new().write(true).open(&path).await.unwrap();
        assert_eq!(prepare_output(&mut file, checkpoint, &content).await.unwrap(), expected_offset);
        assert_eq!(file.stream_position().await.unwrap(), expected_len);
        assert_eq!(fs::read(&path).unwrap(), bytes[..expected_len as usize]);
    }
}

#[tokio::test]
async fn streaming_resume_invalid_or_changed_checkpoint_does_not_modify_files() {
    for (length, offset, encrypted) in [(5000, 1, true), (5000, 9000, true), (u64::MAX, 0, true), (5000, 4096, false)] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("fixture");
        let original = b"unchanged";
        fs::write(&path, original).unwrap();
        let content = SegmentFile { offset: 0, length, keep_encrypted: encrypted, data_hashs: vec![] };
        let mut file = tokio::fs::OpenOptions::new().write(true).open(&path).await.unwrap();
        assert!(prepare_output(&mut file, offset, &content).await.is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
    }
}

#[tokio::test]
async fn streaming_resume_repairs_old_encrypted_tail_with_actual_range_download() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for length in [1u64, 4097, 5000, 8193] {
        let content = SegmentFile { offset: 0, length, keep_encrypted: true, data_hashs: vec![] };
        let stored = content.stored_length().unwrap();
        let ciphertext: Vec<u8> = (0..stored).map(|n| (n % 251) as u8).collect();
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("fixture.exe");
        fs::write(&path, &ciphertext[..length as usize]).unwrap();
        let files = HashMap::from([("fixture.exe".to_owned(), content)]);
        let mut journal = Journal::open(root.path(), "synthetic", &files).unwrap();
        journal.checkpoint("fixture.exe", length).unwrap();
        let mut out = tokio::fs::OpenOptions::new().write(true).open(&path).await.unwrap();
        let offset = prepare_output(&mut out, journal.offset("fixture.exe", length), &files["fixture.exe"]).await.unwrap();
        assert_eq!(offset, length / 4096 * 4096);
        let journal = std::sync::Arc::new(std::sync::Mutex::new(journal));
        let (tx, rx) = tokio::sync::mpsc::channel(BATCH_SIZE);
        let worker = tokio::spawn(drain_completed(rx, journal.clone()));
        fence(&tx, "fixture.exe", &out, offset).await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let body = ciphertext.clone();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = vec![];
            while !request.ends_with(b"\r\n\r\n") { request.push(socket.read_u8().await.unwrap()); assert!(request.len() < 8192); }
            assert!(String::from_utf8(request).unwrap().to_ascii_lowercase().contains(&format!("range: bytes={offset}-{}\r\n", stored - 1)));
            socket.write_all(format!("HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {offset}-{}/{stored}\r\nConnection: close\r\n\r\n", stored-offset, stored-1).as_bytes()).await.unwrap();
            socket.write_all(&body[offset as usize..]).await.unwrap();
        });
        let mut header = vec![0; 4096];
        header[512..520].copy_from_slice(b"msft-xvd");
        header[528..536].copy_from_slice(&116444736000000000u64.to_le_bytes());
        header[652..656].copy_from_slice(&4u32.to_le_bytes());
        let xvd = msixvc::xvd::XvdFile::parse(std::io::Cursor::new(header)).await.unwrap();
        let mut buffered = tokio::io::BufWriter::with_capacity(2 << 20, &mut out);
        tokio::time::timeout(std::time::Duration::from_secs(3), xvd.download_file_http_async(
            &reqwest::Client::new(), &format!("http://{address}/synthetic"), &mut buffered,
            &files["fixture.exe"], [0;32], |_,_| {}, None, offset,
            async |writer, pos| {
                if pos != length { fence(&tx, "fixture.exe", writer.get_ref(), pos).await?; }
                Ok(())
            },
        )).await.unwrap().unwrap();
        assert!(buffered.buffer().is_empty());
        assert_eq!(journal.lock().unwrap().offset("fixture.exe", length), offset);
        tx.send(("fixture.exe".into(), out.try_clone().await.unwrap(), length, None)).await.unwrap();
        drop(tx);
        worker.await.unwrap().unwrap();
        server.await.unwrap();
        assert_eq!(fs::read(&path).unwrap(), ciphertext);
        assert_eq!(journal.lock().unwrap().offset("fixture.exe", length), length);
        assert_eq!(prepare_output(&mut out, length, &files["fixture.exe"]).await.unwrap(), length);
        assert_eq!(fs::read(&path).unwrap(), ciphertext);
    }
}

pub(super) struct FolderLock {
    directory: File,
    _lock: File,
}

impl FolderLock {
    pub(super) fn directory(&self) -> &File {
        &self.directory
    }

    pub(super) fn verify_destination(&self, root: &Path) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let held = self.directory.metadata()?;
        let named = open_directory(root)?.metadata()?;
        if (held.dev(), held.ino()) != (named.dev(), named.ino()) {
            return Err(io::Error::other("the package destination changed during transfer"));
        }
        Ok(())
    }
}

fn open_directory(root: &Path) -> io::Result<File> {
    use rustix::fs::{self, Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(fs::open(root, flags, Mode::empty())?.into())
}

pub(super) fn lock(root: &Path) -> io::Result<FolderLock> {
    use rustix::fs::{self, Mode, OFlags};
    use std::os::unix::fs::MetadataExt;
    let directory = open_directory(root)?;
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(fs::openat(
        &directory,
        ".nexus-streaming.lock",
        flags,
        Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH,
    )?);
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(io::Error::other("unsafe package destination lock"));
    }
    fs2::FileExt::try_lock_exclusive(&file)
        .map_err(|_| io::Error::other("another download is using this folder"))?;
    let lock = FolderLock { directory, _lock: file };
    lock.verify_destination(root)?;
    Ok(lock)
}

pub(super) fn target(root: &Path, name: &str) -> io::Result<PathBuf> {
    let relative = name.replace('\\', "/");
    let relative = Path::new(&relative);
    if relative
        .components()
        .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(io::Error::other("unsafe package filename"));
    }
    let mut path = root.to_owned();
    for component in relative.components() {
        path.push(component);
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(io::Error::other("symlink in package download path"));
        }
    }
    Ok(path)
}

impl Journal {
    pub(super) fn identity(
        content: &str,
        files: &HashMap<String, SegmentFile>,
    ) -> io::Result<Identity> {
        let mut layout: Vec<_> = files
            .iter()
            .map(|(name, f)| (name, f.offset, f.length, f.keep_encrypted, &f.data_hashs))
            .collect();
        layout.sort_by(|a, b| a.0.cmp(b.0));
        let mut digest = msixvc::streaming::ResumeDigest::default();
        {
            let mut writer = std::io::BufWriter::with_capacity(64 * 1024, &mut digest);
            serde_json::to_writer(&mut writer, &(content, layout))?;
            writer.flush()?;
        }
        Ok(Identity(digest.finish()))
    }

    #[cfg(test)]
    pub(super) fn open(
        root: &Path,
        content: &str,
        files: &HashMap<String, SegmentFile>,
    ) -> io::Result<Self> {
        Self::replay(root, &Self::identity(content, files)?, files)?.finish()
    }

    pub(super) fn open_package(
        root: &Path,
        stage: Option<&Path>,
        identity: &Identity,
        files: &HashMap<String, SegmentFile>,
    ) -> io::Result<(Self, Option<Self>)> {
        let installed = Self::replay(root, identity, files)?;
        let staged = stage.map(|stage| Self::replay(stage, identity, files)).transpose()?;
        Ok((installed.finish()?, staged.map(Replay::finish).transpose()?))
    }

    fn replay(
        root: &Path,
        identity: &Identity,
        files: &HashMap<String, SegmentFile>,
    ) -> io::Result<Replay> {
        use rustix::fs::{open, Mode, OFlags};
        let path = target(root, JOURNAL_NAME)?;
        let mut journal = Self { root: root.to_owned(), identity: identity.0.clone(), entries: HashMap::new() };
        let file = match open(&path, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(Replay { journal, original: None }),
            Err(error) => return Err(error.into()),
        };
        let before = JournalStamp::read(&file.metadata()?)?;
        // Read the complete captured length, not an arbitrary prefix. Bound
        // temporary memory per record and retained entries by the verified layout.
        let mut reader = io::BufReader::new((&file).take(before.len));
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "invalid package checkpoint record");
        let mut line = Vec::new();
        let mut consumed = 0;
        loop {
            line.clear();
            let count = reader.by_ref().take(MAX_RECORD as u64 + 1).read_until(b'\n', &mut line)?;
            if count == 0 { break; }
            consumed += count as u64;
            let terminated = line.last() == Some(&b'\n');
            if terminated { line.pop(); }
            if line.len() > MAX_RECORD { return Err(bad()); }
            if line.iter().all(u8::is_ascii_whitespace) { continue; }
            let row: serde_json::Value = match serde_json::from_slice(&line) {
                Ok(row) => row,
                // A torn append is recoverable only at the end of the actual
                // unchanged file. A complete final JSON record still counts.
                Err(error) if !terminated && consumed == before.len && error.is_eof() => break,
                Err(_) => return Err(bad()),
            };
            if row["schema"] != 1 { return Err(bad()); }
            if row["identity"].as_str().ok_or_else(bad)? != journal.identity { continue; }
            let name = row["file"].as_str().ok_or_else(bad)?;
            let Some(spec) = files.get(name) else { continue; };
            let offset = row["checkpoint"]["offset"].as_u64()
                .filter(|offset| *offset <= spec.length && (*offset == spec.length || *offset % 4096 == 0))
                .ok_or_else(bad)?;
            let tail = row["checkpoint"]["tailSha256"].as_str()
                .filter(|tail| tail.len() == 64 && tail.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
                .ok_or_else(bad)?;
            journal.entries.insert(name.to_owned(), Checkpoint { offset, tail: tail.into() });
        }
        if consumed != before.len || JournalStamp::read(&file.metadata()?)? != before {
            return Err(io::Error::other("the package checkpoint changed during recovery"));
        }
        Ok(Replay { journal, original: Some(before) })
    }

    pub(super) fn offset(&self, name: &str, length: u64) -> u64 {
        let Some(entry) = self.entries.get(name) else {
            return 0;
        };
        let offset = entry.offset;
        if offset > length || (offset != length && offset % 4096 != 0) { return 0; }
        let valid = target(&self.root, name)
            .and_then(|path| tail(&path, offset))
            .is_ok_and(|digest| entry.tail == digest);
        if valid { offset } else { 0 }
    }

    pub(super) fn recorded(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    #[cfg(test)]
    pub(super) fn begin_download(&mut self, name: &str, offset: u64) -> io::Result<()> {
        // Missing records already replay at zero. Never skip invalidating an
        // older checkpoint when a damaged output has to start over.
        if offset == 0 && !self.entries.contains_key(name) { return Ok(()); }
        self.checkpoint(name, offset)
    }

    pub(super) fn checkpoint(&mut self, name: &str, offset: u64) -> io::Result<()> {
        let file = target(&self.root, name)?;
        // File data reaches storage before the journal claims it can be resumed.
        File::open(&file)?.sync_data()?;
        self.append_checkpoint(name, &file, offset)
    }

    pub(super) fn checkpoint_synced(&mut self, name: &str, synced: SyncedCheckpoint) -> io::Result<()> {
        self.append_synced_batch([(name, synced)])
    }

    fn append_synced_batch<'a>(&mut self, batch: impl IntoIterator<Item = (&'a str, SyncedCheckpoint)>) -> io::Result<()> {
        let mut records = Vec::new();
        let mut entries = Vec::new();
        for (name, synced) in batch {
            let file = target(&self.root, name)?;
            let meta = fs::metadata(&file)?;
            if !meta.is_file() || meta.dev() != synced.device || meta.ino() != synced.inode || meta.len() < synced.offset {
                return Err(io::Error::other("checkpoint output changed after data sync"));
            }
            let entry = Checkpoint { offset: synced.offset, tail: tail(&file, synced.offset)? };
            writeln!(records, "{}", self.record(name, &entry)?)?;
            entries.push((name.to_owned(), entry));
        }
        self.persist_records(&records, entries)
    }

    fn append_checkpoint(&mut self, name: &str, file: &Path, offset: u64) -> io::Result<()> {
        let entry = Checkpoint { offset, tail: tail(file, offset)? };
        let record = format!("{}\n", self.record(name, &entry)?);
        self.persist_records(record.as_bytes(), [(name.to_owned(), entry)])
    }

    fn persist_records(&mut self, records: &[u8], entries: impl IntoIterator<Item = (String, Checkpoint)>) -> io::Result<()> {
        let path = target(&self.root, JOURNAL_NAME)?;
        let mut out = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        out.write_all(records)?;
        out.sync_all()?;
        self.entries.extend(entries);
        Ok(())
    }

    fn record(&self, name: &str, entry: &Checkpoint) -> io::Result<String> {
        let record = serde_json::json!({"schema":1, "identity":self.identity, "file":name,
            "checkpoint":{"offset":entry.offset,"tailSha256":entry.tail}}).to_string();
        if record.len() > MAX_RECORD { return Err(io::Error::other("package checkpoint record is too large")); }
        Ok(record)
    }

    fn compact(&self, original: Option<JournalStamp>) -> io::Result<()> {
        let path = self.root.join(JOURNAL_NAME);
        let mut temp = tempfile::Builder::new().prefix(".nexus-streaming-").suffix(".tmp").tempfile_in(&self.root)?;
        for (name, entry) in &self.entries {
            writeln!(temp, "{}", self.record(name, entry)?)?;
        }
        temp.as_file().sync_all()?;
        let current = match fs::symlink_metadata(&path) {
            Ok(info) => Some(JournalStamp::read(&info)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        if current != original { return Err(io::Error::other("the package checkpoint changed during recovery")); }
        // The destination lock serializes cooperating downloaders. The stamp
        // detects prior outside edits; replacement itself is not a CAS.
        if original.is_some() { temp.persist(&path).map_err(|error| error.error)?; }
        else { temp.persist_noclobber(&path).map_err(|error| error.error)?; }
        File::open(&self.root)?.sync_all()
    }
}

pub(super) const BATCH_SIZE: usize = 64;
type Ack = tokio::sync::oneshot::Sender<()>;
pub(super) type Completed = (String, tokio::fs::File, u64, Option<Ack>);

// A rewind, pause or periodic checkpoint fences only its own stream. Hold a
// duplicate descriptor through publication even if another stream cancels it.
pub(super) async fn fence(
    tx: &tokio::sync::mpsc::Sender<Completed>, name: &str, file: &tokio::fs::File, offset: u64,
) -> io::Result<()> {
    let (ack, done) = tokio::sync::oneshot::channel();
    let closed = || io::Error::other("download checkpoint worker stopped");
    tx.send((name.to_owned(), file.try_clone().await?, offset, Some(ack))).await.map_err(|_| closed())?;
    done.await.map_err(|_| closed())
}

// Estimate a quarter second of durable output, smoothing seek/flush jitter.
// A slow disk still groups small files; a fast disk never queues unlimited work.
fn next_budget(current: u64, bytes: u64, elapsed: std::time::Duration) -> u64 {
    let sample = (bytes as f64 * 0.25 / elapsed.as_secs_f64().max(0.001)) as u64;
    (current + sample.clamp(4 << 20, 64 << 20)) / 2
}

pub(super) async fn drain_completed(
    mut rx: tokio::sync::mpsc::Receiver<Completed>,
    journal: std::sync::Arc<std::sync::Mutex<Journal>>,
) -> io::Result<()> {
    let mut budget = 16 << 20;
    while let Some(first) = rx.recv().await {
        let mut bytes = first.2;
        let mut batch = vec![first];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(250);
        while batch.len() < BATCH_SIZE && bytes < budget {
            // Do not wait for more work when an active stream is fenced.
            let item = if batch.iter().any(|item| item.3.is_some()) {
                rx.try_recv().ok()
            } else {
                tokio::time::timeout_at(deadline, rx.recv()).await.ok().flatten()
            };
            let Some(item) = item else { break; };
            bytes = bytes.saturating_add(item.2);
            batch.push(item);
        }
        let start = std::time::Instant::now();
        let synced = futures_util::future::join_all(batch.iter_mut().map(|(_, file, offset, _)| {
            sync_output(file, *offset)
        })).await.into_iter().collect::<io::Result<Vec<_>>>()?;
        let journal = journal.clone();
        let full_files = batch.iter().all(|item| item.3.is_none());
        // Tail reads, path checks and journal fsync must not park the HTTP reactor.
        tokio::task::spawn_blocking(move || -> io::Result<()> {
            journal.lock().unwrap().append_synced_batch(
                batch.iter().map(|item| item.0.as_str()).zip(synced),
            )?;
            for (_, _, _, ack) in batch {
                if let Some(ack) = ack { let _ = ack.send(()); }
            }
            Ok(())
        }).await??;
        if full_files { budget = next_budget(budget, bytes, start.elapsed()); }
    }
    Ok(())
}

fn tail(path: &Path, offset: u64) -> io::Result<String> {
    let mut file = File::open(path)?;
    if !file.metadata()?.is_file() || file.metadata()?.len() < offset {
        return Err(io::Error::other("checkpoint file is incomplete"));
    }
    let start = offset.saturating_sub(65536);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = vec![0; (offset - start) as usize];
    file.read_exact(&mut bytes)?;
    Ok(resume_digest(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_budget_tracks_durable_rate_with_bounds() {
        let mut budget = 16 << 20;
        for _ in 0..32 { budget = next_budget(budget, 128 << 20, std::time::Duration::ZERO); }
        assert!((63 << 20..=64 << 20).contains(&budget));
        for _ in 0..32 { budget = next_budget(budget, 4096, std::time::Duration::from_secs(2)); }
        assert_eq!(budget, 4 << 20);
    }

    #[tokio::test]
    async fn streaming_fence_waits_for_durable_prefix_and_propagates_failure() {
        for short in [false, true] {
            let (root, files, identity) = replay_fixture();
            let (journal, _) = Journal::open_package(root.path(), None, &identity, &files).unwrap();
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            let writer = async {
                let file = tokio::fs::File::open(root.path().join("early.bin")).await.unwrap();
                let result = fence(&tx, "early.bin", &file, if short { 12288 } else { 4096 }).await;
                drop(tx);
                assert_eq!(result.is_err(), short);
                let saved = Journal::replay(root.path(), &identity, &files).unwrap().journal;
                assert_eq!(saved.offset("early.bin", 8192), if short { 0 } else { 4096 });
            };
            let drain = drain_completed(rx, std::sync::Arc::new(std::sync::Mutex::new(journal)));
            let (_, result) = tokio::join!(writer, drain);
            assert_eq!(result.is_err(), short);
        }
    }

    #[tokio::test]
    async fn streaming_batch_replays_only_durable_outputs_and_invalidates_old_offsets() {
        let (root, files, identity) = replay_fixture();
        let (mut journal, _) = Journal::open_package(root.path(), None, &identity, &files).unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(BATCH_SIZE);
        for name in files.keys() {
            journal.begin_download(name, 0).unwrap();
            let file = tokio::fs::File::open(root.path().join(name)).await.unwrap();
            tx.send((name.clone(), file, 8192, None)).await.unwrap();
        }
        drop(tx);
        assert!(Journal::replay(root.path(), &identity, &files).unwrap().journal.entries.is_empty());
        drain_completed(rx, std::sync::Arc::new(std::sync::Mutex::new(journal))).await.unwrap();
        let (mut replay, _) = Journal::open_package(root.path(), None, &identity, &files).unwrap();
        for name in files.keys() { assert_eq!(replay.offset(name, 8192), 8192); }
        replay.begin_download("early.bin", 0).unwrap();
        let replay = Journal::replay(root.path(), &identity, &files).unwrap().journal;
        assert_eq!(replay.offset("early.bin", 8192), 0);
        assert_eq!(replay.offset("late.exe", 8192), 8192);
    }

    #[tokio::test]
    async fn streaming_batch_rejects_replaced_output_before_appending_any_records() {
        let (root, files, identity) = replay_fixture();
        let (journal, _) = Journal::open_package(root.path(), None, &identity, &files).unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(BATCH_SIZE);
        for name in ["early.bin", "late.exe"] {
            let file = tokio::fs::File::open(root.path().join(name)).await.unwrap();
            tx.send((name.to_owned(), file, 8192, None)).await.unwrap();
        }
        drop(tx);
        fs::rename(root.path().join("late.exe"), root.path().join("old")).unwrap();
        fs::write(root.path().join("late.exe"), [0; 8192]).unwrap();
        assert!(drain_completed(rx, std::sync::Arc::new(std::sync::Mutex::new(journal))).await.is_err());
        assert!(Journal::replay(root.path(), &identity, &files).unwrap().journal.entries.is_empty());
    }

    #[tokio::test]
    #[ignore = "local disk timing comparison"]
    async fn streaming_batch_disk_benchmark() {
        use super::super::schedule;
        use tokio::io::AsyncWriteExt;
        let files: HashMap<_, _> = (0..128).map(|id| (format!("{id}.bin"), SegmentFile {
            offset: 0, length: [88, 172, 172, 172, 172, 768, 1536, 4096][id % 8] * 1024,
            data_hashs: vec![], keep_encrypted: false,
        })).collect();
        let mut names: Vec<_> = files.keys().collect();
        names.sort();
        let data = vec![42; 4 << 20];
        for all in [false, true, true, false] {
            let root = tempfile::tempdir().unwrap();
            let journal = std::sync::Arc::new(std::sync::Mutex::new(Journal::open(root.path(), "benchmark", &files).unwrap()));
            let (tx, rx) = tokio::sync::mpsc::channel(BATCH_SIZE);
            let start = std::time::Instant::now();
            let signals = schedule::Signals::default();
            let producer = schedule::run(names.iter().copied().map(move |name| (name, tx.clone())), Some(16), &signals, |(name, sender)| {
                let (root, journal, data) = (&root, &journal, &data);
                let length = files[name].length;
                async move {
                    let mut file = tokio::fs::File::create(root.path().join(name)).await.unwrap();
                    let cap = if all { (2 << 20).min(length as usize) } else { 0 };
                    let mut writer = tokio::io::BufWriter::with_capacity(cap, &mut file);
                    for chunk in data[..length as usize].chunks(256 << 10) { writer.write_all(chunk).await.unwrap(); }
                    writer.flush().await.unwrap();
                    if all || length <= 512 << 10 {
                        sender.send((name.clone(), file, length, None)).await.unwrap();
                    } else { journal.lock().unwrap().checkpoint(name, length).unwrap(); }
                }
            });
            let (_, result) = tokio::join!(producer, drain_completed(rx, journal.clone()));
            result.unwrap();
            eprintln!("all_sizes={all} elapsed={:?}", start.elapsed());
            let replay = Journal::open(root.path(), "benchmark", &files).unwrap();
            for (name, file) in &files { assert_eq!(replay.offset(name, file.length), file.length); }
        }
    }

    fn replay_fixture() -> (tempfile::TempDir, HashMap<String, SegmentFile>, Identity) {
        let root = tempfile::tempdir().unwrap();
        let files = ["early.bin", "late.exe"].into_iter().map(|name| {
            fs::write(root.path().join(name), vec![21; 8192]).unwrap();
            (name.to_owned(), SegmentFile { offset: 0, length: 8192, data_hashs: vec![], keep_encrypted: true })
        }).collect();
        let identity = Journal::identity("journal fixture", &files).unwrap();
        (root, files, identity)
    }

    fn fixture_record(root: &Path, identity: &Identity, name: &str, offset: u64) -> String {
        serde_json::json!({"schema":1,"identity":identity.0,"file":name,
            "checkpoint":{"offset":offset,"tailSha256":tail(&root.join("early.bin"),offset).unwrap()}}).to_string()
    }

    #[test]
    fn streaming_resume_replays_and_compacts_records_after_sixty_four_mib() {
        let (root, files, identity) = replay_fixture();
        let root = root.path();
        let path = root.join(JOURNAL_NAME);
        let mut out = io::BufWriter::new(File::create(&path).unwrap());
        let mut filler = fixture_record(root, &identity, "early.bin", 4096).into_bytes();
        filler.resize(MAX_RECORD, b' ');
        filler.push(b'\n');
        writeln!(out, "{}", fixture_record(root, &identity, "late.exe", 4096)).unwrap();
        for _ in 0..=(64 * 1024 * 1024 / filler.len()) { out.write_all(&filler).unwrap(); }
        // A later matching record must win, even when it is on the other side
        // of the old limit; ignore names outside the verified package layout.
        writeln!(out, "{}", fixture_record(root, &identity, "not-in-layout", 8192)).unwrap();
        write!(out, "{}", fixture_record(root, &identity, "late.exe", 8192)).unwrap();
        out.flush().unwrap();
        drop(out);
        assert!(fs::metadata(&path).unwrap().len() > 64 * 1024 * 1024);
        let (journal, _) = Journal::open_package(root, None, &identity, &files).unwrap();
        assert_eq!(journal.entries.len(), 2);
        assert_eq!(journal.offset("early.bin", 8192), 4096);
        assert_eq!(journal.offset("late.exe", 8192), 8192);
        assert!(fs::metadata(&path).unwrap().len() < 1024);
        let (reopened, _) = Journal::open_package(root, None, &identity, &files).unwrap();
        assert_eq!(reopened.offset("late.exe", 8192), 8192);
        assert_eq!(fs::read(root.join("late.exe")).unwrap(), vec![21; 8192]);
    }

    #[test]
    fn streaming_resume_rejects_bad_stage_without_replacing_either_journal() {
        let (root, files, identity) = replay_fixture();
        let root = root.path();
        let stage = root.join("stage");
        fs::create_dir(&stage).unwrap();
        let installed = root.join(JOURNAL_NAME);
        let staged = stage.join(JOURNAL_NAME);
        let record = fixture_record(root, &identity, "early.bin", 4096);
        let original = format!("{record}\n{record}\n");
        fs::write(&installed, &original).unwrap();
        for bad in ["{broken}\n".to_owned(), "{broken}".into(), "x".repeat(MAX_RECORD + 1), format!("{}\n", fixture_record(root, &identity, "early.bin", 1))] {
            let bytes = format!("{record}\n{bad}");
            fs::write(&staged, &bytes).unwrap();
            assert!(Journal::open_package(root, Some(&stage), &identity, &files).is_err());
            assert_eq!(fs::read_to_string(&installed).unwrap(), original);
            assert_eq!(fs::read_to_string(&staged).unwrap(), bytes);
            assert_eq!(fs::read(root.join("early.bin")).unwrap(), vec![21; 8192]);
        }
        // Distinguish an actually torn append from a malformed full record.
        let animal = "🐈".as_bytes();
        for torn in [b"{\"schema\":".as_slice(), &[b"{\"file\":\"".as_slice(), &animal[..2]].concat()] {
            fs::write(&installed, &[record.as_bytes(), b"\n", torn].concat()).unwrap();
            let (recovered, _) = Journal::open_package(root, None, &identity, &files).unwrap();
            assert_eq!(recovered.offset("early.bin", 8192), 4096);
            assert_eq!(fs::read_to_string(&installed).unwrap(), format!("{record}\n"));
        }
    }

    #[test]
    fn streaming_resume_keeps_legacy_paths_with_long_json_encodings() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let name = format!("{}\\late.exe", ["part0123456789abc"; 210].join("\\"));
        let file = target(root, &name).unwrap();
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, vec![71; 8192]).unwrap();
        let files = HashMap::from([(name.clone(), SegmentFile {
            offset: 0, length: 8192, data_hashs: vec![], keep_encrypted: true,
        })]);
        let mut journal = Journal::open(root, "long path fixture", &files).unwrap();
        journal.checkpoint(&name, 8192).unwrap();
        assert!(fs::metadata(root.join(JOURNAL_NAME)).unwrap().len() > 4096);
        let reopened = Journal::open(root, "long path fixture", &files).unwrap();
        assert_eq!(reopened.offset(&name, 8192), 8192);
    }

    #[test]
    fn streaming_resume_does_not_compact_a_changed_snapshot() {
        let (root, files, identity) = replay_fixture();
        let root = root.path();
        let path = root.join(JOURNAL_NAME);
        let record = fixture_record(root, &identity, "early.bin", 4096);
        fs::write(&path, format!("{record}\n")).unwrap();
        let replay = Journal::replay(root, &identity, &files).unwrap();
        let new_bytes = format!("{record}\n{}\n", fixture_record(root, &identity, "late.exe", 8192));
        fs::write(&path, &new_bytes).unwrap();
        assert!(replay.finish().is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), new_bytes);
        assert_eq!(fs::read_dir(root).unwrap().count(), 3);
    }

    #[tokio::test]
    async fn streaming_resume_synced_proof_binds_exact_output_and_preserves_legacy_journal() {
        use tokio::io::AsyncWriteExt;
        let root=tempfile::tempdir().unwrap();
        let files=HashMap::from([("a".to_owned(),SegmentFile {offset:0,length:8192,keep_encrypted:false,data_hashs:vec![]})]);
        let mut journal=Journal::open(root.path(),"proof",&files).unwrap();
        fs::write(root.path().join("b"),vec![19;8192]).unwrap();
        let mut out=tokio::fs::File::create(root.path().join("a")).await.unwrap();
        out.write_all(&vec![19;8192]).await.unwrap();
        let wrong=sync_output(&mut out,4096).await.unwrap();
        assert!(journal.checkpoint_synced("b",wrong).is_err());
        assert_eq!(journal.offset("b",8192),0);
        let proof=sync_output(&mut out,4096).await.unwrap();
        journal.checkpoint_synced("a",proof).unwrap();drop(journal);
        let mut journal=Journal::open(root.path(),"proof",&files).unwrap();
        assert_eq!(journal.offset("a",8192),4096);
        let replaced=sync_output(&mut out,8192).await.unwrap();
        fs::rename(root.path().join("a"),root.path().join("old-a")).unwrap();
        fs::write(root.path().join("a"),vec![19;8192]).unwrap();
        assert!(journal.checkpoint_synced("a",replaced).is_err(),"same bytes on another inode are not a data-sync proof");
        out.set_len(1024).await.unwrap();
        assert!(sync_output(&mut out,4096).await.is_err());
    }
    fn legacy_identity(content: &str, files: &HashMap<String, SegmentFile>) -> String {
        let mut layout: Vec<_> = files.iter()
            .map(|(name, f)| (name, f.offset, f.length, f.keep_encrypted, &f.data_hashs)).collect();
        layout.sort_by(|a, b| a.0.cmp(b.0));
        resume_digest(&serde_json::to_vec(&(content, layout)).unwrap())
    }

    #[test]
    fn streaming_resume_streamed_identity_is_byte_compatible_and_binds_every_layout_field() {
        let mut files = HashMap::from([
            ("žluťoučký/🎮\\\"\n.bin".to_owned(), SegmentFile {
                offset: u64::MAX - 100, length: 5000, keep_encrypted: true,
                data_hashs: (0..256).map(|n| [n as u8; 20]).collect(),
            }),
            ("a".to_owned(), SegmentFile { offset: 0, length: 0, keep_encrypted: false, data_hashs: vec![] }),
        ]);
        let identity = Journal::identity("package\n\"", &files).unwrap().0;
        assert_eq!(identity, legacy_identity("package\n\"", &files));
        assert_eq!(Journal::identity("empty", &HashMap::new()).unwrap().0, legacy_identity("empty", &HashMap::new()));
        assert_ne!(Journal::identity("another", &files).unwrap().0, identity);
        for field in 0..4 {
            let file = files.get_mut("a").unwrap();
            *file = SegmentFile { offset: 0, length: 0, keep_encrypted: false, data_hashs: vec![] };
            match field { 0 => file.offset = 1, 1 => file.length = 1,
                2 => file.keep_encrypted = true, _ => file.data_hashs.push([7;20]) }
            assert_ne!(Journal::identity("package\n\"", &files).unwrap().0, identity);
        }
    }

    #[test]
    fn streaming_resume_shared_identity_reopens_legacy_checkpoints_in_both_roots() {
        let roots = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let files = HashMap::from([("a.bin".to_owned(), SegmentFile {
            offset: 4096, length: 8192, keep_encrypted: false, data_hashs: vec![[3;20];2],
        })]);
        let identity = Journal::identity("package", &files).unwrap();
        for root in roots {
            let path = root.path().join("a.bin");
            fs::write(&path, vec![19;8192]).unwrap();
            let record = serde_json::json!({"schema":1,"identity":legacy_identity("package",&files),
                "file":"a.bin","checkpoint":{"offset":4096,"tailSha256":tail(&path,4096).unwrap()}});
            fs::write(root.path().join(".nexus-streaming-v1.jsonl"), format!("{record}\n")).unwrap();
            let journal = Journal::replay(root.path(), &identity, &files).unwrap().finish().unwrap();
            assert_eq!(journal.offset("a.bin",8192),4096);
            let other = Journal::identity("changed", &files).unwrap();
            assert_eq!(Journal::replay(root.path(), &other, &files).unwrap().finish().unwrap().offset("a.bin",8192),0);
        }
    }

    #[test]
    #[ignore = "synthetic identity CPU benchmark, no account or installed data"]
    fn streaming_resume_identity_benchmark() {
        let files = HashMap::from([("fixture".to_owned(),SegmentFile {
            offset: 4096, length: 1638400000, keep_encrypted: true,
            data_hashs: (0..400000).map(|n| [n as u8;20]).collect(),
        })]);
        let start = std::time::Instant::now();
        let before = legacy_identity("fixture", &files);
        let old = start.elapsed().as_secs_f64();
        let start = std::time::Instant::now();
        let after = Journal::identity("fixture", &files).unwrap().0;
        let new = start.elapsed().as_secs_f64();
        assert_eq!(before,after);
        eprintln!("IDENTITY_BENCH hashes=400000 legacy_seconds={old:.6} streamed_seconds={new:.6}");
    }
    #[test]
    fn streaming_resume_reopens_checkpoint_and_rejects_changed_data_or_package() {
        let root = tempfile::tempdir().unwrap();
        let files = HashMap::from([(
            "game.bin".to_owned(),
            SegmentFile {
                offset: 0,
                length: 8192,
                keep_encrypted: false,
                data_hashs: vec![],
            },
        )]);
        fs::write(root.path().join("game.bin"), vec![7; 8192]).unwrap();
        let mut journal = Journal::open(root.path(), "package-A", &files).unwrap();
        journal.checkpoint("game.bin", 4096).unwrap();
        assert_eq!(
            Journal::open(root.path(), "package-A", &files)
                .unwrap()
                .offset("game.bin", 8192),
            4096
        );
        fs::write(root.path().join("game.bin"), vec![8; 8192]).unwrap();
        assert_eq!(journal.offset("game.bin", 8192), 0);
        assert_eq!(
            Journal::open(root.path(), "package-B", &files)
                .unwrap()
                .offset("game.bin", 8192),
            0
        );
        assert!(target(root.path(), "../outside").is_err());
        let _guard = lock(root.path()).unwrap();
        assert!(lock(root.path()).is_err());
    }
}
