//! Read-only inspection and dispatch. A parsed descriptor is not a trusted package.
use std::io::{self, Cursor};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use msixvc::msixvc2::{self, Descriptor, MAGIC, MAX_DESCRIPTOR_BYTES};
use msixvc::streaming_http::TransferError;
use tokio::io::{AsyncRead, AsyncReadExt, Chain};

pub(crate) fn inspect_local(path: &Path) -> ExitCode {
    let inspected = open_regular(path)
        .ok()
        .and_then(|file| msixvc2::inspect(file).ok());
    let Some(descriptor) = inspected else {
        eprintln!("Could not inspect a supported MSIXVC2 descriptor.");
        return ExitCode::FAILURE;
    };
    println!(
        "{}",
        serde_json::json!({
            "schema": 1,
            "format": "MSIXVC2",
            "contentId": descriptor.content_id.to_string(),
            "packageFullName": descriptor.package_full_name,
            "externalBoxCount": descriptor.external_box_count,
            "fileCount": descriptor.file_count,
            "protectedFileCount": descriptor.protected_file_count,
            "declaredInstalledBytes": descriptor.installed_bytes,
            "distributionEncrypted": descriptor.distribution_encrypted,
            "authenticityVerified": false,
        })
    );
    ExitCode::SUCCESS
}

fn open_regular(path: &Path) -> io::Result<std::fs::File> {
    #[cfg(unix)]
    let file = std::fs::File::from(rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?);
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    Ok(file)
}

pub(crate) enum Input<R> {
    Legacy(Chain<Cursor<Vec<u8>>, R>),
    Msixvc2 {
        metadata: Descriptor,
        snapshot: Vec<u8>,
    },
}

#[derive(Clone, Copy)]
pub(crate) enum ReadTiming {
    LocalFile,
    HttpRange,
}

async fn read_metadata(
    reader: &mut (impl AsyncRead + Unpin),
    bytes: &mut [u8],
    timing: ReadTiming,
) -> io::Result<()> {
    match timing {
        ReadTiming::LocalFile => {
            tokio::time::timeout(Duration::from_secs(30), reader.read_exact(bytes))
                .await
                .map_err(|_| io::Error::other(TransferError::new("transfer-idle-timeout", 0)))??
        }
        // HttpRead already bounds network idle and recovery, separately from
        // deliberate bandwidth pacing. Do not start a second aggregate timer.
        ReadTiming::HttpRange => reader.read_exact(bytes).await?,
    };
    Ok(())
}

pub(crate) async fn inspect_input<R: AsyncRead + Unpin>(
    mut reader: R,
    len: u64,
    timing: ReadTiming,
) -> io::Result<Input<R>> {
    let mut prefix = vec![0; len.min(4) as usize];
    read_metadata(&mut reader, &mut prefix, timing).await?;
    if prefix != MAGIC {
        return Ok(Input::Legacy(Cursor::new(prefix).chain(reader)));
    }

    // XVD starts with signature bytes, so a ZIP-looking prefix alone must not
    // override genuine XVD magic at offset 512.
    let legacy_header_len = len.min(520) as usize;
    prefix.resize(legacy_header_len, 0);
    read_metadata(&mut reader, &mut prefix[4..], timing).await?;
    if prefix.get(512..520) == Some(b"msft-xvd") {
        return Ok(Input::Legacy(Cursor::new(prefix).chain(reader)));
    }

    if len > MAX_DESCRIPTOR_BYTES {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let len = len as usize;
    prefix
        .try_reserve_exact(len - legacy_header_len)
        .map_err(io::Error::other)?;
    prefix.resize(len, 0);
    read_metadata(&mut reader, &mut prefix[legacy_header_len..], timing).await?;
    tokio::task::spawn_blocking(move || {
        msixvc2::inspect(Cursor::new(&prefix)).map(|metadata| (metadata, prefix))
    })
    .await
    .map_err(io::Error::other)?
    .map(|(metadata, snapshot)| Input::Msixvc2 { metadata, snapshot })
    .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn legacy_probe_replays_input_even_if_signature_begins_with_zip_magic() {
        let mut overlap = vec![42; 9000];
        overlap[..4].copy_from_slice(&MAGIC);
        overlap[512..520].copy_from_slice(b"msft-xvd");
        for input in [&b""[..], &b"abc"[..], &b"plain"[..], overlap.as_slice()] {
            let Input::Legacy(mut reader) =
                inspect_input(input, input.len() as u64, ReadTiming::LocalFile)
                    .await
                    .unwrap()
            else {
                panic!("legacy input was not passed through");
            };
            let mut actual = Vec::new();
            reader.read_to_end(&mut actual).await.unwrap();
            assert_eq!(actual, input);
        }
    }

    #[tokio::test]
    async fn truncated_and_oversized_zip_candidates_do_not_fall_back_to_xvd() {
        assert!(
            inspect_input(&MAGIC[..], 4, ReadTiming::LocalFile)
                .await
                .is_err()
        );
        let mut header = [0; 520];
        header[..4].copy_from_slice(&MAGIC);
        let error = inspect_input(&header[..], MAX_DESCRIPTOR_BYTES + 1, ReadTiming::LocalFile)
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test(start_paused = true)]
    async fn capped_http_descriptor_reads_past_thirty_seconds() {
        use tokio::io::AsyncWriteExt;
        use tokio::time::{Instant, sleep};

        // The size of the real retail Morrowind descriptor after the sniff.
        // Supply segments at an allowed 16 KiB/s without networking or wall-clock delay.
        const CHUNK: usize = 16 * 1024;
        let expected = vec![0x5a; 747_028 - 520];
        let (mut sender, mut reader) = tokio::io::duplex(CHUNK);
        let source = expected.clone();
        let writer = tokio::spawn(async move {
            for chunk in source.chunks(CHUNK) {
                sleep(Duration::from_secs(1)).await;
                sender.write_all(chunk).await.unwrap();
            }
        });
        let start = Instant::now();
        let mut actual = vec![0; expected.len()];
        read_metadata(&mut reader, &mut actual, ReadTiming::HttpRange)
            .await
            .unwrap();
        writer.await.unwrap();
        assert_eq!(actual, expected);
        assert!(start.elapsed() > Duration::from_secs(30));
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_local_descriptor_retains_idle_timeout() {
        let (sender, mut reader) = tokio::io::duplex(16);
        let error = read_metadata(&mut reader, &mut [0; 4], ReadTiming::LocalFile)
            .await
            .unwrap_err();
        drop(sender);
        assert!(
            error
                .get_ref()
                .and_then(|err| err.downcast_ref::<TransferError>())
                .is_some_and(|err| err.stage == "transfer-idle-timeout")
        );
    }
}
