//! Store bundle operation state. No MSIXVC controls or account data enter this protocol.
use std::{
    io::{self, Read, Write},
    process::{Command, ExitStatus},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Clone, Default)]
pub(crate) struct Cancellation(Arc<AtomicBool>, Option<Arc<Mutex<Finalization>>>);

// Scoped to synchronous package work. Output and sequence are shared with the
// transfer reporter so both streams retain one strictly ordered protocol.
struct Finalization {
    output: Arc<Mutex<Box<dyn Write + Send>>>,
    sequence: Arc<AtomicU64>,
    downloaded: u64,
    stage: &'static str,
    completed: u64,
    total: Option<u64>,
    last: Instant,
}
impl Finalization {
    fn emit(&mut self) {
        let mut output = self.output.lock().unwrap();
        let record = serde_json::json!({"schema":2,"event":"progress",
            "sequence":self.sequence.fetch_add(1, Ordering::Relaxed),"phase":"finalizing",
            "completedBytes":self.downloaded,"totalBytes":null,"bytesPerSecond":0,
            "package":null,"paused":false,"canPause":false,
            "finalization":{"stage":self.stage,"completedBytes":self.completed,"totalBytes":self.total}});
        let _ = writeln!(output, "NEXUS_BUNDLE_PROGRESS {record}");
        let _ = output.flush();
        self.last = Instant::now();
    }
}
impl Cancellation {
    pub fn stage(&self, stage: &'static str, total: Option<u64>) {
        if let Some(reporter) = &self.1 {
            let mut reporter = reporter.lock().unwrap();
            reporter.stage = stage;
            reporter.completed = 0;
            reporter.total = total;
            reporter.emit();
        }
    }
    pub fn advance(&self, bytes: u64) {
        if let Some(reporter) = &self.1 {
            let mut reporter = reporter.lock().unwrap();
            // Metadata reads can reuse the cancellation handle between measured
            // operations. Never add them to a finished stage or emit a counter
            // beyond a declared size when malformed input is about to fail.
            let Some(total) = reporter.total else { return; };
            if reporter.completed >= total { return; }
            let Some(completed) = reporter.completed.checked_add(bytes).filter(|count| *count <= total) else { return; };
            reporter.completed = completed;
            if reporter.last.elapsed() >= Duration::from_millis(250)
                || reporter.total == Some(reporter.completed) {
                reporter.emit();
            }
        }
    }
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
    pub fn check(&self) -> crate::store_delivery::Result<()> {
        if self.0.load(Ordering::Relaxed) {
            Err("installation-interrupted")
        } else {
            Ok(())
        }
    }
    pub async fn cancelled(&self) {
        while self.check().is_ok() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    pub fn copy(&self, from: &mut impl Read, to: &mut impl Write) -> io::Result<u64> {
        let mut bytes = 0;
        let mut buffer = [0; 65536];
        loop {
            self.check().map_err(io::Error::other)?;
            let count = from.read(&mut buffer)?;
            if count == 0 {
                return Ok(bytes);
            }
            to.write_all(&buffer[..count])?;
            bytes += count as u64;
            self.advance(count as u64);
        }
    }
    /// Hash exactly the bytes written, avoiding a second full read of the output.
    pub fn copy_hashed(&self, from: &mut impl Read, to: &mut impl Write) -> io::Result<(u64, String)> {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        let mut bytes = 0;
        let mut buffer = [0; 256 * 1024];
        loop {
            self.check().map_err(io::Error::other)?;
            let count = from.read(&mut buffer)?;
            if count == 0 { return Ok((bytes, format!("{:x}", hash.finalize()))); }
            to.write_all(&buffer[..count])?;
            hash.update(&buffer[..count]);
            bytes += count as u64;
            self.advance(count as u64);
        }
    }
    pub fn verify(&self, command: &mut Command) -> io::Result<ExitStatus> {
        use nix::{
            sys::signal::{Signal, killpg},
            unistd::Pid,
        };
        use std::os::unix::process::CommandExt;
        self.check().map_err(io::Error::other)?;
        self.stage("verifying", None);
        let mut child = command.process_group(0).spawn()?;
        loop {
            if self.check().is_err() {
                let _ = killpg(Pid::from_raw(child.id() as i32), Signal::SIGKILL);
                let _ = child.wait();
                return Err(io::Error::other("installation-interrupted"));
            }
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct PackageProgress {
    kind: &'static str,
    completed_bytes: u64,
    total_bytes: u64,
}

enum DownloadControl {
    Pause,
    Resume,
    Disconnected,
}

pub(crate) struct Progress {
    output: Option<Arc<Mutex<Box<dyn Write + Send>>>>,
    sequence: Arc<AtomicU64>,
    version: u8,
    phase: &'static str,
    paused: bool,
    controls: Option<std::sync::mpsc::Receiver<DownloadControl>>,
    package: Option<PackageProgress>,
    bytes: u64,
    sample_bytes: u64,
    sample_at: Instant,
}
impl Progress {
    pub fn new(enabled: bool) -> Self {
        Self::with_output(enabled.then(|| Box::new(io::stdout()) as Box<dyn Write + Send>))
    }
    pub fn with_output(output: Option<Box<dyn Write + Send>>) -> Self {
        Self {
            output: output.map(|writer| Arc::new(Mutex::new(writer))),
            sequence: Arc::new(AtomicU64::new(0)),
            version: 1,
            phase: "preparing",
            paused: false,
            controls: None,
            package: None,
            bytes: 0,
            sample_bytes: 0,
            sample_at: Instant::now(),
        }
    }
    pub fn finalization(&self, control: &Cancellation) -> Cancellation {
        let reporter = if self.version == 2 { self.output.as_ref().map(|output| {
            Arc::new(Mutex::new(Finalization { output: output.clone(), sequence: self.sequence.clone(),
                downloaded: self.bytes, stage: "verifying", completed: 0, total: None, last: Instant::now() }))
        }) } else { None };
        Cancellation(control.0.clone(), reporter)
    }
    pub fn with_version(mut self, version: u8) -> Self {
        self.version = version;
        self
    }
    pub fn with_controls(mut self, reader: impl Read + Send + 'static, cancellation: Cancellation) -> Self {
        use std::io::BufRead;
        let (sender, receiver) = std::sync::mpsc::sync_channel(8);
        std::thread::spawn(move || {
            let mut reader = io::BufReader::new(reader);
            loop {
                let mut line = Vec::new();
                match (&mut reader).take(513).read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) if line.len() > 512 || !line.ends_with(b"\n") => break,
                    _ => {}
                }
                let Ok(value) = serde_json::from_slice::<serde_json::Value>(&line) else {
                    continue;
                };
                if value["schema"] != 1 {
                    continue;
                }
                let command = match value["command"].as_str() {
                    Some("pause") => DownloadControl::Pause,
                    Some("resume") => DownloadControl::Resume,
                    _ => continue,
                };
                if sender.send(command).is_err() {
                    return;
                }
            }
            // The owner can disappear during synchronous verification or final
            // authorization, when no transfer loop is draining control input.
            cancellation.cancel();
            let _ = sender.send(DownloadControl::Disconnected);
        });
        self.controls = Some(receiver);
        self
    }
    fn service_controls(&mut self) -> crate::store_delivery::Result<()> {
        loop {
            let command = match self.controls.as_ref().map(|receiver| receiver.try_recv()) {
                None | Some(Err(std::sync::mpsc::TryRecvError::Empty)) => return Ok(()),
                Some(Err(std::sync::mpsc::TryRecvError::Disconnected)) => {
                    return Err("download-control-closed");
                }
                Some(Ok(command)) => command,
            };
            match command {
                DownloadControl::Disconnected => return Err("download-control-closed"),
                DownloadControl::Pause => self.paused = true,
                DownloadControl::Resume => self.paused = false,
            }
            self.phase(self.phase);
        }
    }
    pub async fn transfer<T>(
        &mut self,
        future: impl std::future::Future<Output = T>,
        control: &Cancellation,
    ) -> crate::store_delivery::Result<T> {
        tokio::pin!(future);
        loop {
            control.check()?;
            self.service_controls()?;
            if self.paused {
                tokio::time::sleep(Duration::from_millis(25)).await;
                continue;
            }
            tokio::select! {
                value = &mut future => return Ok(value),
                _ = tokio::time::sleep(Duration::from_millis(25)) => {},
            }
        }
    }
    pub fn package_position(&mut self, bytes: u64) {
        if let Some(package) = &mut self.package {
            package.completed_bytes = bytes;
        }
        self.phase("downloading");
    }
    pub fn begin_package(&mut self, kind: &'static str, total: u64) {
        self.package = Some(PackageProgress {
            kind,
            completed_bytes: 0,
            total_bytes: total,
        });
        self.phase("downloading");
    }
    pub fn phase(&mut self, phase: &'static str) {
        self.phase = phase;
        if phase != "downloading" {
            self.package = None;
            self.paused = false;
        }
        let rate = if phase == "downloading" && !self.paused {
            ((self.bytes - self.sample_bytes) as f64
                / self.sample_at.elapsed().as_secs_f64().max(0.001)) as u64
        } else {
            0
        };
        if let Some(output) = &mut self.output {
            let mut output = output.lock().unwrap();
            let total = matches!(phase, "complete").then_some(self.bytes);
            let mut record = serde_json::json!({"schema":self.version,"event":"progress","sequence":self.sequence.fetch_add(1, Ordering::Relaxed),"phase":phase,
                "completedBytes":self.bytes,"totalBytes":total,"bytesPerSecond":rate});
            if self.version == 2 {
                record["package"] = serde_json::json!(self.package);
                record["paused"] = serde_json::json!(self.paused);
                record["canPause"] = serde_json::json!(
                    self.controls.is_some() && self.package.is_some() && phase == "downloading"
                );
            }
            // A closed presentation pipe must not interrupt installation ownership/cleanup.
            let _ = writeln!(output, "NEXUS_BUNDLE_PROGRESS {record}");
            let _ = output.flush();
        }
        self.sample_bytes = self.bytes;
        self.sample_at = Instant::now();
    }
    pub fn transferred(&mut self, bytes: u64) {
        self.bytes += bytes;
        if let Some(pkg) = &mut self.package {
            pkg.completed_bytes += bytes;
        }
        if self.sample_at.elapsed() >= Duration::from_millis(250) {
            self.phase("downloading");
        }
    }
}

#[cfg(test)]
mod finalization_tests {
    use super::*;
    use sha2::{Digest, Sha256};
    #[test]
    fn copy_hashes_exact_output_and_preserves_cancellation_and_write_errors() {
        let bytes = vec![42u8; 700_000];
        let mut output = Vec::new();
        let control = Cancellation::default();
        let (count, hash) = control.copy_hashed(&mut bytes.as_slice(), &mut output).unwrap();
        assert_eq!(count, bytes.len() as u64);
        assert_eq!(output, bytes);
        assert_eq!(hash, format!("{:x}", Sha256::digest(&output)));
        control.cancel();
        assert!(control.copy_hashed(&mut bytes.as_slice(), &mut Vec::new()).is_err());
        struct BrokenWriter;
        impl Write for BrokenWriter {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> { Err(io::Error::other("fixture write failure")) }
            fn flush(&mut self) -> io::Result<()> { Ok(()) }
        }
        assert!(Cancellation::default().copy_hashed(&mut bytes.as_slice(), &mut BrokenWriter).is_err());
    }
}
