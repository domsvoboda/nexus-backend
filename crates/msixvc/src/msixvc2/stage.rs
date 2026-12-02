//! Linux, new-directory-only materialization of a verified retail descriptor.
//!
//! This writes an isolated stage, never an update, launchable game or old XVD
//! sentinel. Protected images are stored only as authenticated BOX ciphertext.
//! No licensed key, license response or decoded protected bytes is persisted.
//! The original signed descriptor (which includes public transport metadata)
//! is retained byte-for-byte.
use std::{
    fs::File,
    io::{self, Cursor, Write},
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha384};
use uuid::Uuid;

use super::MAX_DESCRIPTOR_BYTES;
use super::file_payload::{BoxRange, FilePayloadPlan, PayloadError, PayloadFile, PayloadStats};
use super::names::NameRange;
use super::opc::{self, RevocationLists};

mod dir;
use dir::StageDir;

pub use super::STAGE_METADATA;
const BARRIER: &str = ".nexus-update-incomplete-v1";
const COMPLETED: &str = ".nexus-msixvc2/completed-v1";
const RECEIPT: &str = ".nexus-msixvc2/receipt.json";
const DESCRIPTOR: &str = ".nexus-msixvc2/descriptor.msixvc";
const MAX_RECEIPT_BYTES: usize = 64 * 1024 * 1024;

type Result<T> = std::result::Result<T, StageError>;

#[derive(Debug, thiserror::Error)]
pub enum StageError {
    #[error("MSIXVC2 descriptor signature or certificate check failed")]
    Descriptor(#[source] opc::OpcError),
    #[error("MSIXVC2 signed payload validation failed")]
    Payload(#[from] PayloadError),
    #[error("MSIXVC2 verified storage could not be written")]
    Storage(#[source] io::Error),
    #[error("MSIXVC2 source did not provide the requested range")]
    Source,
    #[error("MSIXVC2 stage metadata exceeds its bound")]
    Size,
}

/// Descriptor and plan tied to one immutable authenticated snapshot.
pub struct PreparedStage {
    descriptor: Vec<u8>,
    plan: FilePayloadPlan,
    content_id: Uuid,
    store_id: String,
}

impl PreparedStage {
    pub fn prepare(
        descriptor: &[u8],
        revocation: RevocationLists<'_>,
        store_id: &str,
        content_id: Uuid,
    ) -> Result<Self> {
        if descriptor.len() as u64 > MAX_DESCRIPTOR_BYTES {
            return Err(StageError::Size);
        }
        let descriptor = descriptor.to_vec();
        let verified =
            opc::verify(Cursor::new(&descriptor), revocation).map_err(StageError::Descriptor)?;
        let plan = FilePayloadPlan::from_verified(&verified, store_id, content_id)?;
        Ok(Self {
            descriptor,
            plan,
            content_id,
            store_id: store_id.into(),
        })
    }

    pub fn name_ranges(&self) -> impl ExactSizeIterator<Item = &NameRange> {
        self.plan.name_ranges()
    }
    pub fn payload_ranges(&self) -> impl Iterator<Item = &BoxRange> {
        self.plan.payload_ranges()
    }
    pub fn required_keys(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.plan.required_keys()
    }
    pub fn stats(&self) -> PayloadStats {
        self.plan.stats()
    }

    /// Conservative data bound including all stored protected occurrences.
    pub fn staged_data_bound(&self) -> Option<u64> {
        self.stats()
            .logical_bytes
            .checked_add(self.plan.protected_encoded_bytes())
    }

    /// Check entitlement-bound names before downloading the larger payload.
    pub fn check_names<'key>(
        &self,
        encrypted_names: &[&[u8]],
        keys: impl FnMut(&[u8; 32]) -> Option<&'key [u8; 32]>,
    ) -> Result<()> {
        self.plan.bind_names(encrypted_names, keys)?;
        Ok(())
    }

    /// Materialize an untouched child of `parent`. Reader must fill exactly the
    /// provided buffer. The stage stays launch-blocked even after publication;
    /// failures before publication leave no completion marker. Caller supplies an authoritative
    /// exact-license lookup; no license material is serialized here.
    pub fn materialize<'key>(
        &self,
        parent: &File,
        leaf: &str,
        encrypted_names: &[&[u8]],
        keys: impl FnMut(&[u8; 32]) -> Option<&'key [u8; 32]>,
        read: impl FnMut(&BoxRange, &mut [u8]) -> io::Result<()>,
    ) -> Result<StageResult> {
        self.materialize_with(
            || StageDir::create(parent, leaf),
            Some(parent),
            encrypted_names,
            keys,
            read,
        )
    }

    /// Write only into an empty, private, pinned launcher reservation. The
    /// caller owns and has already synced the reservation's parent entry.
    pub fn materialize_reserved<'key>(
        &self,
        reservation: &File,
        encrypted_names: &[&[u8]],
        keys: impl FnMut(&[u8; 32]) -> Option<&'key [u8; 32]>,
        read: impl FnMut(&BoxRange, &mut [u8]) -> io::Result<()>,
    ) -> Result<StageResult> {
        self.materialize_with(
            || StageDir::claim_reserved(reservation),
            None,
            encrypted_names,
            keys,
            read,
        )
    }

    fn materialize_with<'key>(
        &self,
        claim: impl FnOnce() -> io::Result<StageDir>,
        sync_parent: Option<&File>,
        encrypted_names: &[&[u8]],
        mut keys: impl FnMut(&[u8; 32]) -> Option<&'key [u8; 32]>,
        mut read: impl FnMut(&BoxRange, &mut [u8]) -> io::Result<()>,
    ) -> Result<StageResult> {
        let files = self.plan.bind_names(encrypted_names, &mut keys)?;
        let root = claim().map_err(StageError::Storage)?;
        // A stage is never launchable through the legacy installation contract,
        // even after all bytes land. Keep the existing blocker on purpose.
        write_sync(&root, DESCRIPTOR, &self.descriptor)?;
        write_sync(
            &root,
            BARRIER,
            br#"{"schema":1,"format":"MSIXVC2","launchAvailable":false}"#,
        )?;
        root.finish().map_err(StageError::Storage)?;
        if let Some(parent) = sync_parent {
            parent.sync_all().map_err(StageError::Storage)?;
        }
        materialize_files(
            &root,
            files,
            &mut keys,
            &mut read,
            StageInfo {
                descriptor: &self.descriptor,
                names: encrypted_names,
                content_id: self.content_id,
                store_id: &self.store_id,
            },
        )
    }
}

pub struct StageResult {
    pub ordinary_files: usize,
    pub protected_files: usize,
    pub ordinary_bytes: u64,
    pub protected_ciphertext_bytes: u64,
}

struct StageInfo<'a> {
    descriptor: &'a [u8],
    names: &'a [&'a [u8]],
    content_id: Uuid,
    store_id: &'a str,
}

fn materialize_files<'key>(
    root: &StageDir,
    files: Vec<PayloadFile<'_>>,
    mut keys: impl FnMut(&[u8; 32]) -> Option<&'key [u8; 32]>,
    mut read: impl FnMut(&BoxRange, &mut [u8]) -> io::Result<()>,
    info: StageInfo<'_>,
) -> Result<StageResult> {
    let mut buffer = Vec::new();
    let mut outputs = Vec::with_capacity(files.len());
    let mut result = StageResult {
        ordinary_files: 0,
        protected_files: 0,
        ordinary_bytes: 0,
        protected_ciphertext_bytes: 0,
    };
    for file in files {
        let name = file.name();
        let protected = name.read_protected;
        let stored_path = if protected {
            format!(
                "{STAGE_METADATA}/protected/{}-{}.boxdata",
                name.chunk_id, name.file_id
            )
        } else {
            name.path.clone()
        };
        let mut output = root.new_file(&stored_path).map_err(StageError::Storage)?;
        let mut sha = Sha384::new();
        let mut bytes_written = 0u64;
        for (index, range) in file.ranges().enumerate() {
            // All range lengths are positive and <=4 MiB in the signed plan.
            buffer.resize(range.byte_len() as usize, 0);
            buffer.fill(0);
            read(range, &mut buffer).map_err(|_| StageError::Source)?;
            if protected {
                file.verify_stored(index, &buffer)?;
                append(&mut output, &mut sha, &mut bytes_written, &buffer)?;
            } else {
                let content = file.decode_ordinary(index, &buffer, &mut keys)?;
                append(&mut output, &mut sha, &mut bytes_written, &content)?;
            }
        }
        let sha: [u8; 48] = sha.finalize().into();
        if !protected && (bytes_written != name.logical_len || sha != *file.logical_sha384()) {
            return Err(PayloadError::Payload.into());
        }
        output.sync_all().map_err(StageError::Storage)?;
        if protected {
            result.protected_files += 1;
            result.protected_ciphertext_bytes = result
                .protected_ciphertext_bytes
                .checked_add(bytes_written)
                .ok_or(StageError::Size)?;
        } else {
            result.ordinary_files += 1;
            result.ordinary_bytes = result
                .ordinary_bytes
                .checked_add(bytes_written)
                .ok_or(StageError::Size)?;
        }
        outputs.push(json!({"path":name.path, "chunkId":name.chunk_id, "fileId":name.file_id,
            "storage":if protected {"box-ciphertext"} else {"ordinary"}, "storedPath":stored_path,
            "storedBytes":bytes_written, "storedSha384":hex(&sha), "logicalBytes":name.logical_len}));
    }
    let mut tables = Vec::with_capacity(info.names.len());
    for (index, bytes) in info.names.iter().enumerate() {
        let path = format!("{STAGE_METADATA}/names/{index}.boxdata");
        write_sync(root, &path, bytes)?;
        tables.push(json!({"storedPath":path,"storedBytes":bytes.len(),"storedSha384":hex(&Sha384::digest(bytes))}));
    }
    let receipt: Value = json!({"schema":1,"format":"MSIXVC2","state":"staged-launch-unavailable",
        "launchAvailable":false,"storeId":info.store_id,"contentId":info.content_id.to_string(),
        "descriptorSha256":hex(&Sha256::digest(info.descriptor)),"files":outputs,"nameTables":tables});
    let receipt = serde_json::to_vec(&receipt).map_err(|_| StageError::Size)?;
    if receipt.len() > MAX_RECEIPT_BYTES {
        return Err(StageError::Size);
    }
    write_sync(root, RECEIPT, &receipt)?;
    root.finish().map_err(StageError::Storage)?;
    // Receipt and all storage are durable before the completion marker exists.
    root.publish(COMPLETED, &hex(&Sha256::digest(&receipt)))
        .map_err(StageError::Storage)?;
    Ok(result)
}

fn append(out: &mut File, hash: &mut Sha384, count: &mut u64, bytes: &[u8]) -> Result<()> {
    *count = count
        .checked_add(bytes.len() as u64)
        .ok_or(StageError::Size)?;
    out.write_all(bytes).map_err(StageError::Storage)?;
    hash.update(bytes);
    Ok(())
}

fn write_sync(root: &StageDir, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = root.new_file(name).map_err(StageError::Storage)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(StageError::Storage)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests;
