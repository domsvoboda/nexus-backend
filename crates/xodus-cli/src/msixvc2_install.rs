//! Opt-in acquisition for a fresh, launch-blocked MSIXVC2 stage.
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use msixvc::msixvc2::{
    MAX_DESCRIPTOR_BYTES,
    opc::RevocationLists,
    stage::{PreparedStage, StageResult},
};
use rustix::fs::{self, AtFlags, Mode, OFlags, ResolveFlags};
use uuid::Uuid;
use xodus::tokens::{AccountRole, TokenManager};
use zeroize::Zeroizing;

use crate::provider::{self, CapturedProvider, Composition, ProviderSelection};

mod cdn;
mod crl;

const MAX_CRL: u64 = 4 * 1024 * 1024;
const MAX_STAGE_FOOTPRINT: u64 = 128 * 1024 * 1024 * 1024;
const STAGE_HEADROOM: u64 = 256 * 1024 * 1024;

#[derive(clap::Args)]
pub(crate) struct Options {
    /// Original Xbox Store MSIXVC2 descriptor, not a legacy MSIXVC or a BOX file.
    descriptor: PathBuf,
    #[arg(long)]
    store_id: String,
    #[arg(long)]
    content_id: Uuid,
    /// Optional local Devices root-CA DER revocation list (default: Microsoft PKI).
    #[arg(long, requires = "intermediate_crl")]
    root_crl: Option<PathBuf>,
    /// Optional local signing intermediate-CA DER revocation list (default: Microsoft PKI).
    #[arg(long, requires = "root_crl")]
    intermediate_crl: Option<PathBuf>,
    /// Existing, owner-controlled directory; symlinks in this path are rejected.
    #[arg(long)]
    parent: PathBuf,
    /// Name of the new child directory. Must not already exist.
    #[arg(long)]
    name: String,
}

#[derive(Debug)]
enum Failure {
    Destination,
    Input,
    SignedPlan,
    RevocationUnavailable,
    Space,
    Profile,
    License,
    NameTables,
    Download,
    Stage,
}

impl Failure {
    fn message(&self) -> &'static str {
        match self {
            Self::Destination => {
                "Choose an existing, owner-controlled parent without symlinks and an unused stage name."
            }
            Self::Input => "Could not read the bounded descriptor or current DER revocation lists.",
            Self::SignedPlan => {
                "Unsupported or unauthenticated MSIXVC2 descriptor, revocation data or Store identity."
            }
            Self::RevocationUnavailable => {
                "Microsoft's current MSIXVC2 revocation lists could not be fetched."
            }
            Self::Space => {
                "The MSIXVC2 stage and anonymous download cache exceed the storage limit or available space."
            }
            Self::Profile => {
                "Select an already signed-in portable Store account for the MSIXVC2 stage."
            }
            Self::License => {
                "The selected Store account did not supply the exact online MSIXVC2 content license."
            }
            Self::NameTables => "Could not authenticate and bind the MSIXVC2 filename tables.",
            Self::Download => "Could not download the exact signed MSIXVC2 BOX ranges.",
            Self::Stage => "MSIXVC2 staging failed. No launchable installation was created.",
        }
    }
}

pub(crate) async fn run(
    options: &Options,
    selection: &ProviderSelection,
    captured: &CapturedProvider,
) -> ExitCode {
    match stage(options, selection, captured).await {
        Ok(result) => {
            println!(
                "{}",
                serde_json::json!({"schema":1,"format":"MSIXVC2","state":"staged-launch-unavailable",
                "launchAvailable":false,"ordinaryFiles":result.ordinary_files,"protectedFiles":result.protected_files,
                "ordinaryBytes":result.ordinary_bytes,"protectedCiphertextBytes":result.protected_ciphertext_bytes})
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{}", error.message());
            ExitCode::FAILURE
        }
    }
}

async fn stage(
    options: &Options,
    selection: &ProviderSelection,
    captured: &CapturedProvider,
) -> Result<StageResult, Failure> {
    // Prove the signed identity and destination admission before opening a profile
    // or making network requests. There is no system-wallet/offline license fallback.
    let (parent, prepared) = prepare(options).await?;
    let download = plan_transfer(&prepared, &parent)?;
    let Composition::Portable { tokens, .. } =
        provider::compose(selection, captured.profile_root.clone())
            .map_err(|_| Failure::Profile)?
    else {
        return Err(Failure::Profile);
    };
    transfer(&prepared, &download, &parent, Some(&options.name), &tokens, options.content_id, async |event| {
        match event {
            TransferEvent::Planned { download_bytes, logical_bytes } => eprintln!(
                "Downloading {download_bytes} bytes of MSIXVC2 package data ({logical_bytes} logical bytes declared)."
            ),
            TransferEvent::Received(_) => {},
            TransferEvent::Writing => eprintln!("Verifying and writing isolated MSIXVC2 stage. Launch remains unavailable."),
        }
    }).await
}

pub(crate) enum TransferEvent {
    Planned {
        download_bytes: u64,
        logical_bytes: u64,
    },
    Received(u64),
    Writing,
}

fn plan_transfer<'a>(
    prepared: &'a PreparedStage,
    directory: &File,
) -> Result<cdn::BoxDownload<'a>, Failure> {
    let download = cdn::BoxDownload::plan(prepared).map_err(|_| Failure::SignedPlan)?;
    let staged_bound = prepared.staged_data_bound().ok_or(Failure::Space)?;
    ensure_space(directory, download.byte_len(), staged_bound).map_err(|_| Failure::Space)?;
    Ok(download)
}

async fn transfer(
    prepared: &PreparedStage,
    download: &cdn::BoxDownload<'_>,
    directory: &File,
    new_leaf: Option<&str>,
    tokens: &TokenManager,
    content_id: Uuid,
    mut observe: impl AsyncFnMut(TransferEvent),
) -> Result<StageResult, Failure> {
    let name_bytes = prepared
        .name_ranges()
        .map(|r| u64::from(r.byte_len()))
        .sum::<u64>();
    let download_bytes = download
        .byte_len()
        .checked_add(name_bytes)
        .ok_or(Failure::Space)?;
    observe(TransferEvent::Planned {
        download_bytes,
        logical_bytes: prepared.stats().logical_bytes,
    })
    .await;
    let account = tokens
        .account_identity_snapshot(AccountRole::License)
        .map_err(|_| Failure::Profile)?;
    let auth = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|_| Failure::License)?;
    xodus::tokens::device::ensure_device_credentials(&auth, tokens)
        .await
        .map_err(|_| Failure::License)?;
    tokens
        .validate_account_identity(&account)
        .map_err(|_| Failure::License)?;
    let (device, license) = crate::license::get_license(
        &auth,
        tokens,
        content_id.to_string(),
        "neutral".into(),
        None,
        false,
    )
    .await
    .map_err(|_| Failure::License)?;
    let mut keys = BTreeMap::new();
    for id in prepared.required_keys() {
        if let std::collections::btree_map::Entry::Vacant(slot) = keys.entry(*id) {
            let key = license
                .msixvc2_content_key(id)
                .ok_or(Failure::License)?
                .unpack(&device)
                .map_err(|_| Failure::License)?;
            slot.insert(Zeroizing::new(*key));
        }
    }
    drop(license);
    let lookup = |id: &[u8; 32]| keys.get(id).map(|key| &**key);
    let cdn = cdn::client().map_err(|_| Failure::Download)?;
    let mut names = Vec::new();
    for range in prepared.name_ranges() {
        names.push(
            cdn::download(&cdn, range.path(), range.offset(), range.byte_len())
                .await
                .map_err(|_| Failure::NameTables)?,
        );
        observe(TransferEvent::Received(u64::from(range.byte_len()))).await;
    }
    let name_bytes: Vec<_> = names.iter().map(Vec::as_slice).collect();
    prepared
        .check_names(&name_bytes, lookup)
        .map_err(|_| Failure::NameTables)?;
    // Cache is untrusted ciphertext only, anonymous and confined to the same
    // filesystem as the output. Materialization rechecks every signed extent.
    let cache = anonymous_cache(directory).map_err(|_| Failure::Space)?;
    download
        .fill(&cdn, &cache, async |bytes| {
            observe(TransferEvent::Received(bytes)).await
        })
        .await
        .map_err(|_| Failure::Download)?;
    tokens
        .validate_account_identity(&account)
        .map_err(|_| Failure::License)?;
    observe(TransferEvent::Writing).await;
    let read = |range: &msixvc::msixvc2::file_payload::BoxRange, buffer: &mut [u8]| {
        download.read(&cache, range, buffer)
    };
    match new_leaf {
        Some(name) => prepared.materialize(directory, name, &name_bytes, lookup, read),
        None => prepared.materialize_reserved(directory, &name_bytes, lookup, read),
    }
    .map_err(|_| Failure::Stage)
}

/// The Store streaming caller must have selected a base game and be running
/// in the launcher's pinned private reservation (not a repair destination).
pub(crate) async fn stage_store(
    descriptor: &[u8],
    store_id: &str,
    content_id: Uuid,
    tokens: &TokenManager,
    observe: impl AsyncFnMut(TransferEvent),
) -> Result<StageResult, &'static str> {
    async {
        let directory = checked_reservation().map_err(|_| Failure::Destination)?;
        let (root, intermediate) = crl::fetch()
            .await
            .map_err(|_| Failure::RevocationUnavailable)?;
        let prepared = PreparedStage::prepare(
            descriptor,
            RevocationLists {
                root: &root,
                intermediate: &intermediate,
            },
            store_id,
            content_id,
        )
        .map_err(|_| Failure::SignedPlan)?;
        let plan = plan_transfer(&prepared, &directory)?;
        transfer(
            &prepared, &plan, &directory, None, tokens, content_id, observe,
        )
        .await
    }
    .await
    .map_err(|error| error.message())
}

pub(crate) fn checked_reservation() -> io::Result<File> {
    let fd = fs::open(
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let st = fs::fstat(&fd)?;
    if st.st_uid != rustix::process::geteuid().as_raw() || st.st_mode & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    for entry in fs::Dir::read_from(&fd)? {
        if !matches!(entry?.file_name().to_bytes(), b"." | b"..") {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
    }
    Ok(File::from(fd))
}

async fn prepare(options: &Options) -> Result<(File, PreparedStage), Failure> {
    let parent = stage_parent(&options.parent, &options.name).map_err(|_| Failure::Destination)?;
    let descriptor =
        read_input(&options.descriptor, MAX_DESCRIPTOR_BYTES).map_err(|_| Failure::Input)?;
    let (root, intermediate) = match (&options.root_crl, &options.intermediate_crl) {
        (None, None) => crl::fetch()
            .await
            .map_err(|_| Failure::RevocationUnavailable)?,
        (Some(root), Some(intermediate)) => (
            read_input(root, MAX_CRL).map_err(|_| Failure::Input)?,
            read_input(intermediate, MAX_CRL).map_err(|_| Failure::Input)?,
        ),
        _ => return Err(Failure::Input),
    };
    let prepared = PreparedStage::prepare(
        &descriptor,
        RevocationLists {
            root: &root,
            intermediate: &intermediate,
        },
        &options.store_id,
        options.content_id,
    )
    .map_err(|_| Failure::SignedPlan)?;
    Ok((parent, prepared))
}

fn stage_parent(path: &Path, name: &str) -> io::Result<File> {
    if !(1..=128).contains(&name.len())
        || !name.as_bytes()[0].is_ascii_alphanumeric()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let fd = fs::openat2(
        fs::CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?;
    let st = fs::fstat(&fd)?;
    if st.st_uid != rustix::process::geteuid().as_raw() || st.st_mode & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    match fs::statat(&fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(rustix::io::Errno::NOENT) => Ok(File::from(fd)),
        Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
        Err(error) => Err(error.into()),
    }
}

fn anonymous_cache(parent: &File) -> io::Result<File> {
    let fd = fs::openat(
        parent,
        ".",
        OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC | OFlags::EXCL,
        Mode::RUSR | Mode::WUSR,
    )?;
    let st = fs::fstat(&fd)?;
    if fs::FileType::from_raw_mode(st.st_mode) != fs::FileType::RegularFile
        || st.st_nlink != 0
        || st.st_mode & 0o077 != 0
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(File::from(fd))
}

fn ensure_space(parent: &File, cache_bytes: u64, staged_bound: u64) -> io::Result<()> {
    // The signed data bound includes every protected occurrence; keep separate
    // slack for file allocation, receipt metadata and the encrypted names.
    let needed = cache_bytes
        .checked_add(staged_bound)
        .and_then(|n| n.checked_add(STAGE_HEADROOM))
        .filter(|n| *n <= MAX_STAGE_FOOTPRINT)
        .ok_or(io::ErrorKind::InvalidData)?;
    let st = fs::fstatvfs(parent)?;
    let free = st.f_bavail.saturating_mul(st.f_frsize);
    if free < needed {
        return Err(io::ErrorKind::StorageFull.into());
    }
    Ok(())
}

fn read_input(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let fd = fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let file = File::from(fd);
    let stat = file.metadata()?;
    if !stat.is_file() || stat.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests;
