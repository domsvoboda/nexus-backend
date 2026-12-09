//! Explicitly selected **portable encrypted credential provider** for Xodus.
//!
//! This crate is a real integration: [`PortableBackend`] implements the pinned
//! SDK trait `xodus::tokens::store::TokenBackend` over the frozen
//! `nexus_portable_credentials::PortableCredentialStore`. It is not a mock, shim
//! or look-alike: the same trait object type the SDK already uses
//! (`Arc<dyn TokenBackend>`) is what `TokenManager::new` accepts.
//!
//! # Selection, not substitution
//!
//! Nothing here changes the default provider. The production path stays
//! `xodus::secrets::init_secrets()` + `TokenManager::with_keychain_and_memory()`.
//! A caller opts in by building [`ProviderSelection`] from an explicit,
//! versioned configuration BEFORE any global keychain initialisation, and then
//! composing `TokenManager::new(Arc::new(PortableBackend::open(..)?), Arc::new(MemoryBackend::default()))`.
//!
//! There is deliberately **no fallback**: if the portable provider fails, is
//! missing its key, or names the wrong profile, the error is returned. The legacy
//! keychain is never consulted as a recovery path.
//!
//! # Error mapping
//!
//! Missing or unusable *key material* must never surface as
//! `TokenStoreError::NotFound`, because the SDK treats `NotFound` on
//! `dev_license` as "no device registered" and would provision a new device over
//! the network (`tokens/device.rs`). Those conditions map to error variants that
//! do not trigger provisioning, and no stored bytes are ever included.

pub mod compose;
mod observation;

use std::sync::Arc;

use nexus_portable_credentials::{
    DurableHealth, Error as StoreError, ErrorKind, PortableCredentialStore, StoreOptions,
};
use xodus::tokens::store::{TokenBackend, TokenMutationGuard, TokenStoreError};

/// Current configuration schema version. Bumped only on incompatible change.
pub const CONFIG_SCHEMA: u32 = 1;

/// Provider mode chosen explicitly by the operator/UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderMode {
    /// Original behaviour: system keyring. This crate does not implement it; the
    /// value exists so a selection can round-trip and be rejected by callers that
    /// must keep the legacy path.
    LegacyKeychain,
    /// Portable encrypted local store (this crate).
    Portable,
}

/// Explicit provider selection, parsed before any global keychain init.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderSelection {
    pub mode: ProviderMode,
    /// Non-empty profile identifier; also bound into every encrypted record.
    pub profile: String,
}

impl ProviderSelection {
    /// Parse `--credential-store <mode>` and `--profile <id>`.
    ///
    /// `None` for both means "no explicit selection" => legacy behaviour, which
    /// the caller must keep. An explicitly requested portable mode without a
    /// profile is a configuration error, not a reason to fall back.
    pub fn parse(mode: Option<&str>, profile: Option<&str>) -> Result<Option<Self>, SelectionError> {
        let mode = match mode {
            // No flag at all: the caller keeps the original keychain path.
            None => {
                if profile.is_some() {
                    // A profile without a provider is ambiguous; do not guess.
                    return Err(SelectionError::ProfileWithoutProvider);
                }
                return Ok(None);
            }
            Some(m) => match m {
                "legacy" | "keychain" => ProviderMode::LegacyKeychain,
                "portable" => ProviderMode::Portable,
                _ => return Err(SelectionError::UnknownMode),
            },
        };
        let profile = match (mode, profile) {
            (ProviderMode::Portable, Some(p)) => p.to_owned(),
            (ProviderMode::Portable, None) => return Err(SelectionError::PortableRequiresProfile),
            // A profile is meaningless for the legacy provider.
            (ProviderMode::LegacyKeychain, Some(_)) => {
                return Err(SelectionError::ProfileWithLegacyProvider);
            }
            (ProviderMode::LegacyKeychain, None) => return Ok(Some(Self { mode, profile: String::new() })),
        };
        validate_profile_component(&profile)?;
        Ok(Some(Self { mode, profile }))
    }

    /// True when the caller must keep the original system-keyring behaviour.
    pub fn is_legacy(&self) -> bool {
        self.mode == ProviderMode::LegacyKeychain
    }
}

/// Validate a profile identifier as a SINGLE safe path component.
///
/// This is the one place the rule lives, so a selection constructed directly
/// through the public struct fields cannot bypass it. Rejected: empty, over 64
/// bytes, any non `[A-Za-z0-9._-]` byte, and — critically — the dot components
/// `.` and `..`, which would otherwise be joined as real path components and
/// let `profile_root(base, "..")` resolve to `base`, escaping the profile
/// namespace.
pub fn validate_profile_component(profile: &str) -> Result<(), SelectionError> {
    if profile.is_empty() || profile.len() > 64 {
        return Err(SelectionError::InvalidProfile);
    }
    if profile == "." || profile == ".." {
        return Err(SelectionError::InvalidProfile);
    }
    // A single component: no separators, no control bytes, no leading dot run.
    if !profile
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(SelectionError::InvalidProfile);
    }
    // Belt and braces: the joined component must be exactly itself.
    let as_path = std::path::Path::new(profile);
    let mut comps = as_path.components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(c)), None) if c == std::ffi::OsStr::new(profile) => Ok(()),
        _ => Err(SelectionError::InvalidProfile),
    }
}

/// Why an explicit selection was rejected.
///
/// These are configuration errors, deliberately distinct from "credential
/// missing", and must never be converted into a silent fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionError {
    UnknownMode,
    PortableRequiresProfile,
    ProfileWithLegacyProvider,
    ProfileWithoutProvider,
    InvalidProfile,
}

impl SelectionError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownMode => "credential-profile-unknown-mode",
            Self::PortableRequiresProfile => "credential-profile-missing",
            Self::ProfileWithLegacyProvider => "credential-profile-unexpected",
            Self::ProfileWithoutProvider => "credential-provider-missing",
            Self::InvalidProfile => "credential-profile-invalid",
        }
    }
}

impl std::fmt::Display for SelectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for SelectionError {}

/// Boxed guard returned by the portable backend.
///
/// The inner `MutationGuard` is the frozen store's cross-process `flock` guard.
/// Holding it across read/merge/write/verification is exactly what the SDK
/// contract requires; it is never held across network work, and the store's
/// `get`/`set`/`remove` never re-acquire it.
/// The SDK provides a blanket `impl<T> TokenMutationGuard for T`, so any type
/// satisfies the marker trait automatically. An explicit impl would conflict
/// (E0119), so this wrapper deliberately has none; it is boxed as
/// `Box<dyn TokenMutationGuard>` by `mutation_lock`.
struct PortableGuard(
    // Holds the OS lock; intentionally unread. Dropping this releases the guard.
    #[allow(dead_code)] nexus_portable_credentials::MutationGuard,
);

/// A real `TokenBackend` backed by the portable encrypted store.
pub struct PortableBackend {
    store: Arc<PortableCredentialStore>,
    root: std::path::PathBuf,
    write_ready: bool,
}

impl std::fmt::Debug for PortableBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never expose the root path or the profile in a form that could leak
        // stored values; the diagnosis code is enough.
        f.write_str("PortableBackend")
    }
}

impl PortableBackend {
    /// Open the portable store for an already-validated portable selection.
    ///
    /// Returns `SelectionError`-style failure rather than silently falling back
    /// when the selection is not portable.
    pub fn open(selection: &ProviderSelection, root: impl Into<std::path::PathBuf>) -> Result<Self, BackendOpenError> {
        if selection.mode != ProviderMode::Portable {
            return Err(BackendOpenError::NotPortable);
        }
        // The public struct can be built directly, so re-validate here rather than
        // trusting that `parse` ran.
        validate_profile_component(&selection.profile)
            .map_err(|_| BackendOpenError::Selection(SelectionError::InvalidProfile))?;
        let root_path = root.into();
        let options = StoreOptions {
            root: root_path.clone(),
            profile: selection.profile.clone(),
            lock_wait: std::time::Duration::from_secs(15),
        };
        // Safety validation precedes even metadata access. Opening/status never
        // claims a directory or writes through a caller-supplied path.
        let store = PortableCredentialStore::open(options).map_err(BackendOpenError::Store)?;
        verify_marker(&store, &root_path, &selection.profile)?;
        Ok(Self { store: Arc::new(store), root: root_path, write_ready: false })
    }

    /// Provision the empty profile explicitly (identity + directories).
    pub fn create(selection: &ProviderSelection, root: impl Into<std::path::PathBuf>) -> Result<Self, BackendOpenError> {
        if selection.mode != ProviderMode::Portable {
            return Err(BackendOpenError::NotPortable);
        }
        validate_profile_component(&selection.profile)
            .map_err(|_| BackendOpenError::Selection(SelectionError::InvalidProfile))?;
        let root_path = root.into();
        compose::prepare_profile_directory(&root_path)
            .map_err(|_| BackendOpenError::MarkerUnwritable)?;
        let mut backend = Self::open(selection, root_path.clone())?;
        {
            let _guard = backend.store.mutation_lock().map_err(BackendOpenError::Store)?;
            claim_marker(&backend.store, &root_path, &selection.profile)?;
        }
        // create() acquires the SAME lock itself. Never nest it under the marker
        // guard. A different cooperating profile cannot pass the binding above.
        backend.store = Arc::new(PortableCredentialStore::create(StoreOptions {
            root: root_path.clone(),
            profile: selection.profile.clone(),
            lock_wait: std::time::Duration::from_secs(15),
        }).map_err(BackendOpenError::Store)?);
        {
            let _guard = backend.store.mutation_lock().map_err(BackendOpenError::Store)?;
            verify_marker(&backend.store, &root_path, &selection.profile)?;
            // Exercise the ACTUAL encrypted publication/readback/removal path,
            // not an unrelated raw file. This reserved SDK-private key contains
            // no credential. Any failure stops composition before remote work.
            const PROBE: &str = "nexus-provider-write-readiness-v1";
            backend.store.set(PROBE, b"local-write-readiness-v1")
                .map_err(BackendOpenError::Store)?;
            backend.store.remove(PROBE).map_err(BackendOpenError::Store)?;
        }
        backend.write_ready = true;
        Ok(backend)
    }

    /// Non-secret provider status for UI/diagnostics.
    ///
    /// Validates the binding and durable key without changing the filesystem or
    /// returning credential bytes. Availability of a fresh profile is not
    /// authoritative credential absence: normal SDK composition first calls
    /// `create` to establish binding and actual encrypted write readiness.
    pub fn status(&self) -> ProviderStatus {
        if verify_marker(&self.store, &self.root, self.store.profile()).is_err() {
            return ProviderStatus::Unavailable;
        }
        // Ready requires the durable state to be usable. A probe on an entry that
        // this provider never writes says nothing about key validity, so it is not
        // used as the health signal any more.
        match self.store.durable_health() {
            DurableHealth::Unusable => ProviderStatus::Unavailable,
            // Absent/profile-without-data is an AVAILABILITY state, not evidence of
            // a stored credential; it is reported as ready-for-use without
            // provisioning anything.
            DurableHealth::Absent | DurableHealth::Unprovisioned | DurableHealth::Healthy => {
                ProviderStatus::Ready
            }
        }
    }

    /// Stable, payload-free diagnostic code for the current status.
    ///
    /// Never contains a path, an entry name or a stored value.
    pub fn status_code(&self) -> &'static str {
        if verify_marker(&self.store, &self.root, self.store.profile()).is_err() {
            return "credential-profile-mismatch";
        }
        match self.store.durable_health() {
            DurableHealth::Absent | DurableHealth::Unprovisioned => "credential-provider-ready",
            DurableHealth::Healthy => "credential-provider-ready",
            DurableHealth::Unusable => "credential-provider-unusable",
        }
    }
}

/// The refusal used when the durable store cannot vouch for absence.
///
/// Deliberately I/O-class so the SDK never mistakes it for `NotFound` and never
/// triggers remote device provisioning from an unreadable/corrupt profile.
fn unhealthy_store_error() -> TokenStoreError {
    TokenStoreError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "portable credential store is unusable; refusing to treat credentials as absent",
    ))
}

/// Coarse, non-secret provider state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderStatus {
    Ready,
    Unavailable,
}

impl ProviderStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Opening a portable backend can fail for configuration or store reasons.
#[derive(Debug)]
pub enum BackendOpenError {
    NotPortable,
    /// The selection itself is invalid (e.g. an unsafe profile component).
    Selection(SelectionError),
    /// An existing directory belongs to a different profile label. Refused rather
    /// than treated as empty or adopted.
    ProfileMismatch,
    /// The profile marker could not be recorded (permissions, full disk, …).
    MarkerUnwritable,
    Store(StoreError),
}

impl BackendOpenError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotPortable => "credential-provider-not-portable",
            Self::Selection(e) => e.code(),
            Self::ProfileMismatch => "credential-profile-mismatch",
            Self::MarkerUnwritable => "credential-profile-marker-unwritable",
            Self::Store(e) => e.diagnostic_code(),
        }
    }
}

impl std::fmt::Display for BackendOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for BackendOpenError {}

/// Map a store failure onto the SDK error type.
///
/// **Invariant:** key material problems are never reported as `NotFound`.
/// `NotFound` is produced *only* by `get` returning `Ok(None)`, which the SDK
/// itself converts when the key is genuinely absent — matching how the legacy
/// keychain backend reports an absent entry.
/// Plain metadata marker recording which profile a directory belongs to.
///
/// This is an **identity binding**, not a secret and not a security boundary: a
/// same-UID attacker who can edit the directory can rewrite it (that threat is
/// outside the accepted model). Its job is narrower and important — it stops a
/// *cooperating* caller from opening profile A's directory under label B and then
/// treating "no record under B's hash" as an authoritative absence, which the SDK
/// would turn into device `NotFound` and remote registration.
pub const PROFILE_MARKER_FILE: &str = "profile.marker";

fn read_marker(root: &std::path::Path) -> Result<Option<String>, BackendOpenError> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = match std::fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(root.join(PROFILE_MARKER_FILE)) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(BackendOpenError::ProfileMismatch),
    };
    let meta = file.metadata().map_err(|_| BackendOpenError::ProfileMismatch)?;
    if !meta.is_file() || meta.len() > 64 || meta.uid() != unsafe { libc::geteuid() } {
        return Err(BackendOpenError::ProfileMismatch);
    }
    let mut bytes = Vec::new();
    file.take(65).read_to_end(&mut bytes).map_err(|_| BackendOpenError::ProfileMismatch)?;
    let value = String::from_utf8(bytes).map_err(|_| BackendOpenError::ProfileMismatch)?;
    validate_profile_component(&value).map_err(|_| BackendOpenError::ProfileMismatch)?;
    Ok(Some(value))
}

// The caller has already validated the stable root and HOLDS the store's global
// mutation guard. Exclusive temp creation refuses stale files/links; rename is
// ordinary cooperative publication, not an independently no-clobber primitive.
fn write_marker(root: &std::path::Path, profile: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = root.join(".profile.marker.tmp");
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true)
        .mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
    let result = (|| {
        file.write_all(profile.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, root.join(PROFILE_MARKER_FILE))?;
        std::fs::File::open(root)?.sync_all()
    })();
    if result.is_err() {
        // Only our exclusively created temporary file, never an existing marker.
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn verify_marker(store: &PortableCredentialStore, root: &std::path::Path, profile: &str) -> Result<(), BackendOpenError> {
    match read_marker(root)? {
        Some(existing) if existing == profile => Ok(()),
        Some(_) => Err(BackendOpenError::ProfileMismatch),
        None if matches!(store.durable_health(), DurableHealth::Absent | DurableHealth::Unprovisioned) => {
            match std::fs::symlink_metadata(root.join("identity.key")) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                _ => Err(BackendOpenError::ProfileMismatch),
            }
        },
        // Missing metadata over initialized/foreign/unreadable data is NOT an
        // invitation to adopt it or provision a new remote device.
        None => Err(BackendOpenError::ProfileMismatch),
    }
}

/// Only called while the EXISTING store mutation guard is held.
fn claim_marker(store: &PortableCredentialStore, root: &std::path::Path, profile: &str) -> Result<(), BackendOpenError> {
    verify_marker(store, root, profile)?;
    if read_marker(root)?.is_none() {
        write_marker(root, profile).map_err(|_| BackendOpenError::MarkerUnwritable)?;
    }
    Ok(())
}

/// Test-visible entry point to the REAL mapping used by this backend.
///
/// Exposed so tests assert the mapping the product actually applies instead of
/// re-implementing (and silently diverging from) it.
#[doc(hidden)]
pub fn map_store_error_for_test(error: StoreError) -> TokenStoreError {
    map_store_error(error)
}

fn map_store_error(error: StoreError) -> TokenStoreError {
    match error.kind() {
        // Key missing/corrupt/unsafe layout: these must NOT look like "no device
        // registered", or the SDK would provision a new device over the network.
        ErrorKind::KeyMissing
        | ErrorKind::KeyInvalid
        | ErrorKind::UnsafeLayout
        | ErrorKind::AuthenticationFailed
        | ErrorKind::CorruptRecord => TokenStoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            error.kind().diagnostic_code(),
        )),
        ErrorKind::InvalidInput => {
            TokenStoreError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid credential request"))
        }
        ErrorKind::Unavailable => TokenStoreError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "portable credential store unavailable",
        )),
        ErrorKind::CommitFailed | ErrorKind::LockUnavailable | ErrorKind::EngineUnavailable | ErrorKind::Io => {
            TokenStoreError::Io(std::io::Error::other(error.kind().diagnostic_code()))
        }
        // `ErrorKind` is `#[non_exhaustive]`: any future variant also maps to a
        // non-NotFound I/O-class error, never to "no device registered".
        _ => TokenStoreError::Io(std::io::Error::other(error.kind().diagnostic_code())),
    }
}

impl TokenBackend for PortableBackend {
    fn supports_saved_players(&self) -> bool { true }

    /// Cross-process guard. Overrides the SDK's process-local default, as the
    /// trait requires for a persistent backend shared by CLI and service.
    fn mutation_lock(&self) -> Result<Box<dyn TokenMutationGuard + '_>, TokenStoreError> {
        let guard = self.store.mutation_lock().map_err(map_store_error)?;
        claim_marker(&self.store, &self.root, self.store.profile())
            .map_err(|_| unhealthy_store_error())?;
        Ok(Box::new(PortableGuard(guard)))
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, TokenStoreError> {
        // Absence is authoritative ONLY when the durable state vouches for it.
        //
        // Without this check an absent `dev_license` in a profile whose key is
        // missing/corrupt would return `Ok(None)`; the SDK turns that into
        // `TokenStoreError::NotFound`, and `ensure_device_credentials` would then
        // provision a NEW device over the network. Error mapping cannot help when
        // no error is emitted, so the refusal has to happen here.
        verify_marker(&self.store, &self.root, self.store.profile())
            .map_err(|_| unhealthy_store_error())?;
        match self.store.durable_health() {
            DurableHealth::Healthy => {}
            // The last record may legitimately have been removed. This state
            // still validates a present key; only a write-prepared instance may
            // turn that empty initialized profile into authoritative absence.
            DurableHealth::Unprovisioned if self.write_ready => {}
            _ => return Err(unhealthy_store_error()),
        }
        let value = self.store.get(key).map_err(map_store_error)?;
        if value.is_none() && !self.write_ready {
            // A read-only open cannot authorize remote provisioning from absence.
            // Normal CLI AND service composition first completes create/probe.
            return Err(unhealthy_store_error());
        }
        Ok(value)
    }

    fn set(&self, key: &str, value: &[u8]) -> Result<(), TokenStoreError> {
        verify_marker(&self.store, &self.root, self.store.profile())
            .map_err(|_| unhealthy_store_error())?;
        self.store.set(key, value).map_err(map_store_error)
    }

    fn remove(&self, key: &str) -> Result<(), TokenStoreError> {
        verify_marker(&self.store, &self.root, self.store.profile())
            .map_err(|_| unhealthy_store_error())?;
        self.store.remove(key).map_err(map_store_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_parsing_is_explicit_and_bounded() {
        assert!(ProviderSelection::parse(None, None).unwrap().is_none());
        assert_eq!(
            ProviderSelection::parse(Some("portable"), Some("acct-a")).unwrap(),
            Some(ProviderSelection { mode: ProviderMode::Portable, profile: "acct-a".into() })
        );
        assert_eq!(
            ProviderSelection::parse(Some("legacy"), None).unwrap().map(|s| s.is_legacy()),
            Some(true)
        );
        // Rejections, never silent fallbacks.
        assert_eq!(ProviderSelection::parse(Some("portable"), None), Err(SelectionError::PortableRequiresProfile));
        assert_eq!(ProviderSelection::parse(Some("legacy"), Some("x")), Err(SelectionError::ProfileWithLegacyProvider));
        assert_eq!(ProviderSelection::parse(None, Some("x")), Err(SelectionError::ProfileWithoutProvider));
        assert_eq!(ProviderSelection::parse(Some("nonsense"), None), Err(SelectionError::UnknownMode));
        assert_eq!(
            ProviderSelection::parse(Some("portable"), Some("../escape")),
            Err(SelectionError::InvalidProfile)
        );
    }
}
