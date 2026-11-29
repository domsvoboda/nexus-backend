//! Composition helpers: how a host process (CLI or service) turns an explicit
//! provider/profile selection into a `TokenManager`.
//!
//! This module exists so the host integrations stay **thin**. The vendored CLI and
//! service files only add the flags, call [`compose`], and either keep the legacy
//! path or use the portable manager. All of the policy lives here:
//!
//! * selection is parsed and validated before any global keychain init;
//! * a refused selection is an error, never a silent fallback;
//! * the portable provider never consults the system keyring.

use std::sync::Arc;

use xodus::tokens::TokenManager;
use xodus::tokens::backend::MemoryBackend;
use xodus::tokens::store::TokenBackend;

use crate::{BackendOpenError, PortableBackend, ProviderMode, ProviderSelection};

/// What a host process must do for the current invocation.
pub enum Composition {
    /// Original behaviour: `init_secrets()` + `TokenManager::with_keychain_and_memory()`.
    ///
    /// Returned only for an explicit `legacy` selection or when no selection was
    /// made at all, preserving production behaviour exactly.
    LegacyKeychain,
    /// Portable encrypted provider, already opened and composed.
    Portable {
        tokens: TokenManager,
        status_code: &'static str,
    },
}

impl std::fmt::Debug for Composition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LegacyKeychain => f.write_str("Composition::LegacyKeychain"),
            Self::Portable { status_code, .. } => f
                .debug_struct("Composition::Portable")
                .field("status_code", status_code)
                .finish_non_exhaustive(),
        }
    }
}

/// Compose a token manager for an explicit selection.
///
/// `root` is the caller-supplied private profile directory for `selection.profile`;
/// it must be a trusted, stable path (the frozen store's documented precondition).
/// Callers use [`profile_root`] to place it under their own private profile root.
pub fn compose(selection: &ProviderSelection, root: std::path::PathBuf) -> Result<Composition, BackendOpenError> {
    match selection.mode {
        ProviderMode::LegacyKeychain => Ok(Composition::LegacyKeychain),
        ProviderMode::Portable => {
            // This is NORMAL operation composition, shared by CLI AND service.
            // Establish binding/key/actual encrypted write readiness before a
            // TokenManager can turn device absence into remote registration.
            // Read-only provider status uses PortableBackend::open instead.
            let backend = PortableBackend::create(selection, root)?;
            let status_code = backend.status_code();
            let tokens = TokenManager::new(
                Arc::new(backend) as Arc<dyn TokenBackend>,
                Arc::new(MemoryBackend::default()),
            );
            Ok(Composition::Portable { tokens, status_code })
        }
    }
}

/// Resolve a private profile root for a portable profile.
///
/// Nothing here invents a production path: the caller supplies its own private
/// base directory (the launcher profile, or a test scratch dir).
/// Resolve the private profile directory for `profile` under `base`.
///
/// Returns an error for an unsafe component. A `debug_assert`-only check would
/// disappear in release builds and leave the escape open, so validation is
/// unconditional here — the name is a real path join.
pub fn profile_root(
    base: &std::path::Path,
    profile: &str,
) -> Result<std::path::PathBuf, crate::SelectionError> {
    crate::validate_profile_component(profile)?;
    Ok(base.join("credential-profiles").join(profile))
}

/// Create only the authorized private directory ancestry. Normal composition
/// additionally uses the store's real encrypted publication/removal as its write
/// readiness proof. Status never calls either path. Existing components are
/// inspected, never chmodded or followed through links; the caller still owns
/// the documented trusted/stable-parent precondition (not a same-UID sandbox).
pub(crate) fn prepare_profile_directory(root: &std::path::Path) -> std::io::Result<()> {
    inspect_profile_ancestry(root, true)
}

pub(crate) fn inspect_profile_ancestry(root: &std::path::Path, create: bool) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    use std::path::Component;
    if !root.is_absolute() || root.components().any(|part| !matches!(part, Component::RootDir | Component::Normal(_))) {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid private root"));
    }
    let mut current = std::path::PathBuf::new();
    for part in root.components() {
        current.push(part.as_os_str());
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Err(std::io::Error::other("credential ancestry is not a directory")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if !create { return Ok(()); }
                std::fs::DirBuilder::new().mode(0o700).create(&current)?;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub fn prepare_private_ancestry(base: &std::path::Path, profile: &str) -> std::io::Result<std::path::PathBuf> {
    let root = profile_root(base, profile)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid profile component"))?;
    prepare_profile_directory(&root)?;
    Ok(root)
}

/// Non-secret provider status as versioned JSON.
///
/// Contains only a state label and a stable diagnostic code: no credential
/// values, no profile contents, no paths and no key material.
pub fn status_json(status_code: &str) -> String {
    let ready = status_code == "credential-provider-ready";
    format!(
        "{{\"schema\":1,\"provider\":\"portable\",\"state\":\"{}\",\"code\":\"{}\"}}",
        if ready { "ready" } else { "unavailable" },
        status_code
    )
}
