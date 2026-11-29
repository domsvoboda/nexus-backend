//! Service composition for an explicitly selected portable credential provider.
//!
//! The service is spawned by its parent and takes no CLI arguments, so the
//! selection arrives as **captured configuration inherited from the parent**, via
//! two explicit variables:
//!
//! ```text
//! NEXUS_CREDENTIAL_STORE=portable | legacy     (absent => legacy, unchanged)
//! NEXUS_CREDENTIAL_PROFILE=<id>                (required with portable)
//! NEXUS_CREDENTIAL_ROOT=<private base dir>     (required with portable)
//! ```
//!
//! These are read ONCE here, BEFORE `xodus::secrets::init_secrets()` and before
//! any `TokenManager` exists. A malformed or partial selection is an error: the
//! service must never silently fall back to the system keyring, and a portable
//! selection never initialises or touches it.
//!
//! Nothing here reads or migrates an existing wallet or user profile.

// `pub use`: `main.rs` refers to `provider::Composition` in its match arms, so the
// re-export must be public (a private `use` is not visible to the parent module).
pub use xodus_portable_provider::compose::Composition;
use xodus_portable_provider::{ProviderSelection, SelectionError};

/// Variable names (shared with the spawning host).
pub const ENV_CREDENTIAL_STORE: &str = "NEXUS_CREDENTIAL_STORE";
pub const ENV_CREDENTIAL_PROFILE: &str = "NEXUS_CREDENTIAL_PROFILE";
pub const ENV_CREDENTIAL_ROOT: &str = "NEXUS_CREDENTIAL_ROOT";

/// A provider selection plus, for portable, its private profile root.
#[derive(Debug)]
pub struct ResolvedSelection {
    pub selection: ProviderSelection,
    pub root: Option<std::path::PathBuf>,
}

/// Read and validate the inherited configuration.
///
/// Absent provider variable => `None` (caller keeps the original keychain path).
pub fn resolve_environment(
    get: impl Fn(&str) -> Option<String>,
) -> Result<Option<ResolvedSelection>, ServiceProviderError> {
    // A TRULY ABSENT variable keeps the legacy default (compatibility). A PRESENT
    // but empty value is malformed configuration and must be rejected, not folded
    // into "absent" — otherwise a broken tuple silently reverts to the legacy
    // keychain instead of failing closed.
    let raw_mode = present_or_absent(&get, ENV_CREDENTIAL_STORE)?;
    let raw_profile = present_or_absent(&get, ENV_CREDENTIAL_PROFILE)?;
    let raw_root = present_or_absent(&get, ENV_CREDENTIAL_ROOT)?;

    let selection = match ProviderSelection::parse(raw_mode.as_deref(), raw_profile.as_deref()) {
        Ok(Some(selection)) => selection,
        Ok(None) => {
            // No provider variable: the caller must run the original path. A root
            // or profile without a provider is an ambiguous configuration.
            if raw_root.is_some() {
                return Err(ServiceProviderError::Selection(SelectionError::ProfileWithoutProvider));
            }
            return Ok(None);
        }
        Err(error) => return Err(ServiceProviderError::Selection(error)),
    };

    if selection.is_legacy() {
        if raw_root.is_some() {
            return Err(ServiceProviderError::UnexpectedRoot);
        }
        return Ok(Some(ResolvedSelection { selection, root: None }));
    }

    // Portable requires an explicit, caller-supplied private root.
    let Some(root) = raw_root else {
        return Err(ServiceProviderError::MissingRoot);
    };
    Ok(Some(ResolvedSelection {
        selection,
        root: Some(std::path::PathBuf::from(root)),
    }))
}

/// Distinguish a genuinely absent variable from a present-but-empty one.
///
/// Present-and-empty is malformed configuration and is rejected explicitly.
fn present_or_absent(
    get: &impl Fn(&str) -> Option<String>,
    name: &str,
) -> Result<Option<String>, ServiceProviderError> {
    match get(name) {
        None => Ok(None),
        Some(value) if value.is_empty() => Err(ServiceProviderError::PresentEmpty),
        Some(value) => Ok(Some(value)),
    }
}

/// Compose from the real process environment.
/// Marker used when a variable is present but not valid Unicode.
const NON_UNICODE: &str = "\u{0}invalid";

pub fn compose_from_environment() -> Result<Composition, ServiceProviderError> {
    // `var_os` (not `var(..).ok()`) so a present non-Unicode value is rejected as
    // malformed instead of being silently erased into "absent".
    let lookup = |name: &str| -> Option<String> {
        match std::env::var_os(name) {
            None => None,
            Some(value) => Some(value.into_string().unwrap_or_else(|_| NON_UNICODE.to_owned())),
        }
    };
    if [ENV_CREDENTIAL_STORE, ENV_CREDENTIAL_PROFILE, ENV_CREDENTIAL_ROOT]
        .iter()
        .any(|name| lookup(name).as_deref() == Some(NON_UNICODE))
    {
        return Err(ServiceProviderError::NonUnicode);
    }
    match resolve_environment(lookup)? {
        None => Ok(Composition::LegacyKeychain),
        Some(ResolvedSelection { selection, root }) if selection.is_legacy() => {
            let _ = root;
            Ok(Composition::LegacyKeychain)
        }
        Some(ResolvedSelection { selection, root }) => {
            let root = root.ok_or(ServiceProviderError::MissingRoot)?;
            let profile_root = xodus_portable_provider::compose::profile_root(&root, &selection.profile)
                .map_err(ServiceProviderError::Selection)?;
            xodus_portable_provider::compose::compose(&selection, profile_root)
                .map_err(ServiceProviderError::Backend)
        }
    }
}

/// Why the inherited configuration could not be used. Never falls back.
#[derive(Debug)]
pub enum ServiceProviderError {
    Selection(SelectionError),
    /// A provider variable was present but empty.
    PresentEmpty,
    /// A provider variable was present but not valid Unicode.
    NonUnicode,
    MissingRoot,
    UnexpectedRoot,
    Backend(xodus_portable_provider::BackendOpenError),
}

impl ServiceProviderError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Selection(e) => e.code(),
            Self::PresentEmpty => "credential-config-empty",
            Self::NonUnicode => "credential-config-non-unicode",
            Self::MissingRoot => "credential-root-missing",
            Self::UnexpectedRoot => "credential-root-unexpected",
            Self::Backend(e) => e.code(),
        }
    }
}

impl std::fmt::Display for ServiceProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for ServiceProviderError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> =
            pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        move |k: &str| map.get(k).cloned()
    }

    /// S3: a PRESENT but empty value is malformed configuration, not "absent".
    #[test]
    fn present_empty_value_is_rejected_not_reclassified_as_absent() {
        assert_eq!(
            resolve_environment(env(&[(ENV_CREDENTIAL_STORE, "")])).unwrap_err().code(),
            "credential-config-empty"
        );
        assert_eq!(
            resolve_environment(env(&[(ENV_CREDENTIAL_STORE, "portable"), (ENV_CREDENTIAL_PROFILE, "")]))
                .unwrap_err()
                .code(),
            "credential-config-empty"
        );
    }

    #[test]
    fn absent_provider_means_legacy_and_unchanged() {
        assert!(resolve_environment(env(&[])).unwrap().is_none());
    }

    #[test]
    fn portable_requires_root_and_profile() {
        assert_eq!(
            resolve_environment(env(&[(ENV_CREDENTIAL_STORE, "portable")])).unwrap_err().code(),
            "credential-profile-missing"
        );
        assert_eq!(
            resolve_environment(env(&[(ENV_CREDENTIAL_STORE, "portable"), (ENV_CREDENTIAL_PROFILE, "p")]))
                .unwrap_err()
                .code(),
            "credential-root-missing"
        );
        let resolved = resolve_environment(env(&[
            (ENV_CREDENTIAL_STORE, "portable"),
            (ENV_CREDENTIAL_PROFILE, "p"),
            (ENV_CREDENTIAL_ROOT, "/tmp/x"),
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(resolved.root.unwrap(), std::path::PathBuf::from("/tmp/x"));
    }

    #[test]
    fn partial_or_mismatched_configuration_is_refused() {
        assert_eq!(
            resolve_environment(env(&[(ENV_CREDENTIAL_PROFILE, "p")])).unwrap_err().code(),
            "credential-provider-missing"
        );
        assert_eq!(
            resolve_environment(env(&[
                (ENV_CREDENTIAL_STORE, "legacy"),
                (ENV_CREDENTIAL_ROOT, "/tmp/x"),
            ]))
            .unwrap_err()
                .code(),
            "credential-root-unexpected"
        );
        assert_eq!(
            resolve_environment(env(&[(ENV_CREDENTIAL_STORE, "bogus")])).unwrap_err().code(),
            "credential-profile-unknown-mode"
        );
    }
}
