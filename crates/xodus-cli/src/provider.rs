//! CLI composition for an explicitly selected portable credential provider.
//!
//! Thin by design: all policy lives in the `xodus-portable-provider` crate so the
//! pinned CLI source changes stay minimal and reviewable. This file only exists so
//! `main.rs` can select and compose a provider with a couple of calls.
//!
//! Runs BEFORE `xodus::secrets::init_secrets()` and before any `TokenManager` is
//! built, so a portable selection never initialises, touches or falls back to the
//! system keyring. Unknown values are rejected; there is no environment variable
//! that silently changes the provider.

pub use xodus_portable_provider::compose::{status_json, Composition};
pub use xodus_portable_provider::{ProviderSelection, SelectionError};

/// Parse `--credential-store <legacy|portable>` and `--profile <id>`.
///
/// `Ok(None)` means no provider flag was supplied: the caller keeps the original
/// keychain path untouched.
pub fn select(
    credential_store: Option<&str>,
    profile: Option<&str>,
) -> Result<Option<ProviderSelection>, SelectionError> {
    ProviderSelection::parse(credential_store, profile)
}

/// Compose the token manager for an explicit portable selection.
///
/// On failure the error is returned and the caller must NOT fall back to the
/// legacy keychain.
pub fn compose(
    selection: &ProviderSelection,
    root: std::path::PathBuf,
) -> Result<Composition, xodus_portable_provider::BackendOpenError> {
    xodus_portable_provider::compose::compose(selection, root)
}

/// Private profile root for a portable profile under a caller-supplied base.
pub fn profile_root(
    base: &std::path::Path,
    profile: &str,
) -> Result<std::path::PathBuf, SelectionError> {
    xodus_portable_provider::compose::profile_root(base, profile)
}

/// The validated provider/profile/base tuple captured once at startup.
///
/// This is the single source of truth the CLI applies to every child Command, so a
/// descendant service cannot silently fall back to legacy or inherit a stale
/// unrelated selection from the ambient environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedProvider {
    /// Full private profile directory (already validated and joined).
    pub profile_root: std::path::PathBuf,
    /// Base directory the profile lives under (reconciled explicitly).
    pub base: std::path::PathBuf,
    /// Validated profile component.
    pub profile: String,
}

impl CapturedProvider {
    /// Build from a validated selection and base. Fails for unsafe components.
    pub fn new(
        selection: &ProviderSelection,
        base: std::path::PathBuf,
    ) -> Result<Self, SelectionError> {
        let profile_root = profile_root(&base, &selection.profile)?;
        Ok(Self { profile_root, base, profile: selection.profile.clone() })
    }

    /// Apply this captured tuple to a child command, reconciling the old one.
    ///
    /// Sets the portable selection and removes any other provider variable, so
    /// there is exactly one revalidated tuple rather than a merged/stale one. This
    /// inspects a constructed `Command`; it does not mutate the global process
    /// environment.
    pub fn apply_to(&self, command: &mut std::process::Command) {
        // Remove first, then set, so any value inherited through `Command`'s
        // environment resolution cannot survive as a merged/stale tuple.
        Self::clear_from(command);
        command
            .env(ENV_CREDENTIAL_STORE, "portable")
            .env(ENV_CREDENTIAL_PROFILE, &self.profile)
            .env(ENV_CREDENTIAL_ROOT, &self.base);
        // `profile_root` is the canonical full path; the service re-derives it from
        // (root, profile) with the same validator, so the two agree by construction.
        debug_assert_eq!(
            self.profile_root,
            self.base.join("credential-profiles").join(&self.profile)
        );
    }

    /// The exact (name, value) pairs this provider exports to a child.
    ///
    /// Exposed so a test can inspect the CONSTRUCTED child environment rather than
    /// relying on the debug_assert inside `apply_to`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn exported_env(&self) -> [(&'static str, String); 3] {
        [
            (ENV_CREDENTIAL_STORE, "portable".to_owned()),
            (ENV_CREDENTIAL_PROFILE, self.profile.clone()),
            (ENV_CREDENTIAL_ROOT, self.base.display().to_string()),
        ]
    }

    /// Explicitly CLEAR any inherited provider selection, for child modes that must
    /// not run under a provider the user did not choose (legacy default applies).
    pub fn clear_from(command: &mut std::process::Command) {
        command
            .env_remove(ENV_CREDENTIAL_STORE)
            .env_remove(ENV_CREDENTIAL_PROFILE)
            .env_remove(ENV_CREDENTIAL_ROOT);
    }
}

/// Environment variable names shared with the service resolver.
pub const ENV_CREDENTIAL_STORE: &str = "NEXUS_CREDENTIAL_STORE";
pub const ENV_CREDENTIAL_PROFILE: &str = "NEXUS_CREDENTIAL_PROFILE";
pub const ENV_CREDENTIAL_ROOT: &str = "NEXUS_CREDENTIAL_ROOT";

/// The provider modes this build accepts for `--credential-store`.
///
/// Kept in sync with [`ProviderSelection::parse`] and asserted by
/// `supported_modes_are_accepted_by_parse`.
pub const SUPPORTED_MODES: &str = "legacy|portable";

#[cfg(test)]
mod tests {
    use super::*;
    use xodus_portable_provider::ProviderMode;

    /// S3: the CONSTRUCTED child environment carries exactly the captured tuple,
    /// and an inherited conflicting tuple is reconciled away.
    #[test]
    fn child_environment_carries_exactly_the_captured_selection() {
        let selection = ProviderSelection::parse(Some("portable"), Some("acct-a"))
            .unwrap()
            .unwrap();
        let captured = CapturedProvider::new(&selection, std::path::PathBuf::from("/base"))
            .expect("valid component");

        let mut command = std::process::Command::new("true");
        // Simulate a stale ambient tuple inherited by the child.
        command
            .env(ENV_CREDENTIAL_STORE, "portable")
            .env(ENV_CREDENTIAL_PROFILE, "stale-b")
            .env(ENV_CREDENTIAL_ROOT, "/stale");
        captured.apply_to(&mut command);

        let pairs: Vec<(String, Option<String>)> = command
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        let get = |name: &str| {
            pairs
                .iter()
                .find(|(k, _)| k == name)
                .and_then(|(_, v)| v.clone())
        };
        // Exactly the captured values; the stale profile must not survive.
        assert_eq!(get(ENV_CREDENTIAL_STORE).as_deref(), Some("portable"));
        assert_eq!(get(ENV_CREDENTIAL_PROFILE).as_deref(), Some("acct-a"));
        assert_eq!(get(ENV_CREDENTIAL_ROOT).as_deref(), Some("/base"));
        // The exported tuple matches what was applied.
        for (name, value) in captured.exported_env() {
            assert_eq!(get(name).as_deref(), Some(value.as_str()), "{name}");
        }
    }

    /// S3: a child that must not inherit a provider gets an explicitly cleared env.
    #[test]
    fn child_environment_can_be_cleared_explicitly() {
        let mut command = std::process::Command::new("true");
        command.env(ENV_CREDENTIAL_STORE, "portable").env(ENV_CREDENTIAL_PROFILE, "a");
        CapturedProvider::clear_from(&mut command);
        // `Command::get_envs` reports an explicitly removed variable as an entry
        // whose value is `None` (verified against std behaviour), which is exactly
        // the "explicitly cleared, do not inherit" intent. An absent-from-iterator
        // assertion would be wrong.
        let entries: Vec<(String, Option<String>)> = command
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        for name in [ENV_CREDENTIAL_STORE, ENV_CREDENTIAL_PROFILE, ENV_CREDENTIAL_ROOT] {
            let entry = entries.iter().find(|(k, _)| k == name);
            match entry {
                // Explicitly removed: cleared rather than inherited.
                Some((_, None)) => {}
                // Not mentioned at all is also acceptable (nothing to inherit).
                None => {}
                Some((_, Some(value))) => panic!("{name} must not carry a value, got {value:?}"),
            }
        }
    }

    /// S2: `.` and `..` are rejected as profile components at the boundary.
    #[test]
    fn dot_components_are_rejected() {
        assert!(ProviderSelection::parse(Some("portable"), Some(".")).is_err());
        assert!(ProviderSelection::parse(Some("portable"), Some("..")).is_err());
        assert!(CapturedProvider::new(
            &ProviderSelection { mode: ProviderMode::Portable, profile: "..".into() },
            std::path::PathBuf::from("/base")
        )
        .is_err());
        assert!(profile_root(std::path::Path::new("/base"), "..").is_err());
        // An ordinary label still works.
        assert!(profile_root(std::path::Path::new("/base"), "acct-a").is_ok());
    }

    #[test]
    fn supported_modes_are_accepted_by_parse() {
        for mode in SUPPORTED_MODES.split('|') {
            // `legacy` needs no profile; `portable` does. Both must parse.
            let parsed = if mode == "portable" {
                select(Some(mode), Some("p"))
            } else {
                select(Some(mode), None)
            };
            assert!(parsed.unwrap().is_some(), "{mode} must be accepted");
        }
        // Anything outside the list is rejected rather than silently defaulted.
        assert!(select(Some("bogus"), None).is_err());
    }
}
