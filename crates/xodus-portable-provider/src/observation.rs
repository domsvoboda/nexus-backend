//! A local account projection, not a TokenManager for login or provisioning.
use super::{map_store_error, read_marker, unhealthy_store_error, PortableBackend};
use nexus_portable_credentials::{DurableHealth, MutationGuard, PortableCredentialStore};
use std::sync::Arc;
use xodus::{models::secrets::User, tokens::{backend::MemoryBackend, store::{TokenBackend, TokenStoreError}, TokenManager}};

// Private to this one projection. The store guard covers the SDK's entire read,
// including the legacy lookup; the SDK's default process guard is not its only lock.
struct Observation {
    store: Arc<PortableCredentialStore>,
    _guard: MutationGuard,
}
impl TokenBackend for Observation {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, TokenStoreError> {
        self.store.get(key).map_err(map_store_error)
    }
    fn set(&self, _: &str, _: &[u8]) -> Result<(), TokenStoreError> { Err(unhealthy_store_error()) }
    fn remove(&self, _: &str) -> Result<(), TokenStoreError> { Err(unhealthy_store_error()) }
}

impl PortableBackend {
    /// Inspect both local account roles. Never return a manager that could use
    /// the absence of an account record to provision a device or overwrite it.
    pub fn observed_users(selection: &super::ProviderSelection, root: std::path::PathBuf) -> Result<(Option<User>, Option<User>), TokenStoreError> {
        super::compose::inspect_profile_ancestry(&root, false).map_err(|_| unhealthy_store_error())?;
        let backend = Self::open(selection, root).map_err(|_| unhealthy_store_error())?;
        let Some(guard) = backend.store.observation_lock().map_err(map_store_error)? else {
            return Ok((None, None));
        };
        if read_marker(&backend.root).map_err(|_| unhealthy_store_error())?.as_deref() != Some(backend.store.profile())
            || !matches!(backend.store.durable_health(), DurableHealth::Healthy | DurableHealth::Unprovisioned) {
            return Err(unhealthy_store_error());
        }
        let observed = Observation { store: backend.store, _guard: guard };
        TokenManager::new(Arc::new(observed), Arc::new(MemoryBackend::default())).account_users()
    }
}
