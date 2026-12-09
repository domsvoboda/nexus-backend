//! This role-specific vault lives in the same encrypted profile, under a
//! distinct key. Old readers of user-accounts-v2 keep their exact schema.
use super::*;

const KEY: &str = "saved-xbox-players-v1";
// Match the portable provider's single encrypted value limit.
const MAX_VAULT_BYTES: usize = 64 * 1024;

#[derive(Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedPlayerStatus {
    enabled: bool,
    accounts: Vec<String>,
    active: Option<String>,
    store: Option<String>,
    scope: Option<String>,
}

impl SavedPlayerStatus {
    pub fn scope(&self) -> Option<&str> { self.scope.as_deref() }
    pub fn accounts(&self) -> &[String] { &self.accounts }
    pub fn active(&self) -> Option<&str> { self.active.as_deref() }
    pub fn store(&self) -> Option<&str> { self.store.as_deref() }
}

pub enum SavedPlayerAction<'a> {
    Enable,
    Use(&'a str),
    Forget(&'a str),
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Vault {
    schema: u32,
    revision: String,
    players: BTreeMap<String, Credentials>,
}

fn name(slot: &Slot) -> Option<&str> {
    slot.credentials.as_ref()?.user.as_ref().map(|u| u.username.as_str())
}

fn restorable(c: &Credentials) -> bool {
    c.authenticated && c.user.as_ref().is_some_and(|u| u.username.len()<=128 && u.username.trim()==u.username)
        && c.tokens.get(PASSPORT_STS).is_some_and(|token| {
            matches!(token,Token::Legacy(ticket) if !ticket.token.is_empty())
                && crate::tokens::session::state(token, chrono::Utc::now()) != crate::tokens::session::State::Invalid
        })
    // An expired but structurally valid ticket can still be renewed via the
    // existing Xbox Silent flow. A local switch is not proof of online validity.
}

impl Vault {
    fn new() -> Self { Self { schema: 1, revision: epoch(), players: BTreeMap::new() } }

    fn validate(&self) -> Result<(), TokenStoreError> {
        if self.schema != 1 || self.players.len() > MAX_SAVED || uuid::Uuid::parse_str(&self.revision).is_err() {
            return Err(invalid());
        }
        for (name, c) in &self.players {
            c.validate()?;
            if !c.authenticated || c.user.as_ref().map(|u| &u.username) != Some(name) {
                return Err(invalid());
            }
        }
        Ok(())
    }

    fn remember(&mut self, c: &Credentials) -> Result<(), TokenStoreError> {
        c.validate()?;
        if !restorable(c) { return Err(TokenStoreError::SavedPlayerSignInRequired); }
        let u = c.user.as_ref().filter(|_| c.authenticated).ok_or_else(invalid)?;
        if self.players.get(&u.username).and_then(|c| c.user.as_ref()).is_some_and(|old| old.puid != u.puid) {
            return Err(TokenStoreError::AccountConflict);
        }
        if !self.players.contains_key(&u.username) && self.players.len() == MAX_SAVED {
            return Err(TokenStoreError::SavedPlayerCapacity);
        }
        self.players.insert(u.username.clone(), c.clone());
        Ok(())
    }
}

fn scope(s: &Accounts, vault: Option<&Vault>) -> String {
    format!("{}:{}:{}", s.store.epoch, s.player.epoch, vault.map_or("none", |v| v.revision.as_str()))
}

fn projection(s: Option<&Accounts>, vault: Option<&Vault>) -> SavedPlayerStatus {
    let active = s.and_then(|s| name(&s.player)).map(str::to_owned);
    let store = s.and_then(|s| name(&s.store)).map(str::to_owned);
    SavedPlayerStatus {
        enabled: vault.is_some(),
        accounts: vault.into_iter().flat_map(|v| v.players.keys().cloned()).collect(),
        active,
        store,
        scope: s.map(|s| scope(s, vault)),
    }
}

impl TokenManager {
    fn read_players_unlocked(&self) -> Result<Option<Vault>, TokenStoreError> {
        if !self.persistent.supports_saved_players() { return Ok(None); }
        let Some(bytes) = self.persistent.get(KEY)? else { return Ok(None); };
        if bytes.len() > MAX_VAULT_BYTES { return Err(invalid()); }
        let vault: Vault = serde_json::from_slice(&bytes)?;
        vault.validate()?;
        Ok(Some(vault))
    }

    fn write_players_unlocked(&self, vault: &mut Vault) -> Result<(), TokenStoreError> {
        vault.revision = epoch();
        vault.validate()?;
        let bytes = serde_json::to_vec(vault)?;
        if bytes.len() > MAX_VAULT_BYTES { return Err(TokenStoreError::SavedPlayerCapacity); }
        Self::write_verified(&*self.persistent, KEY, &bytes)
    }

    pub(super) fn remember_player_login_unlocked(&self, s: &Accounts, next: &Credentials) -> Result<(), TokenStoreError> {
        let Some(mut vault) = self.read_players_unlocked()? else { return Ok(()); };
        if let Some(old) = s.player.credentials.as_ref().filter(|c|restorable(c)) { vault.remember(old)?; }
        vault.remember(next)?;
        // A failed active-slot commit cannot activate the new identity. At
        // most the already authenticated new player is available in the vault.
        self.write_players_unlocked(&mut vault)
    }

    pub(super) fn keep_departing_player_unlocked(&self, s: &Accounts) -> Result<(), TokenStoreError> {
        let Some(old) = s.player.credentials.as_ref().filter(|c|restorable(c)) else { return Ok(()); };
        let Some(mut vault) = self.read_players_unlocked()? else { return Ok(()); };
        vault.remember(old)?;
        self.write_players_unlocked(&mut vault)
    }

    pub fn saved_player_status(&self) -> Result<SavedPlayerStatus, TokenStoreError> {
        if !self.persistent.supports_saved_players() { return Err(invalid()); }
        let _guard = self.persistent_update()?;
        let state = self.existing_accounts_unlocked()?;
        let vault = self.read_players_unlocked()?;
        Ok(projection(state.as_ref(), vault.as_ref()))
    }

    /// Only the Xbox slot can be changed here. The expected scope includes both
    /// account epochs and the vault revision, checked under the encrypted-store
    /// mutation lock. Refreshing tokens does not invalidate this scope.
    pub fn manage_saved_player(&self, action: SavedPlayerAction<'_>, expected: &str) -> Result<SavedPlayerStatus, TokenStoreError> {
        if !self.persistent.supports_saved_players() { return Err(invalid()); }
        let _guard = self.persistent_update()?;
        let mut state = self.existing_accounts_unlocked()?.ok_or(TokenStoreError::SessionChanged)?;
        let vault = self.read_players_unlocked()?;
        if scope(&state, vault.as_ref()) != expected { return Err(TokenStoreError::SessionChanged); }
        match action {
            SavedPlayerAction::Enable => {
                if let Some(v) = vault { return Ok(projection(Some(&state), Some(&v))); }
                let mut v = Vault::new();
                if let Some(player) = state.player.credentials.as_ref().filter(|c|restorable(c)) { v.remember(player)?; }
                self.write_players_unlocked(&mut v)?;
                Ok(projection(Some(&state), Some(&v)))
            }
            SavedPlayerAction::Use(target) => {
                let mut v = vault.ok_or(TokenStoreError::NotFound)?;
                if name(&state.player) == Some(target) { return Err(TokenStoreError::SessionChanged); }
                let next = v.players.get(target).cloned().ok_or(TokenStoreError::NotFound)?;
                if !restorable(&next) { return Err(TokenStoreError::SavedPlayerSignInRequired); }
                if let Some(old) = state.player.credentials.as_ref().filter(|c|restorable(c)) {
                    // Retain refreshed credentials before dropping this slot.
                    v.remember(old)?;
                    self.write_players_unlocked(&mut v)?;
                }
                state.player.replace(Some(next));
                self.write_accounts_unlocked(&state)?;
                Ok(projection(Some(&state), Some(&v)))
            }
            SavedPlayerAction::Forget(target) => {
                let mut v = vault.ok_or(TokenStoreError::NotFound)?;
                // Forget never changes either active slot. The player can sign
                // out separately first, without impacting their Store role.
                if name(&state.player) == Some(target) { return Err(TokenStoreError::SessionChanged); }
                if v.players.remove(target).is_none() { return Err(TokenStoreError::NotFound); }
                self.write_players_unlocked(&mut v)?;
                Ok(projection(Some(&state), Some(&v)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticket(name: &str) -> Token {
        Token::Legacy(crate::models::secrets::LegacyToken {
            key_name:None,token:format!("fixture-ticket-{name}"),binary_secret:None,tpm_key:None,
            lifetime:crate::models::soap::Timestamp {id:None,created:"2000-01-01T00:00:00Z".into(),expires:"2099-01-01T00:00:00Z".into()},
        })
    }

    fn identity(name: &str) -> (User, HashMap<String, Token>) {
        (User { username: name.into(), puid: format!("puid-{name}") },
            HashMap::from([(PASSPORT_STS.into(), ticket(name))]))
    }

    #[test]
    fn player_vault_is_opt_in_role_separated_and_preserves_legacy_state() {
        let storage = std::sync::Arc::new(crate::tokens::backend::MemoryBackend::default());
        let open = || TokenManager::new(storage.clone(), std::sync::Arc::new(crate::tokens::backend::MemoryBackend::default()));
        let manager = open();
        let (u,t) = identity("license"); manager.save_user_session(u,t).unwrap();
        manager.enable_saved_accounts().unwrap();
        let (u,t) = identity("oldplayer"); manager.save_player_session(u,t).unwrap();
        let (u,t) = identity("first"); manager.save_player_session(u,t).unwrap();
        assert!(storage.get(KEY).unwrap().is_none());
        let before = manager.saved_player_status().unwrap();
        assert!(!before.enabled && before.accounts.is_empty());
        let before_enable = storage.get(ACCOUNT_STATE).unwrap();
        let status = manager.manage_saved_player(SavedPlayerAction::Enable, before.scope().unwrap()).unwrap();
        assert_eq!(storage.get(ACCOUNT_STATE).unwrap(), before_enable);
        assert_eq!(status.accounts, ["first"]);
        let (_,mut incomplete)=identity("incomplete");
        incomplete.insert(PASSPORT_STS.into(),Token::Compact("fixture-wrong-token-kind".into()));
        let (u,_)=identity("incomplete");
        assert!(matches!(manager.save_player_session(u,incomplete),Err(TokenStoreError::SavedPlayerSignInRequired)));
        assert_eq!(storage.get(ACCOUNT_STATE).unwrap(),before_enable);
        let mut stale_xbox=manager.user_token_snapshot_role(AccountRole::Xbox).unwrap();
        let store_snapshot=manager.user_token_snapshot_role(AccountRole::License).unwrap();
        manager.accept_user_token_refresh(&mut stale_xbox,Some((PASSPORT_STS.into(), ticket("refreshed-first")))).unwrap();
        let (u,t) = identity("second"); manager.save_player_session(u,t).unwrap();
        let bytes = storage.get(ACCOUNT_STATE).unwrap().unwrap();
        let legacy: Accounts = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(legacy.saved.keys().map(String::as_str).collect::<Vec<_>>(), ["license"]);
        let first = open();
        let ready = first.saved_player_status().unwrap();
        assert_eq!(ready.accounts, ["first", "second"]);
        assert!(first.manage_saved_player(SavedPlayerAction::Use("first"), status.scope().unwrap()).is_err());
        let switched = first.manage_saved_player(SavedPlayerAction::Use("first"), ready.scope().unwrap()).unwrap();
        assert_eq!(switched.active.as_deref(), Some("first"));
        assert_eq!(switched.store.as_deref(), Some("license"));
        let after = first.existing_accounts_unlocked().unwrap().unwrap();
        assert_eq!(serde_json::to_vec(&legacy.store).unwrap(), serde_json::to_vec(&after.store).unwrap());
        assert_ne!(legacy.player.epoch, after.player.epoch);
        assert!(matches!(first.validate_user_token_snapshot(&stale_xbox),Err(TokenStoreError::SessionChanged)));
        first.validate_user_token_snapshot(&store_snapshot).unwrap();
        let Token::Legacy(restored)=first.user_token_snapshot().unwrap().token() else { panic!("expected a legacy Xbox credential"); };
        assert_eq!(restored.token,"fixture-ticket-refreshed-first");
        assert!(first.manage_saved_player(SavedPlayerAction::Forget("first"), switched.scope().unwrap()).is_err());
        let forgotten = first.manage_saved_player(SavedPlayerAction::Forget("second"), switched.scope().unwrap()).unwrap();
        assert_eq!(forgotten.accounts, ["first"]);
        assert_eq!(forgotten.active.as_deref(), Some("first"));
        first.remove_player().unwrap();
        let signed_out = first.saved_player_status().unwrap();
        assert_eq!(signed_out.accounts, ["first"]);
        assert!(signed_out.active.is_none());
        assert_eq!(first.get_license_user().unwrap().username, "license");
        assert_eq!(first.saved_accounts().unwrap(), ["license"]);
    }
}
