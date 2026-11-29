//! `PortableCredentialStore`: the bounded encrypted entry store.
//!
//! Layout under a profile-owned directory (0700, never group/world accessible):
//!
//! ```text
//! <profile_dir>/            0700  (existing: must be ours; absent: created)
//!   store.lock              0600  cross-process flock target (never unlinked)
//!   identity.key            0600  random age X25519 identity (the local key)
//!   ciphertext/             0700
//!     rec-<sha256>.age      0600  one age-encrypted record per entry
//! ```
//!
//! # No cached layout
//!
//! Every operation re-derives the directory state from disk (open the root, then
//! the ciphertext directory if present). Nothing about "does this profile exist"
//! or "does this key exist" is cached across calls. That is deliberate:
//!
//! * two handles opened before either writes still observe each other's entries
//!   and removals, so a guarded read/merge/write cannot act on a stale absence;
//! * a live handle cannot acknowledge a write under an identity that has since
//!   been removed or replaced, because the identity is re-read from disk;
//! * there is no stale-absence state to refresh, so no operation needs an
//!   implicit re-open.
//!
//! Nothing is cached at all, including the parsed identity: it is re-read and
//! re-parsed per operation (see `load_identity`).
//!
//! # Locking contract
//!
//! `get`/`set`/`remove` never acquire the mutation lock, so calling them while a
//! caller holds the guard cannot self-deadlock. Public `create` serializes its
//! provisioning under that same lock and releases it before returning. The
//! internal provisioning helper does not lock: ordinary mutations require the
//! caller's guard across read/merge/write/verification, including the first write.

use std::path::PathBuf;
use std::time::Duration;

use age::x25519;
use zeroize::Zeroizing;

use crate::engine;
use crate::error::{Error, ErrorKind, Result};
use crate::format::{self, MAX_CIPHERTEXT, MAX_KEY_FILE, MAX_PAYLOAD, MAX_VALUE};
use crate::fsx::{self, Dir, CIPHER_DIR, KEY_FILE};
use crate::lock::{self, MutationGuard};

/// Wire/schema version bound into each encrypted record.
pub const SCHEMA_VERSION: u32 = 1;

/// Read-only durable-health classification.
///
/// Carries no path, key material, entry names or values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurableHealth {
    /// Profile directory does not exist: genuinely empty (availability only).
    Absent,
    /// Profile exists with a usable key but no records yet.
    Unprovisioned,
    /// Key present, parses, and an existing record authenticates.
    Healthy,
    /// Missing/corrupt/foreign key or unauthenticatable records. Absence is NOT
    /// authoritative; callers must fail closed.
    Unusable,
}

impl DurableHealth {
    /// True only when a missing entry may be reported as genuinely absent.
    pub const fn permits_authoritative_absence(self) -> bool {
        matches!(self, Self::Absent | Self::Unprovisioned | Self::Healthy)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Unprovisioned => "unprovisioned",
            Self::Healthy => "healthy",
            Self::Unusable => "unusable",
        }
    }
}

/// Construction options.
#[derive(Debug, Clone)]
pub struct StoreOptions {
    /// Profile directory. Must be a trusted, stable path (see `Dir::open_existing`
    /// for exactly what is and is not protected). Created 0700 on first write.
    pub root: PathBuf,
    /// Logical profile identity bound into every record.
    pub profile: String,
    /// How long a lock acquisition may wait before `LockUnavailable`.
    pub lock_wait: Duration,
}

pub struct PortableCredentialStore {
    root_path: PathBuf,
    profile: String,
    lock_wait: Duration,
}

impl std::fmt::Debug for PortableCredentialStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The profile label is caller-supplied and non-secret by contract; never
        // place a secret value in it.
        f.debug_struct("PortableCredentialStore")
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

/// Current on-disk state, re-derived per operation and never cached.
struct Layout {
    root: Dir,
    /// `None` when `ciphertext/` does not exist (or the root itself is absent).
    cipher: Option<Dir>,
}

impl PortableCredentialStore {
    /// Validate options and confirm the profile directory is usable or absent.
    ///
    /// Never provisions a key. A copied ciphertext directory without its key is
    /// reported as `KeyMissing`, not silently given a replacement identity.
    pub fn open(options: StoreOptions) -> Result<Self> {
        if options.profile.is_empty() || options.profile.len() > format::MAX_PROFILE {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let store = Self {
            root_path: options.root,
            profile: options.profile,
            lock_wait: options.lock_wait,
        };
        // Fail fast on an unsafe or partial layout, but cache nothing.
        if let Some(layout) = store.inspect()? {
            if let Some(cipher) = &layout.cipher {
                if !layout.root.file_exists(KEY_FILE)? && !cipher.list_entries()?.is_empty() {
                    return Err(Error::new(ErrorKind::KeyMissing));
                }
            }
        }
        Ok(store)
    }

    /// Provision an empty profile under the shared mutation lock. Idempotent.
    /// Call this before acquiring a separate mutation guard, not while holding one.
    pub fn create(options: StoreOptions) -> Result<Self> {
        let store = Self::open(options)?;
        {
            let _guard = store.mutation_lock()?;
            store.provision_if_needed()?;
        }
        Ok(store)
    }

    /// Read-only durable-health probe.
    ///
    /// Answers "may a missing entry be reported as authoritatively absent?"
    /// without reading, returning or logging any credential value:
    ///
    /// * `Absent` — the profile directory does not exist; nothing can exist. This
    ///   is an **availability** fact, not evidence that a credential exists.
    /// * `Unprovisioned` — the profile exists with a usable key but no records.
    /// * `Healthy` — key present, parses, and an existing record authenticates.
    ///   Absence is authoritative.
    /// * `Unusable` — missing/corrupt/foreign key, unreadable layout, or a record
    ///   that does not authenticate. Absence must NOT be treated as authoritative.
    ///
    /// Deliberately minimal: it reuses the existing `inspect`/`load_identity`
    /// paths, writes nothing, creates nothing, provisions nothing, and hands back
    /// no plaintext. It is not a vault scanner or a recovery protocol.
    pub fn durable_health(&self) -> DurableHealth {
        self.durable_health_inner().unwrap_or(DurableHealth::Unusable)
    }

    fn durable_health_inner(&self) -> Result<DurableHealth> {
        let Some(layout) = self.inspect()? else {
            return Ok(DurableHealth::Absent);
        };
        let has_key = layout.root.file_exists(KEY_FILE)?;
        let Some(cipher) = layout.cipher else {
            // No ciphertext directory: nothing can be wrongly resolved as absent,
            // but a present key must still be usable.
            if has_key {
                self.load_identity(&layout.root)?;
            }
            return Ok(DurableHealth::Unprovisioned);
        };
        if !has_key {
            // Ciphertext without a key is unusable, never "empty".
            return Ok(DurableHealth::Unusable);
        }
        let identity = self.load_identity(&layout.root)?;
        let records = cipher.list_entries()?;
        if records.is_empty() {
            return Ok(DurableHealth::Unprovisioned);
        }
        // Authenticate one existing record so a wrong/foreign key is detected.
        let Some(ciphertext) = cipher.read_bounded(&records[0], MAX_CIPHERTEXT)? else {
            return Ok(DurableHealth::Unusable);
        };
        match engine::decrypt(&identity, &ciphertext) {
            Ok(plaintext) if plaintext.len() <= MAX_PAYLOAD => Ok(DurableHealth::Healthy),
            _ => Ok(DurableHealth::Unusable),
        }
    }

    /// Re-derive the layout from disk. `Ok(None)` means the root is absent.
    fn inspect(&self) -> Result<Option<Layout>> {
        let root = match Dir::open_existing(&self.root_path) {
            Ok(r) => r,
            Err(e) if e.kind() == ErrorKind::Unavailable => return Ok(None),
            Err(e) => return Err(e),
        };
        if !root.dir_exists(CIPHER_DIR)? {
            return Ok(Some(Layout { root, cipher: None }));
        }
        let cipher = root.open_child_dir(CIPHER_DIR)?;
        Ok(Some(Layout { root, cipher: Some(cipher) }))
    }

    /// Like `inspect`, but creates the root 0700 when it is absent.
    fn inspect_or_create_root(&self) -> Result<Layout> {
        if let Some(l) = self.inspect()? {
            return Ok(l);
        }
        fsx::create_dir_0700(&self.root_path)?;
        // Re-open (never reuse a path-derived trust) and continue.
        let root = Dir::open_existing(&self.root_path)?;
        Ok(Layout { root, cipher: None })
    }

    /// Read an entry. `Ok(None)` means absent; every other failure is an error.
    ///
    /// Takes no lock: safe while holding the guard from `mutation_lock()`.
    pub fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        format::validate_entry_name(key)?;
        let Some(layout) = self.inspect()? else {
            return Ok(None); // root absent => nothing can exist
        };
        let Some(cipher) = layout.cipher else {
            return Ok(None);
        };
        let file = format::record_file(&self.profile, key)?;
        let Some(ciphertext) = cipher.read_bounded(&file, MAX_CIPHERTEXT)? else {
            return Ok(None);
        };
        let identity = self.load_identity(&layout.root)?;
        let plaintext = engine::decrypt(&identity, &ciphertext)?;
        if plaintext.len() > MAX_PAYLOAD {
            return Err(Error::new(ErrorKind::CorruptRecord));
        }
        Ok(Some(format::decode_payload(&plaintext, &self.profile, key)?.to_vec()))
    }

    /// Write (or replace) an entry atomically, provisioning on first write.
    ///
    /// Takes no mutation lock (callers hold it across their own span). Plaintext
    /// credential bytes exist only in memory and inside the age ciphertext: no
    /// plaintext credential payload is ever staged to a file.
    pub fn set(&self, key: &str, value: &[u8]) -> Result<()> {
        format::validate_entry_name(key)?;
        if value.len() > MAX_VALUE {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let layout = self.provision_if_needed()?;
        let cipher = layout.cipher.ok_or(Error::new(ErrorKind::Io))?;
        let identity = self.load_identity(&layout.root)?;
        let payload = format::encode_payload(&self.profile, key, value)?;
        let ciphertext = engine::encrypt(&engine::recipient_of(&identity), &payload)?;
        drop(payload);
        if ciphertext.len() as u64 > MAX_CIPHERTEXT {
            return Err(Error::new(ErrorKind::EngineUnavailable));
        }
        let record = format::record_file(&self.profile, key)?;
        cipher.write_atomic(&record, &ciphertext)?;
        // Narrowed lifecycle contract (accepted by the parent): a NEW entry may be
        // acknowledged only if it decrypts back byte-identically under the key that
        // is on disk *now*. This is what makes "the durable key changed between our
        // read and our write" detectable instead of silently stranding the record.
        // No key rotation and no recovery of older records is implied.
        let stored = cipher
            .read_bounded(&record, MAX_CIPHERTEXT)?
            .ok_or(Error::new(ErrorKind::CommitFailed))?;
        let current = self.load_identity(&layout.root)?;
        let plaintext = engine::decrypt(&current, &stored)?;
        let verified = format::decode_payload(&plaintext, &self.profile, key)?;
        if verified != value {
            return Err(Error::new(ErrorKind::CommitFailed));
        }
        Ok(())
    }

    /// Remove exactly the named entry. Absent entry is success. Never touches
    /// another record or the identity. Takes no lock.
    pub fn remove(&self, key: &str) -> Result<()> {
        format::validate_entry_name(key)?;
        let Some(layout) = self.inspect()? else {
            return Ok(());
        };
        let Some(cipher) = layout.cipher else {
            return Ok(());
        };
        cipher.remove_regular(&format::record_file(&self.profile, key)?)?;
        Ok(())
    }

    /// Cross-process guard to hold across read/merge/write/verification.
    ///
    /// Scheduling-only: it keeps this process from re-locking, and never calls
    /// back into the store.
    pub fn mutation_lock(&self) -> Result<MutationGuard> {
        let layout = self.inspect_or_create_root()?;
        lock::lock(&layout.root, self.lock_wait)
    }

    /// Lock an existing, initialized store for local observation only. A missing
    /// profile is distinct from a damaged one. No create, repair or write probe.
    pub fn observation_lock(&self) -> Result<Option<MutationGuard>> {
        let root = match Dir::open_existing(&self.root_path) {
            Ok(root) => root,
            Err(e) if e.kind() == ErrorKind::Unavailable => return Ok(None),
            Err(e) => return Err(e),
        };
        let guard = lock::observe(&root, self.lock_wait)?;
        if !root.dir_exists(CIPHER_DIR)? || !root.file_exists(KEY_FILE)? {
            return Err(Error::new(ErrorKind::UnsafeLayout));
        }
        Ok(Some(guard))
    }

    pub fn profile(&self) -> &str {
        &self.profile
    }

    /// Ensure root, ciphertext directory and identity exist; return the layout.
    ///
    /// Requires the caller's mutation guard; never acquires a nested lock.
    /// The guard serializes the key-existence check and publication. Exclusive
    /// temporary-file creation alone does not make the final rename no-clobber.
    fn provision_if_needed(&self) -> Result<Layout> {
        let mut layout = self.inspect_or_create_root()?;
        let root_ref = layout.root.try_clone()?;

        let cipher = match layout.cipher {
            Some(c) => c,
            None => root_ref.child_dir(CIPHER_DIR)?,
        };

        // Refuse to invent an identity over existing data (e.g. a copy whose key
        // was lost, or another process that wrote first).
        let have_key = root_ref.file_exists(KEY_FILE)?;
        if !have_key && !cipher.list_entries()?.is_empty() {
            return Err(Error::new(ErrorKind::KeyMissing));
        }
        if !have_key {
            let generated = engine::generate_identity()?;
            match root_ref.publish_intended_new(KEY_FILE, generated.encoded.as_bytes()) {
                Ok(()) => {}
                Err(e) => {
                    // Another process created the key between our check and our
                    // write, or the write failed. Either way: do not clobber it,
                    // and continue with whatever is now on disk.
                    if !root_ref.file_exists(KEY_FILE)? {
                        return Err(e);
                    }
                }
            }
        }
        layout.cipher = Some(cipher);
        layout.root = root_ref;
        Ok(layout)
    }

    /// Load and parse the on-disk identity. Nothing is cached.
    ///
    /// The key file is re-read and re-parsed on every operation, so a removed or
    /// corrupted key fails closed (`KeyMissing`/`KeyInvalid`) instead of letting a
    /// live handle acknowledge ciphertext under an obsolete key.
    ///
    /// Limit (deliberate, documented): if the key file is replaced by a *different
    /// valid* identity, new writes use the new key. They are recoverable with the
    /// key that is now on disk; they are not stranded. What is refused is reading
    /// records made under the previous key (`AuthenticationFailed`). Distinguishing
    /// "replaced by a valid key" from "the same key" would require trusting an
    /// attacker-writable marker, so it is not attempted.
    fn load_identity(&self, root: &Dir) -> Result<x25519::Identity> {
        let Some(bytes) = root.read_bounded(KEY_FILE, MAX_KEY_FILE)? else {
            return Err(Error::new(ErrorKind::KeyMissing));
        };
        let text =
            Zeroizing::new(String::from_utf8(bytes).map_err(|_| Error::new(ErrorKind::KeyInvalid))?);
        engine::parse_identity(&text)
    }
}
