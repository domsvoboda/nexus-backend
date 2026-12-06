//! Store updates prepare a complete installation and exchange directories only
//! after validation. The old tree is retained; per-game compat-data is external.
use super::*;
use fs2::FileExt;

pub(crate) struct Update {
    source: PathBuf,
    work: tempfile::TempDir,
    target: PathBuf,
    old: serde_json::Value,
    sku: String,
    _lock: File,
}

fn store_installation(source: &Path) -> Result<(Installed, serde_json::Value)> {
    if !source.symlink_metadata()?.is_dir() {
        return Err("update requires a real installation directory".into());
    }
    let (_, state) = validated_launch(source, "/must-not-execute")?;
    let identity = store_identity(&state)?;
    Ok((state, identity))
}

fn outer_version(state: &Installed) -> Result<[u16; 4]> {
    let full = &state
        .store
        .as_ref()
        .ok_or("Store provenance missing")?
        .package_full_name;
    crate::store_delivery::version(full.split('_').nth(1).ok_or("package version missing")?)
        .map_err(Into::into)
}

impl Update {
    pub(crate) fn begin(source: &Path, product: &str, expected: &str) -> Result<Self> {
        let (state, old) = store_installation(source)?;
        let sku = state.store.as_ref().unwrap().sku.clone();
        if old["installationId"] != expected || old["productId"] != product {
            return Err("update installation identity changed".into());
        }
        let source = fs::canonicalize(source)?;
        let lock = File::open(source.join(STATE))?;
        lock.try_lock_exclusive()?;
        let work = tempfile::Builder::new()
            .prefix(".xodus-update-backup-")
            .tempdir_in(source.parent().ok_or("installation parent missing")?)?;
        let target = work.path().join("previous");
        Ok(Self {
            source,
            work,
            target,
            old,
            sku,
            _lock: lock,
        })
    }
    pub(crate) fn target(&self) -> &Path {
        &self.target
    }
    pub(crate) fn sku(&self) -> &str {
        &self.sku
    }

    pub(crate) fn commit(self, control: &Cancellation) -> Result<()> {
        control.check()?;
        let (old_state, old) = store_installation(&self.source)?;
        if old != self.old {
            return Err("update installation changed during preparation".into());
        }
        let (mut state, new) = store_installation(&self.target)?;
        for key in [
            "productId",
            "packageFormat",
            "packageName",
            "publisher",
            "applicationId",
            "architecture",
        ] {
            if old[key] != new[key] {
                return Err("update package family differs from installed game".into());
            }
        }
        if state.store.as_ref().unwrap().sku != old_state.store.as_ref().unwrap().sku
            || outer_version(&state)? <= outer_version(&old_state)?
            || version_tuple(&state.version)? < version_tuple(&old_state.version)?
        {
            return Err("update must be a newer version of the installed Store package".into());
        }
        state.previous_installation_id = old["installationId"].as_str().map(String::from);
        fs::write(self.target.join(STATE), serde_json::to_vec(&state)?)?;
        // Sync all new data before the directory exchange; there is never a
        // partially overwritten live installation or a missing live directory.
        sync_tree(&self.target)?;
        File::open(self.work.path())?.sync_all()?;
        control.check()?;
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            &self.target,
            rustix::fs::CWD,
            &self.source,
            rustix::fs::RenameFlags::EXCHANGE,
        )?;
        // Keep the previous installation, including untracked in-directory saves.
        // Never allow a post-commit error to delete it through TempDir::drop.
        let backup = self.work.keep();
        File::open(&backup)?.sync_all()?;
        File::open(self.source.parent().unwrap())?.sync_all()?;
        eprintln!(
            "Store update: previous installation retained in {}",
            backup.display()
        );
        Ok(())
    }
}

fn sync_tree(root: &Path) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            sync_tree(&entry.path())?;
        } else if kind.is_file() {
            File::open(entry.path())?.sync_all()?;
        } else {
            return Err("update staging contains a non-regular file".into());
        }
    }
    File::open(root)?.sync_all()?;
    Ok(())
}

pub(crate) async fn check(
    source: &str,
    market: &str,
    open_tokens: impl FnOnce() -> std::result::Result<xodus::tokens::TokenManager, &'static str>,
) -> Result<serde_json::Value> {
    if market.len() != 2 || !market.bytes().all(|c| c.is_ascii_uppercase()) {
        return Err("market-invalid".into());
    }
    let delivery = crate::store_delivery::Delivery::new()?;
    let mut account = crate::store_bundle::SelectedAccount::open(market, open_tokens()?)?;
    check_with(source, market, &delivery, &mut account).await
}

pub(crate) async fn check_with(
    source: &str,
    market: &str,
    delivery: &crate::store_delivery::Delivery,
    account: &mut impl crate::store_bundle::Account,
) -> Result<serde_json::Value> {
    let (state, _) = store_installation(Path::new(source))?;
    let identity = package_identity(&state)?;
    let store = state.store.as_ref().unwrap();
    let bindings = tokio::time::timeout(
        std::time::Duration::from_secs(180),
        delivery.discover_packages(&store.product, None, market, None, Some(&store.sku), false),
    )
    .await??;
    let mut bindings = bindings.into_iter().filter(|binding| {
        binding.name.eq_ignore_ascii_case(&state.name)
            && binding.publisher_id == crate::store_delivery::publisher_id(&state.publisher)
    });
    let binding = bindings.next().ok_or("update package family not found")?;
    if bindings.next().is_some() {
        return Err("update package selection ambiguous".into());
    }
    account
        .authorize(&store.product, &binding.provenance.sku)
        .await?;
    account.validate()?;
    let installed = outer_version(&state)?;
    let latest = crate::store_delivery::version(&binding.version)?;
    Ok(
        serde_json::json!({"schema":1,"protocol":"store-package-update-v1","installation":identity,
        "available":latest > installed,"latestVersion":binding.version,"contentId":binding.provenance.content_id}),
    )
}
