//! Store acquisition is separate from MSIXVC and account-free local preparation.
use std::{path::Path, process::ExitCode};
use crate::bundle_operation::{Cancellation, Progress};

#[derive(Clone, Copy)]
pub(crate) struct StoreScope<'a> { pub update: Option<&'a str>, pub archive: Option<&'a str>, pub selected_sku: Option<&'a str>, pub accept_appx: bool, pub progress_json: bool, pub progress_version: u8, pub control_stdin: bool, pub market: &'a str, pub content_id: Option<&'a str> }

fn validate_scope(scope: StoreScope<'_>) -> super::store_delivery::Result<()> {
    if scope.selected_sku.is_some_and(|s| s.len() != 4 || !s.bytes().all(|b| b.is_ascii_alphanumeric())) { return Err("selected-sku-invalid"); }
    if scope.update.is_some() && scope.archive.is_some() { return Err("update-requires-fresh-acquisition"); }
    if scope.archive.is_some() && !scope.accept_appx { return Err("local-archive-requires-package-command"); }
    if scope.control_stdin && (!scope.progress_json || scope.progress_version != 2) { return Err("control-requires-progress-v2"); }
    if scope.market.len() != 2 || !scope.market.bytes().all(|c| c.is_ascii_uppercase()) { return Err("market-invalid"); }
    if scope.content_id.is_some_and(|id| uuid::Uuid::parse_str(id).is_err()) { return Err("selected-content-invalid"); }
    Ok(())
}

fn preflight(product: &str, destination: &Path, tool: Option<&str>) -> Result<(), &'static str> {
    if destination.symlink_metadata().is_ok() {
        return Err("installation destination already exists");
    }
    if product.len() != 12
        || !product
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Err("product-id-invalid");
    }
    super::uwp_package::check_verifier(tool).map_err(|_| "verification-unavailable")?;
    Ok(())
}

#[async_trait::async_trait(?Send)]
pub(crate) trait Installer {
    async fn install(
        &mut self,
        product: &str,
        destination: &str,
        version: Option<&str>,
        tool: Option<&str>,
        scope: StoreScope<'_>,
    ) -> ExitCode;
}
pub(crate) struct SystemInstaller<F>(pub(crate) F);
#[async_trait::async_trait(?Send)]
impl<F> Installer for SystemInstaller<F>
where
    F: Fn() -> Result<xodus::tokens::TokenManager, &'static str>,
{
    async fn install(
        &mut self,
        product: &str,
        destination: &str,
        version: Option<&str>,
        tool: Option<&str>,
        scope: StoreScope<'_>,
    ) -> ExitCode {
        let control = Cancellation::default();
        let signal = control.clone();
        let mut progress = Progress::new(scope.progress_json).with_version(scope.progress_version);
        if scope.control_stdin && scope.progress_version == 2 { progress = progress.with_controls(std::io::stdin(), control.clone()); }
        progress.phase("preparing");
        let result = match ctrlc::set_handler(move || signal.cancel()) {
            Ok(()) => async {
                validate_scope(scope)?;
                if scope.update.is_none() { preflight(product, Path::new(destination), tool)?; }
                control.check()?;
                let delivery = super::store_delivery::Delivery::new()?;
                let mut account = SelectedAccount::open(scope.market, (self.0)()?)?;
                if scope.archive.is_some() {
                    account.device_license = Some(account.tokens.get_device_license().map_err(|_| "registered-device-required")?.splicense);
                }
                acquire_or_update(product, Path::new(destination), version, tool, &delivery,
                    &mut account, scope, &control, &mut progress).await
            }.await,
            Err(_) => Err("cancellation-unavailable"),
        };
        progress.phase(if result.is_ok() { "complete" } else { "failed" });
        exit(result)
    }
}
fn exit(result: super::store_delivery::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => {
            eprintln!("Store bundle: {code}");
            ExitCode::FAILURE
        }
    }
}
#[cfg(test)]
async fn install_with(
    product: &str,
    destination: &Path,
    version: Option<&str>,
    tool: Option<&str>,
    delivery: &super::store_delivery::Delivery,
    account: &mut impl Account,
    scope: StoreScope<'_>,
) -> super::store_delivery::Result<()> {
    let mut progress = Progress::new(scope.progress_json).with_version(scope.progress_version);
    let control = Cancellation::default();
    progress.phase("preparing");
    let result = acquire_or_update(product, destination, version, tool, delivery, account, scope, &control, &mut progress).await;
    progress.phase(if result.is_ok() { "complete" } else { "failed" });
    result
}

#[async_trait::async_trait(?Send)]
pub(crate) trait Account {
    fn begin_encrypted(&mut self) -> super::store_delivery::Result<()> { self.validate() }
    async fn content_keys(&mut self, _binding: &super::store_delivery::Binding) -> super::store_delivery::Result<eappx::keys::KeyCollection> { Err("content-keys-unavailable") }
    async fn authorize(&mut self, product: &str, sku: &str) -> super::store_delivery::Result<()>;
    fn validate(&self) -> super::store_delivery::Result<()>;
}
pub(crate) struct SelectedAccount {
    pub(crate) tokens: xodus::tokens::TokenManager,
    pub(crate) snapshot: xodus::tokens::UserTokenSnapshot,
    pub(crate) client: reqwest::Client,
    pub(crate) market: String,
    pub(crate) device_license: Option<String>,
}
impl SelectedAccount {
    pub(crate) fn open(
        market: &str,
        tokens: xodus::tokens::TokenManager,
    ) -> super::store_delivery::Result<Self> {
        use xodus::tokens::AccountRole;
        let snapshot = tokens
            .user_token_snapshot_role(AccountRole::License)
            .map_err(|_| "credentials-unavailable")?;
        if snapshot.user().is_none() {
            return Err("credentials-unavailable");
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(45))
            .build()
            .map_err(|_| "http-client")?;
        Ok(Self {
            tokens,
            snapshot,
            client,
            market: market.into(),
            device_license: None,
        })
    }
}
#[async_trait::async_trait(?Send)]
impl Account for SelectedAccount {
    fn begin_encrypted(&mut self) -> super::store_delivery::Result<()> {
        self.validate()?;
        self.device_license = Some(self.tokens.get_device_license()
            .map_err(|_| "registered-device-required")?.splicense);
        self.validate()
    }
    async fn content_keys(&mut self, binding: &super::store_delivery::Binding) -> super::store_delivery::Result<eappx::keys::KeyCollection> {
        super::encrypted_install::issue_keys(self, binding, &self.market.clone()).await
    }
    fn validate(&self) -> super::store_delivery::Result<()> {
        if let Some(expected) = &self.device_license {
            if self.tokens.get_device_license().map_err(|_| "device-changed")?.splicense != *expected { return Err("device-changed"); }
        }
        self.tokens
            .validate_user_token_snapshot(&self.snapshot)
            .map_err(|_| "account-changed")
    }
    async fn authorize(&mut self, product: &str, sku: &str) -> super::store_delivery::Result<()> {
        use xodus::models::xgameruntime::xuser::StoreLicenseTokenRequest;
        self.validate()?;
        let library = tokio::time::timeout(
            std::time::Duration::from_secs(45),
            super::commands::library::query(&self.tokens, &self.market),
        )
        .await
        .map_err(|_| "eligibility-timeout")??;
        check_library(&library, product)?;
        // Collection confirms the exact current-product right even when the
        // library names a subscription parent. No parent grant is inferred.
        let xodus::models::secrets::Token::Legacy(device) = self
            .tokens
            .get_device_sts_token()
            .map_err(|_| "credentials-unavailable")?
        else {
            return Err("credentials-unavailable");
        };
        let context = xodus::store_license::ReceiptContext {
            client: &self.client,
            device_token: Some(device),
            tokens: &self.tokens,
        };
        let (_, collection) = tokio::time::timeout(
            std::time::Duration::from_secs(90),
            xodus::store_license::issue(
                &context,
                StoreLicenseTokenRequest {
                    parent_product_id: product.into(),
                    product_ids: vec![format!("{product}/{sku}")],
                    custom_developer_string: "nexus-store-acquisition-v1".into(),
                    include_collection_data: true,
                },
            ),
        )
        .await
        .map_err(|_| "eligibility-timeout")?
        .map_err(|_| "eligibility-missing")?;
        self.validate()?;
        check_library(&library, product)?;
        check_collection(collection, product, sku)?;
        Ok(())
    }
}

fn check_library(library: &serde_json::Value, product: &str) -> super::store_delivery::Result<()> {
    let rows = library["entitlements"]
        .as_array()
        .ok_or("eligibility-missing")?;
    let rows: Vec<_> = rows
        .iter()
        .filter(|row| row["productId"].as_str() == Some(product))
        .collect();
    if rows.len() != 1 {
        return Err("eligibility-missing");
    }
    let row = rows[0];
    if row["status"] != "Active"
        || row["isTrial"] != false
        || row["sharingSource"] != "None"
        || row["special"] != false
        || row["isPositron"] != false
    {
        return Err("eligibility-unsupported");
    }
    let end = row["endDate"]
        .as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .ok_or("eligibility-expired")?;
    if end.timestamp() <= chrono::Utc::now().timestamp() {
        return Err("eligibility-expired");
    }
    Ok(())
}
fn check_collection(
    collection: Option<xodus::models::xgameruntime::xuser::StoreCollectionMetadata>,
    product: &str,
    sku: &str,
) -> super::store_delivery::Result<()> {
    let items = collection.ok_or("eligibility-missing")?.items;
    if items.len() != 1 {
        return Err("eligibility-ambiguous");
    }
    let item = &items[0];
    if item.product_id != product || item.sku_id != sku {
        return Err("product-sku-mismatch");
    }
    let now = chrono::Utc::now().timestamp();
    if item.acquired_date <= 0
        || item.acquired_date > now
        || item.start_date > now
        || item.end_date <= now
    {
        return Err("eligibility-expired");
    }
    Ok(())
}

async fn acquire_or_update(
    product: &str, destination: &Path, version: Option<&str>, tool: Option<&str>,
    delivery: &super::store_delivery::Delivery, account: &mut impl Account,
    scope: StoreScope<'_>, control: &Cancellation, progress: &mut Progress,
) -> super::store_delivery::Result<()> {
    validate_scope(scope)?;
    let update = scope.update.map(|expected| super::uwp_package::update::Update::begin(destination, product, expected))
        .transpose().map_err(|e| { eprintln!("Store update: {e}"); "update-installation-invalid" })?;
    if update.as_ref().is_some_and(|update| scope.selected_sku.is_some_and(|sku| sku != update.sku())) { return Err("product-sku-mismatch"); }
    let target = update.as_ref().map_or(destination, |update| update.target());
    let scope = StoreScope { selected_sku: update.as_ref().map(|update| update.sku()).or(scope.selected_sku), ..scope };
    acquire_controlled(product, target, version, tool, delivery, account, scope, control, progress).await?;
    if let Some(update) = update {
        control.check()?;
        update.commit(control).map_err(|e| { eprintln!("Store update: {e}"); "update-publication-failed" })?;
    }
    Ok(())
}

async fn acquire_controlled(
    product: &str, destination: &Path, version: Option<&str>, tool: Option<&str>,
    delivery: &super::store_delivery::Delivery, account: &mut impl Account,
    scope: StoreScope<'_>, control: &Cancellation, progress: &mut Progress,
) -> super::store_delivery::Result<()> {
    tokio::select! {
        biased;
        _ = control.cancelled() => Err("installation-interrupted"),
        result = acquire(product, destination, version, tool, delivery, account, scope, control, progress) => control.check().and(result),
    }
}

async fn acquire(
    product: &str,
    destination: &Path,
    version: Option<&str>,
    tool: Option<&str>,
    delivery: &super::store_delivery::Delivery,
    account: &mut impl Account,
    scope: StoreScope<'_>,
    control: &Cancellation,
    progress: &mut Progress,
) -> super::store_delivery::Result<()> {
    control.check()?;
    preflight(product, destination, tool)?;
    validate_scope(scope)?;
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let work = tempfile::Builder::new()
        .prefix(".xodus-store-")
        .tempdir_in(parent)
        .map_err(|_| "destination-unavailable")?;
    let bindings = tokio::time::timeout(
        std::time::Duration::from_secs(180),
        async {
            if scope.archive.is_some() { delivery.discover_encrypted(product, version, scope.market, scope.content_id, scope.selected_sku).await }
            else if scope.accept_appx { delivery.discover_packages(product, version, scope.market, scope.content_id, scope.selected_sku, false).await }
            else { delivery.discover_in_market(product, version, scope.market, scope.content_id, scope.accept_appx).await.map(|b| vec![b]) }
        },
    )
    .await
    .map_err(|_| "metadata-timeout")??;
    let single = bindings.len() == 1;
    let mut authorized = Vec::new();
    for binding in bindings {
        control.check()?;
        if binding.encrypted { account.begin_encrypted()?; }
        let result = account.authorize(product, &binding.provenance.sku).await;
        account.validate()?;
        match result {
            Ok(()) => authorized.push(binding),
            Err("eligibility-missing" | "eligibility-expired" | "eligibility-unsupported") if !single => (),
            Err(error) => return Err(error),
        }
    }
    // Choose a stable, authorized SKU when several retail rights lead to the
    // exact same verified package. Different packages still require selection.
    authorized.sort_by(|a, b| b.provenance.sku.cmp(&a.provenance.sku));
    let binding = authorized.pop().ok_or("eligibility-missing")?;
    if authorized.iter().any(|other| !binding.same_package(other)) {
        return Err("eligibility-ambiguous");
    }
    if scope.content_id.is_some_and(|id| id != binding.provenance.content_id) {
        return Err("selected-content-mismatch");
    }
    control.check()?;
    let available = fs2::available_space(parent).map_err(|_| "disk-space-unavailable")?;
    if available
        < binding
            .provenance
            .size
            .saturating_mul(2)
            .saturating_add(64 * 1024 * 1024)
    {
        return Err("insufficient disk space");
    }
    let archive = work.path().join("input.package");
    if let Some(source) = scope.archive {
        progress.phase("finalizing");
        super::encrypted_install::snapshot(Path::new(source), &archive, &binding, control)?;
    } else {
        progress.begin_package("game", binding.provenance.size);
        delivery.download_progress(&binding, &archive, progress, control).await?;
        progress.phase("downloading");
    }
    progress.phase("finalizing");
    account.validate()?;
    let finalization = progress.finalization(control);
    let mut prepared = if binding.encrypted {
        let keys = account.content_keys(&binding).await?;
        account.validate()?;
        super::uwp_package::prepare_encrypted(tempfile::TempPath::try_from_path(&archive).map_err(|_| "snapshot-unavailable")?, destination, &binding, &keys, &finalization)
    } else { super::uwp_package::prepare_owned_store(
        tempfile::TempPath::try_from_path(&archive).map_err(|_| "snapshot-unavailable")?,
        destination, tool, &binding, &finalization, scope.accept_appx,
    ) }
    .map_err(|e| {
        // Package diagnostics contain fixed parser/path information only.
        // Delivery URLs and account material never reach this module.
        eprintln!("Store preparation: {e}");
        "package-verification-failed"
    })?;
    // Requery only the application's authorized FE3 category. Manifest edges,
    // never delivery adjacency, determine which candidates are acquired.
    for _ in 0..=super::uwp_package::MAX_FRAMEWORKS {
        let missing = prepared.missing_frameworks().map_err(|e| {
            eprintln!("Store frameworks: {e}");
            "framework-graph-invalid"
        })?;
        if missing.is_empty() {
            break;
        }
        account.validate()?;
        let candidates = tokio::time::timeout(
            std::time::Duration::from_secs(180),
            delivery.framework_candidates(&binding),
        )
        .await
        .map_err(|_| "metadata-timeout")??;
        account.validate()?;
        // Process one edge then recompute all minimum-version constraints from
        // verified manifests. Highest version first avoids order-based upgrades.
        let requirement = &missing[0];
        let mut compatible = Vec::new();
        for candidate in candidates {
            if candidate.name.eq_ignore_ascii_case(&requirement.name)
                && candidate.publisher_id
                    == super::store_delivery::publisher_id(&requirement.publisher)
                && super::store_delivery::version(&candidate.version)?
                    >= super::store_delivery::version(&requirement.minimum)?
            {
                compatible.push(candidate);
            }
        }
        let rank = |b: &super::store_delivery::Binding| -> super::store_delivery::Result<([u16; 4], bool)> {
            Ok((super::store_delivery::version(&b.version)?, b.provenance.package_full_name.split('_').nth(2) != Some("neutral")))
        };
        let best = compatible
            .iter()
            .map(&rank)
            .collect::<super::store_delivery::Result<Vec<_>>>()?
            .into_iter()
            .max()
            .ok_or("framework-unresolved")?;
        let mut selected = compatible
            .into_iter()
            .filter(|b| rank(b).is_ok_and(|r| r == best));
        let framework = selected.next().ok_or("framework-unresolved")?;
        if selected.next().is_some() {
            return Err("framework-candidate-ambiguous");
        }
        let archive = work.path().join("framework.appx");
        let available = fs2::available_space(parent).map_err(|_| "disk-space-unavailable")?;
        if available
            < framework
                .provenance
                .size
                .saturating_mul(2)
                .saturating_add(64 * 1024 * 1024)
        {
            return Err("insufficient disk space");
        }
        account.validate()?;
        progress.begin_package("framework", framework.provenance.size);
        delivery.download_progress(&framework, &archive, progress, control).await?;
        progress.phase("downloading");
        progress.phase("finalizing");
        account.validate()?;
        prepared
            .add_framework(&archive, &framework, requirement, tool, &progress.finalization(control))
            .map_err(|e| {
                eprintln!("Store frameworks: {e}");
                "framework-verification-failed"
            })?;
        std::fs::remove_file(&archive).map_err(|_| "download-cleanup")?;
    }
    control.check()?;
    account.authorize(product, &binding.provenance.sku).await?;
    account.validate()?;
    control.check()?;
    progress.phase("finalizing");
    prepared
        .publish(destination)
        .map_err(|_| "destination-publication-failed")
}

#[cfg(test)]
#[path = "store_bundle_tests.rs"]
mod tests;
