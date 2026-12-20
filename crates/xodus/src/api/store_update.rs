//! Read the authoritative Store package version with already-captured tokens.
//! This verifier cannot provision, persist or renew credentials or game files.
use crate::models::{displaycatalog::Product, packagespc::PackageResponse, secrets::LegacyToken, xbox::XstsResponse};
use std::sync::Arc;

pub const FAILED: u32 = 0x80004005;
pub const INVALID: u32 = 0x80070057;
pub const DENIED: u32 = 0x80070005;
pub const UNSUPPORTED: u32 = 0x80004001;

#[derive(Debug)]
pub struct Error {
    pub hresult: u32,
    pub stage: &'static str,
    pub version: String,
}

impl Error {
    pub fn new(hresult: u32, stage: &'static str, version: &str) -> Self {
        let version = if version.len() <= 80 && version.bytes().all(|b| b.is_ascii_alphanumeric() || b".,_- ".contains(&b)) {
            version.to_owned()
        } else { String::new() };
        Self { hresult, stage, version }
    }
}

impl From<u32> for Error {
    fn from(hresult: u32) -> Self { Self::new(hresult, "package-query", "") }
}

pub fn version(text: &str) -> Result<[u16; 4], u32> {
    let mut parts = text.split('.');
    let mut output = [0; 4];
    for slot in &mut output {
        let part = parts.next().ok_or(INVALID)?;
        if part.is_empty() || !part.bytes().all(|c| c.is_ascii_digit()) { return Err(INVALID); }
        *slot = part.parse().map_err(|_| INVALID)?;
    }
    if parts.next().is_some() { return Err(INVALID); }
    Ok(output)
}

pub fn validate(product_id: &str, installed_version: &str) -> Result<(), Error> {
    if product_id.len() != 12 || !product_id.bytes().all(|c| c.is_ascii_alphanumeric()) {
        return Err(Error::new(INVALID, "product-id", ""));
    }
    version(installed_version).map_err(|hr| Error::new(hr, "installed-version", ""))?;
    Ok(())
}

// Package Version may append a version-id GUID, distinct from VersionId.
pub fn package_version(text: &str) -> Result<String, u32> {
    if version(text).is_ok() { return Ok(text.to_owned()); }
    let (numeric, suffix) = text.rsplit_once('.').ok_or(INVALID)?;
    if suffix.len() != 36 || !suffix.bytes().enumerate().all(|(i, b)| {
        if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() }
    }) { return Err(INVALID); }
    version(numeric)?;
    Ok(numeric.to_owned())
}

struct AbortOnDrop(tokio::task::AbortHandle);
impl Drop for AbortOnDrop { fn drop(&mut self) { self.0.abort(); } }

pub async fn latest(
    client: &reqwest::Client, product_id: &str, installed_version: &str,
    device: LegacyToken, user: LegacyToken, session_current: impl Fn() -> bool,
) -> Result<String, Error> {
    validate(product_id, installed_version)?;
    let id = single_content(client,product_id).await?;
    package_query(client,&id,update_token(client,device,user).await?,session_current).await
}

async fn single_content(client: &reqwest::Client, product_id: &str) -> Result<String,Error> {
    let catalog = super::displaycatalog::find_products_by_id(client, product_id.into(), "neutral".into(), vec!["en".into(), "neutral".into()])
        .await.map_err(|_| FAILED)?;
    desktop_content(catalog.product)
}

fn desktop_content(product: Product) -> Result<String,Error> {
    let mut ids = Vec::new();
    for availability in product.display_sku_availabilities {
        for package in availability.sku.properties.packages {
            if package.platform_dependencies.iter().any(|dep| dep.platform_name == "Windows.Desktop") {
                if let Some(id) = package.content_id { ids.push(id); }
            }
        }
    }
    ids.sort(); ids.dedup();
    if ids.len() != 1 { return Err(UNSUPPORTED.into()); }
    let id = ids.pop().ok_or(FAILED)?;
    if id.len() != 36 || !id.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-') { return Err(FAILED.into()); }
    Ok(id)
}

async fn update_token(client: &reqwest::Client, device: LegacyToken, user: LegacyToken) -> Result<XstsResponse,Error> {
    // Keep an upstream authentication failure within this one lookup. A
    // cancelled read must also stop the isolated network task.
    let xsts_client = client.clone();
    let xsts_task = tokio::spawn(async move {
        super::xbox::run(&xsts_client, device, user, "http://update.xboxlive.com").await
    });
    let _cancel_xsts = AbortOnDrop(xsts_task.abort_handle());
    Ok(xsts_task.await.map_err(|_| FAILED)?.map_err(|_| FAILED)?)
}

async fn package_query(client: &reqwest::Client, id: &str, xsts: XstsResponse, session_current: impl Fn() -> bool) -> Result<String,Error> {
    require_current(&session_current)?;
    let response = client.get(format!("{}/GetBasePackage/{id}", crate::XBOX_LIVE_PACKAGES_PC))
        .header("x-xbl-contract-version", "3")
        .header("Authorization", super::xbox::get_xsts_auth_header(xsts).map_err(|_| FAILED)?)
        .send().await.map_err(|_| FAILED)?;
    if matches!(response.status().as_u16(), 401 | 403) { return Err(DENIED.into()); }
    let mut response = response.error_for_status().map_err(|_| FAILED)?;
    const LIMIT: usize = 8 * 1024 * 1024;
    if response.content_length().is_some_and(|size| size > LIMIT as u64) { return Err(FAILED.into()); }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| FAILED)? {
        if body.len() + chunk.len() > LIMIT { return Err(FAILED.into()); }
        body.extend_from_slice(&chunk);
    }
    let PackageResponse::Found(package) = serde_json::from_slice(&body).map_err(|_| FAILED)? else { return Err(DENIED.into()); };
    if !package.package_found || !package.content_id.eq_ignore_ascii_case(&id) { return Err(FAILED.into()); }
    verified_version(&package.version, session_current)
}

// Only shared within a dedicated update-check service. No disk cache, no
// version caching, and no credentials are sent to the public catalog.
type Lookup = (String, tokio::sync::oneshot::Sender<Option<String>>);
struct Grant { binding: String, token: XstsResponse, issued: std::time::Instant }
#[derive(Default)]
pub struct UpdateBatch {
    pending: std::sync::Mutex<(u64, Vec<Lookup>)>,
    grant: tokio::sync::Mutex<Option<Arc<Grant>>>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all="PascalCase")]
struct CatalogRow {
    product_id: String,
    #[serde(flatten)] product: Product,
}

async fn catalog_batch(client: &reqwest::Client, ids: Vec<String>) -> Option<Vec<CatalogRow>> {
    #[derive(serde::Deserialize)]
    struct Batch { #[serde(rename="Products")] products: Vec<CatalogRow> }
    let url = format!("https://displaycatalog.mp.microsoft.com/v7.0/products?bigIds={}&market=neutral&languages=en,neutral",ids.join(","));
    let mut response = client.get(url).timeout(std::time::Duration::from_secs(5))
        .send().await.ok()?.error_for_status().ok()?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if body.len() + chunk.len() > 8 * 1024 * 1024 { return None; }
        body.extend_from_slice(&chunk);
    }
    Some(serde_json::from_slice::<Batch>(&body).ok()?.products)
}

fn deliver(group: Vec<Lookup>, rows: Vec<CatalogRow>) {
    for (product, send) in group {
        let mut matches = rows.iter().filter(|row| row.product_id.eq_ignore_ascii_case(&product));
        let id = match (matches.next(), matches.next()) {
            (Some(row), None) => desktop_content(row.product.clone()).ok(),
            _ => None,
        };
        let _ = send.send(id);
    }
}

impl UpdateBatch {
    async fn lookup<F: std::future::Future<Output=Option<Vec<CatalogRow>>>>(&self, product: &str, fetch: impl FnOnce(Vec<String>)->F) -> Option<String> {
        let (send, receive) = tokio::sync::oneshot::channel();
        let generation = {
            let mut queue = self.pending.lock().ok()?;
            queue.1.retain(|(_, tx)| !tx.is_closed());
            if queue.1.len() >= 4 { return None; }
            queue.1.push((product.to_owned(), send));
            queue.0
        };
        // Any surviving waiter can lead. Dropping the leader closes its
        // senders, letting the others fall back to their own single lookup.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let group = {
            let mut queue = self.pending.lock().ok()?;
            if queue.0 == generation {
                queue.0 = queue.0.wrapping_add(1);
                std::mem::take(&mut queue.1)
            } else { Vec::new() }
        };
        if !group.is_empty() {
            let mut ids: Vec<_> = group.iter().map(|(id,_)| id.clone()).collect();
            ids.sort(); ids.dedup();
            let rows = if ids.len()>1 { fetch(ids).await.unwrap_or_default() } else { Vec::new() };
            deliver(group, rows);
        }
        receive.await.ok().flatten()
    }

    async fn acquire(&self, binding: &str, issue: impl std::future::Future<Output=Result<XstsResponse,Error>>) -> Result<Arc<Grant>,Error> {
        let mut slot = self.grant.lock().await;
        if let Some(grant) = slot.as_ref().filter(|g| g.binding == binding
            && g.issued.elapsed().as_secs() < 60 && g.token.not_after > chrono::Utc::now()+chrono::Duration::seconds(60)) {
            return Ok(grant.clone());
        }
        let token = issue.await?;
        if token.not_after <= chrono::Utc::now() { return Err(DENIED.into()); }
        let grant = Arc::new(Grant { binding: binding.into(), token, issued: std::time::Instant::now() });
        *slot = Some(grant.clone());
        Ok(grant)
    }

    pub async fn latest(&self, client: &reqwest::Client, product: &str, installed: &str,
        device: LegacyToken, snapshot: &crate::tokens::UserTokenSnapshot, current: impl Fn() -> bool) -> Result<String, Error> {
        validate(product, installed)?;
        if snapshot.role()!=crate::tokens::AccountRole::License {return Err(DENIED.into());}
        let crate::models::secrets::Token::Legacy(user) = snapshot.token() else {return Err(DENIED.into())};
        let id = match self.lookup(product, |ids| catalog_batch(client, ids)).await {
            Some(id) => id,
            None => single_content(client,product).await?,
        };
        require_current(&current)?;
        let grant = self.acquire(&snapshot.cache_binding(), update_token(client,device,user)).await?;
        let result = package_query(client,&id,grant.token.clone(),current).await;
        if matches!(&result, Err(error) if error.hresult == DENIED) {
            let mut slot = self.grant.lock().await;
            if slot.as_ref().is_some_and(|g| Arc::ptr_eq(g,&grant)) { *slot=None; }
        }
        result
    }
}

fn verified_version(raw: &str, session_current: impl FnOnce() -> bool) -> Result<String, Error> {
    // Both 'no update' and 'newer version' are private results. Check before
    // parsing or attaching even a malformed version to a diagnostic result.
    require_current(session_current)?;
    package_version(raw).map_err(|hr| Error::new(hr, "latest-version", raw))
}

fn require_current(session_current: impl FnOnce() -> bool) -> Result<(), Error> {
    if session_current() { Ok(()) } else { Err(Error::new(DENIED, "store-session-changed", "")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn batch_counts_scope_expiry_and_exact_mapping() {
        use std::cell::Cell;
        let batch = UpdateBatch::default();
        let calls = Cell::new(0);
        let content = "01234567-89ab-cdef-0123-456789abcdef";
        let row = || serde_json::from_value::<CatalogRow>(serde_json::json!({"ProductId":"AAA000000001",
            "DisplaySkuAvailabilities":[{"Availabilities":[],"Sku":{"Properties":{"Packages":[{"ContentId":content,
                "PlatformDependencies":[{"PlatformName":"Windows.Desktop"}]}]}}}]})).unwrap();
        let fetch = |ids:Vec<String>| { calls.set(calls.get()+1); assert_eq!(ids.len(),4); std::future::ready(Some(vec![row()])) };
        let (a,b,c,d)=tokio::join!(batch.lookup("AAA000000001",fetch),batch.lookup("AAA000000002",fetch),
            batch.lookup("AAA000000003",fetch),batch.lookup("AAA000000004",fetch));
        assert_eq!((calls.get(),a.as_deref(),b,c,d),(1,Some(content),None,None,None));
        let (send,recv)=tokio::sync::oneshot::channel();
        deliver(vec![("AAA000000001".into(),send)],vec![row(),row()]);
        assert_eq!(recv.await.unwrap(),None);
        let issued=Cell::new(0);
        let issue=|seconds:i64| { let issued=&issued; async move {
            issued.set(issued.get()+1);
            tokio::task::yield_now().await;
            Ok(serde_json::from_value(serde_json::json!({"NotAfter":chrono::Utc::now()+chrono::Duration::seconds(seconds),
                "Token":"fixture","DisplayClaims":{}})).unwrap())
        }};
        let (a,b)=tokio::join!(batch.acquire("first",issue(300)),batch.acquire("first",issue(300)));
        assert!(Arc::ptr_eq(&a.unwrap(),&b.unwrap())); assert_eq!(issued.get(),1);
        batch.acquire("next",issue(10)).await.unwrap();
        batch.acquire("next",issue(300)).await.unwrap();
        assert_eq!(issued.get(),3);
        assert!(batch.acquire("expired",issue(-5)).await.is_err());
    }

    #[tokio::test]
    #[ignore="live public catalog, no credentials"]
    async fn public_batch_matches_single_desktop_content() {
        let client=reqwest::Client::new();
        let ids=vec!["C2KDNLT2H7DM".to_owned(),"9NJDD0JGPP2Q".to_owned()];
        let rows=catalog_batch(&client,ids.clone()).await.unwrap();
        for id in ids {
            let mut matching=rows.iter().filter(|row|row.product_id==id);
            let batch=desktop_content(matching.next().unwrap().product.clone());
            assert!(matching.next().is_none());
            let single=single_content(&client,&id).await;
            assert_eq!(batch.map_err(|e|e.hresult),single.map_err(|e|e.hresult));
        }
    }

    #[test]
    fn stale_session_never_publishes_any_valid_version() {
        for raw in ["1.0.0.0", "9.12.3.4.01234567-89ab-cdef-0123-456789abcdef"] {
            let error = verified_version(raw, || false).unwrap_err();
            assert_eq!(error.hresult, DENIED);
            assert!(error.version.is_empty());
            assert_eq!(verified_version(raw, || true).unwrap(), package_version(raw).unwrap());
        }
        assert!(verified_version("9.2.3.4.extra", || false).unwrap_err().version.is_empty());
    }
}
