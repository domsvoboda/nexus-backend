//! Read the authoritative Store package version with already-captured tokens.
//! This verifier cannot provision, persist or renew credentials or game files.
use crate::models::{packagespc::PackageResponse, secrets::LegacyToken};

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
    let catalog = super::displaycatalog::find_products_by_id(client, product_id.into(), "neutral".into(), vec!["en".into(), "neutral".into()])
        .await.map_err(|_| FAILED)?;
    let mut ids = Vec::new();
    for availability in catalog.product.display_sku_availabilities {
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

    // Keep an upstream authentication failure within this one lookup. A
    // cancelled read must also stop the isolated network task.
    let xsts_client = client.clone();
    let xsts_task = tokio::spawn(async move {
        super::xbox::run(&xsts_client, device, user, "http://update.xboxlive.com").await
    });
    let _cancel_xsts = AbortOnDrop(xsts_task.abort_handle());
    let xsts = xsts_task.await.map_err(|_| FAILED)?.map_err(|_| FAILED)?;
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
