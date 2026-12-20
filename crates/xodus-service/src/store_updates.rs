//! Real installed-package version check; unknown state is never empty success.
use crate::simple_context::SimpleContext;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use xodus::{api::store_update::{self, Error, FAILED, INVALID, DENIED, UNSUPPORTED, version}, models::secrets::Token};
#[cfg(test)]
use xodus::api::store_update::package_version;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Request {
    product_id: String,
    installed_version: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Response {
    #[serde(rename = "HResult")]
    hresult: u32,
    checked: bool,
    latest_version: String,
    // Only the genuinely verified no-update case is currently implemented.
    // Newer packages need authoritative mandatory/DLC policy, not guessing.
    count: u32,
    // Sanitized diagnostics only: never authentication material or server bodies.
    error_stage: &'static str,
}

fn compare(installed: &str, latest: &str) -> Result<(), u32> {
    if version(installed)? < version(latest)? { Err(UNSUPPORTED) } else { Ok(()) }
}

async fn check(context: &SimpleContext, request: Request) -> Result<String, Error> {
    store_update::validate(&request.product_id, &request.installed_version)?;
    let device = context.device_token.clone().ok_or(DENIED)?;
    let snapshot=context.tokens().user_token_snapshot_role(xodus::tokens::AccountRole::License).map_err(|_|DENIED)?;
    let Token::Legacy(user)=snapshot.token() else{return Err(DENIED.into())};
    let current = || context.tokens().validate_user_token_snapshot(&snapshot).is_ok();
    let latest = if let Some(batch) = &context.update_batch {
        batch.latest(&context.client, &request.product_id, &request.installed_version, device, &snapshot, current).await?
    } else {
        store_update::latest(&context.client, &request.product_id, &request.installed_version, device, user, current).await?
    };
    compare(&request.installed_version, &latest)
        .map_err(|hr| Error::new(hr, "version-comparison", &latest))?;
    Ok(latest)
}

pub async fn handle(context: &SimpleContext, body: &[u8]) -> Response {
    let request = std::str::from_utf8(body).ok().and_then(|text| quick_xml::de::from_str::<Request>(text).ok());
    let result = match request {
        Some(request) => tokio::time::timeout(Duration::from_secs(60), check(context, request)).await.unwrap_or(Err(FAILED.into())),
        None => Err(Error::new(INVALID, "request-xml", "")),
    };
    match result {
        Ok(latest_version) => Response { hresult: 0, checked: true, latest_version, count: 0, error_stage: "" },
        Err(error) => Response { hresult: error.hresult, checked: false, latest_version: error.version, count: 0, error_stage: error.stage },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn native_request_xml() {
        let request: Request = quick_xml::de::from_str("<Request><ProductId>9ABCDEFGHIJK</ProductId><InstalledVersion>1.1.2.0</InstalledVersion></Request>").unwrap();
        assert_eq!(request.product_id, "9ABCDEFGHIJK");
        assert_eq!(request.installed_version, "1.1.2.0");
    }
    #[test] fn exact_versions() { assert_eq!(version("1.2.3.4"), Ok([1,2,3,4])); }
    #[test] fn authoritative_compound_version() {
        let id = "01234567-89ab-cdef-0123-456789abcdef";
        assert_eq!(package_version(&format!("1.1.2.0.{id}")), Ok("1.1.2.0".into()));
        assert!(package_version("1.1.2.0.unknown").is_err());
        assert!(package_version("1.1.2.0.01234567_89ab-cdef-0123-456789abcdef").is_err());
    }
    #[test] fn malformed_versions_fail() { for v in ["1.2", "1.2.3.-1", "1.2.3.65536", "1.2.3.", "1.2.3. 4"] { assert!(version(v).is_err()); } }
    #[test] fn equal_and_newer_installed() { assert_eq!(compare("1.2.3.4", "1.2.3.4"), Ok(())); assert_eq!(compare("1.2.4.0", "1.2.3.9"), Ok(())); }
    #[test] fn outdated_is_not_empty_success() { assert_eq!(compare("1.2.3.4", "1.2.4.0"), Err(UNSUPPORTED)); }
    #[test] fn unknown_latest_fails() { assert!(compare("1.2.3.4", "unknown").is_err()); }
    #[test] fn wire_hresult_and_verification() {
        let response = Response { hresult: FAILED, checked: false, latest_version: String::new(), count: 0, error_stage: "package-query" };
        let xml = quick_xml::se::to_string(&response).unwrap();
        assert!(xml.contains("<HResult>2147500037</HResult>"));
        assert!(xml.contains("<Checked>false</Checked>"));
    }
}
