//! Direct Store Edge / Windows Update delivery. Never uses GetBasePackage.
use crate::package_limits::MAX_ARCHIVE;
use base64::{Engine, engine::general_purpose::STANDARD};
use quick_xml::{Reader, events::Event};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path, time::Duration};

pub(crate) type Result<T> = std::result::Result<T, &'static str>;
const LIMIT: usize = 16 * 1024 * 1024;
const CLIENT: &str = "https://fe3.delivery.mp.microsoft.com/ClientWebService/client.asmx";
const DEVICE: &str = "BranchReadinessLevel=CB;CurrentBranch=rs_prerelease;FlightRing=WIS;AttrDataVer=21;InstallLanguage=en-US;OSUILocale=en-US;InstallationType=Client;FlightingBranchName=external;OSSkuId=48;FlightContent=Branch;App=WU;AppVer=10.0.19041.1;OSArchitecture=AMD64;UpdateManagementGroup=2;IsFlightingEnabled=1;IsDeviceRetailDemo=0;TelemetryLevel=3;OSVersion=10.0.19041.1;DeviceFamily=Windows.Desktop;";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Provenance {
    pub product: String,
    pub sku: String,
    pub content_id: String,
    pub category_id: String,
    pub bundle_id: String,
    pub update_id: String,
    pub revision: u32,
    pub package_full_name: String,
    pub sha256: String,
    pub size: u64,
}
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Binding {
    pub encrypted: bool,
    pub provenance: Provenance,
    pub name: String,
    pub version: String,
    pub publisher_id: String,
    sha1: String,
}

impl Binding {
    /// Retail SKUs can grant the same package. Only the commercial SKU may
    /// differ; catalog identity, FE3 binding and archive integrity must agree.
    pub(crate) fn same_package(&self, other: &Self) -> bool {
        let mut other = other.clone();
        other.provenance.sku.clone_from(&self.provenance.sku);
        self == &other
    }
}

/// The catalog mirror serves the same FE3-bound bytes over authenticated TLS.
/// Only the demonstrated Microsoft front doors may be rewritten to that mirror;
/// other Microsoft delivery hosts must already offer HTTPS.
fn encrypted_delivery_url(location: &str) -> Result<reqwest::Url> {
    let mut url = reqwest::Url::parse(location).map_err(|_| "delivery-host-invalid")?;
    if !url.username().is_empty() || url.password().is_some()
        || !matches!(url.port(), None | Some(80) | Some(443)) {
        return Err("delivery-host-invalid");
    }
    match (url.scheme(), url.host_str()) {
        ("http" | "https", Some("tlu.dl.delivery.mp.microsoft.com" | "dl.delivery.mp.microsoft.com")) => {
            url.set_scheme("https").map_err(|_| "delivery-host-invalid")?;
            url.set_host(Some("catalog.sf.tlu.dl.delivery.mp.microsoft.com")).map_err(|_| "delivery-host-invalid")?;
            url.set_port(None).map_err(|_| "delivery-host-invalid")?;
        }
        ("https", Some(host)) if host.ends_with(".dl.delivery.mp.microsoft.com") && url.port().is_none_or(|p| p == 443) => (),
        _ => return Err("delivery-https-required"),
    }
    Ok(url)
}

pub(crate) fn publisher_id(publisher: &str) -> String {
    let bytes: Vec<u8> = publisher
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let hash = Sha256::digest(bytes);
    let mut result = String::new();
    let mut bits = 0u32;
    let mut count = 0;
    for byte in &hash[..8] {
        bits = (bits << 8) | u32::from(*byte);
        count += 8;
        while count >= 5 {
            count -= 5;
            result
                .push(b"0123456789abcdefghjkmnpqrstvwxyz"[((bits >> count) & 31) as usize] as char);
        }
    }
    if count > 0 {
        result.push(
            b"0123456789abcdefghjkmnpqrstvwxyz"[((bits << (5 - count)) & 31) as usize] as char,
        );
    }
    result
}
pub(crate) fn version(value: &str) -> Result<[u16; 4]> {
    let parts = value
        .split('.')
        .map(|p| {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err("version-invalid");
            }
            p.parse().map_err(|_| "version-invalid")
        })
        .collect::<Result<Vec<u16>>>()?;
    parts.try_into().map_err(|_| "version-invalid")
}
fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 4096)
        .ok_or("delivery-binding-invalid")
}
fn one<T>(mut values: Vec<T>) -> Result<T> {
    if values.len() != 1 {
        return Err("delivery-binding-ambiguous");
    }
    Ok(values.remove(0))
}
fn uuid(s: &str) -> Result<String> {
    uuid::Uuid::parse_str(s)
        .map(|u| u.to_string())
        .map_err(|_| "delivery-binding-invalid")
}
fn digest(s: &str, size: usize) -> Result<Vec<u8>> {
    STANDARD
        .decode(s)
        .ok()
        .filter(|b| b.len() == size)
        .ok_or("delivery-digest-missing")
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// Small bounded XML tree, including FE3's escaped Xml fragments. No DTD or entities.
#[derive(Default)]
struct Node {
    name: String,
    attrs: BTreeMap<String, String>,
    text: String,
    children: Vec<Node>,
}
impl Node {
    fn all<'a>(&'a self, name: &str) -> Vec<&'a Node> {
        let mut out = Vec::new();
        if self.name == name {
            out.push(self);
        }
        for child in &self.children {
            out.extend(child.all(name));
        }
        out
    }
    fn child(&self, name: &str) -> Result<&Node> {
        one(self.children.iter().filter(|c| c.name == name).collect())
    }
    fn attr(&self, name: &str) -> Result<&str> {
        self.attrs
            .get(name)
            .map(String::as_str)
            .ok_or("delivery-binding-invalid")
    }
}
fn xml(raw: &[u8]) -> Result<Node> {
    parse_xml(raw, false)
}
fn parse_xml(raw: &[u8], fragment: bool) -> Result<Node> {
    if raw.len() > LIMIT {
        return Err("metadata-size");
    }
    let mut reader = Reader::from_reader(raw);
    reader.config_mut().expand_empty_elements = true;
    let mut stack = vec![Node::default()];
    let mut count = 0;
    loop {
        match reader.read_event().map_err(|_| "metadata-xml")? {
            Event::Start(e) => {
                count += 1;
                if count > 100_000 || stack.len() > 64 {
                    return Err("metadata-size");
                }
                let mut n = Node {
                    name: e.local_name().as_ref().to_owned(),
                    ..Default::default()
                };
                for attr in e.attributes() {
                    let attr = attr.map_err(|_| "metadata-xml")?;
                    let key = attr.key.as_ref().to_owned();
                    let value = attr
                        .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .map_err(|_| "metadata-xml")?
                        .into_owned();
                    if n.attrs.insert(key, value).is_some() {
                        return Err("metadata-xml");
                    }
                }
                stack.push(n);
            }
            Event::Text(t) => stack.last_mut().unwrap().text.push_str(t.as_ref()),
            Event::GeneralRef(r) => {
                let value = match r.as_ref() {
                    "lt" => '<',
                    "gt" => '>',
                    "amp" => '&',
                    "quot" => '"',
                    "apos" => '\'',
                    _ => r
                        .resolve_char_ref()
                        .map_err(|_| "metadata-xml")?
                        .ok_or("metadata-xml")?,
                };
                stack.last_mut().unwrap().text.push(value);
            }
            Event::End(_) => {
                if stack.len() <= 1 {
                    return Err("metadata-xml");
                }
                let mut n = stack.pop().unwrap();
                if n.name == "Xml" && !n.text.trim().is_empty() {
                    if fragment {
                        return Err("metadata-xml");
                    }
                    n.children = parse_xml(
                        format!("<Fragments>{}</Fragments>", n.text).as_bytes(),
                        true,
                    )?
                    .children
                    .remove(0)
                    .children;
                    n.text.clear();
                }
                stack.last_mut().unwrap().children.push(n);
            }
            Event::DocType(_) => return Err("metadata-xml"),
            Event::Eof => break,
            Event::CData(t) => stack.last_mut().unwrap().text.push_str(t.as_ref()),
            _ => (),
        }
    }
    if stack.len() != 1 || stack[0].children.len() != 1 {
        return Err("metadata-xml");
    }
    Ok(stack.remove(0))
}

pub(crate) struct Delivery {
    client: reqwest::Client,
    #[cfg(test)]
    pub base: Option<String>,
}
impl Delivery {
    pub fn new() -> Result<Self> {
        let cert = reqwest::Certificate::from_pem(include_bytes!(
            "store_delivery/microsoft-root-2011.pem"
        ))
        .map_err(|_| "metadata-trust")?;
        let client = reqwest::Client::builder()
            .add_root_certificate(cert)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|_| "http-client")?;
        Ok(Self {
            client,
            #[cfg(test)]
            base: None,
        })
    }
    fn endpoint(&self, real: String, _test_path: &str) -> String {
        #[cfg(test)]
        if let Some(base) = &self.base {
            return format!("{base}/{_test_path}");
        }
        real
    }
    async fn bytes(&self, request: reqwest::RequestBuilder) -> Result<Vec<u8>> {
        for attempt in 0..3 {
            let result = request.try_clone().ok_or("http-request")?.send().await;
            match result {
                Ok(mut response) if response.status().is_success() => {
                    let mut out = Vec::new();
                    while let Some(chunk) =
                        response.chunk().await.map_err(|_| "metadata-transport")?
                    {
                        if out.len() + chunk.len() > LIMIT {
                            return Err("metadata-size");
                        }
                        out.extend_from_slice(&chunk);
                    }
                    return Ok(out);
                }
                Ok(response)
                    if !response.status().is_server_error()
                        && response.status().as_u16() != 429 =>
                {
                    return Err("metadata-http");
                }
                _ => (),
            }
            if attempt < 2 {
                tokio::time::sleep(Duration::from_millis(200 * (attempt + 1))).await;
            }
        }
        Err("metadata-transport")
    }
    async fn json(&self, address: String, path: &str) -> Result<Value> {
        serde_json::from_slice(
            &self
                .bytes(self.client.get(self.endpoint(address, path)))
                .await?,
        )
        .map_err(|_| "metadata-json")
    }
    async fn soap(&self, action: &str, body: &str) -> Result<Node> {
        let real = if action == "GetExtendedUpdateInfo2" {
            format!("{CLIENT}/secured")
        } else {
            CLIENT.into()
        };
        let now = chrono::Utc::now();
        let ticket = if action == "GetCookie" {
            "<User />"
        } else {
            "Retail"
        };
        let envelope = format!(
            r#"<s:Envelope xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header><a:Action s:mustUnderstand="1">http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/{action}</a:Action><a:MessageID>urn:uuid:{}</a:MessageID><a:To s:mustUnderstand="1">{real}</a:To><o:Security s:mustUnderstand="1" xmlns:o="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><Timestamp xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"><Created>{}</Created><Expires>{}</Expires></Timestamp><wuws:WindowsUpdateTicketsToken wsu:id="ClientMSA" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:wuws="http://schemas.microsoft.com/msus/2014/10/WindowsUpdateAuthorization"><TicketType Name="MSA" Version="1.0" Policy="MBI_SSL">{ticket}</TicketType></wuws:WindowsUpdateTicketsToken></o:Security></s:Header><s:Body><{action} xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">{body}</{action}></s:Body></s:Envelope>"#,
            uuid::Uuid::new_v4(),
            now.to_rfc3339(),
            (now + chrono::Duration::minutes(5)).to_rfc3339()
        );
        xml(&self
            .bytes(
                self.client
                    .post(self.endpoint(real, action))
                    .header("Content-Type", "application/soap+xml; charset=utf-8")
                    .body(envelope),
            )
            .await?)
    }
    async fn product_metadata(&self, product: &str, market: &str) -> Result<(Value, Value)> {
        if market.len() != 2 || !market.bytes().all(|c| c.is_ascii_uppercase()) { return Err("market-invalid"); }
        let edge = self.json(format!("https://storeedgefd.dsx.mp.microsoft.com/v9.0/products/{product}?market={market}&locale=en-us&deviceFamily=Windows.Desktop"), "edge").await?;
        let catalog = self.json(format!("https://displaycatalog.mp.microsoft.com/v7.0/products/{product}?market={market}&languages=en,neutral"), "catalog").await?;
        Ok((edge, catalog))
    }
    pub async fn discover_in_market(&self, product: &str, explicit: Option<&str>, market: &str, content_id: Option<&str>, accept_appx: bool) -> Result<Binding> {
        let (edge, catalog) = self.product_metadata(product, market).await?;
        let mut binding = select_content(product, explicit, content_id, &edge, &catalog, accept_appx)?;
        let sync = self.sync(&binding.provenance.category_id).await?;
        bind_file(&mut binding, &sync)?;
        Ok(binding)
    }
    /// Enumerate current retail SKU bindings before account authorization chooses
    /// one. A product may expose several SKUs for the same package bytes.
    pub async fn discover_encrypted(&self, product: &str, explicit: Option<&str>, market: &str, content_id: Option<&str>, selected_sku: Option<&str>) -> Result<Vec<Binding>> {
        self.discover_packages(product, explicit, market, content_id, selected_sku, true).await
    }
    pub async fn discover_packages(&self, product: &str, explicit: Option<&str>, market: &str, content_id: Option<&str>, selected_sku: Option<&str>, encrypted_only: bool) -> Result<Vec<Binding>> {
        let (edge, catalog) = self.product_metadata(product, market).await?;
        let rows = catalog["Product"]["DisplaySkuAvailabilities"].as_array().ok_or("eligibility-missing")?;
        if !encrypted_only && !rows.iter().any(|row| row["Sku"]["Properties"]["Packages"].as_array().is_some_and(|packages|
            packages.iter().any(|p| matches!(p["PackageFormat"].as_str(), Some("EAppxBundle" | "EAppx")) && content_id.is_none_or(|id| p["ContentId"].as_str() == Some(id))))) {
            // Preserve the established unencrypted selection and refusal contract.
            let mut binding = select_content(product, explicit, content_id, &edge, &catalog, true)?;
            if selected_sku.is_some_and(|sku| sku != binding.provenance.sku) { return Err("product-sku-mismatch"); }
            let sync = self.sync(&binding.provenance.category_id).await?;
            bind_file(&mut binding, &sync)?;
            return Ok(vec![binding]);
        }
        if rows.len() > 256 { return Err("eligibility-ambiguous"); }
        let mut bindings: Vec<Binding> = Vec::new();
        for row in rows {
            let sku = &row["Sku"];
            if sku["Properties"]["IsTrial"] != false || sku["Properties"]["IsPreOrder"] == true
                || selected_sku.is_some_and(|id| sku["SkuId"].as_str() != Some(id))
                || content_id.is_some_and(|id| !sku["Properties"]["Packages"].as_array().is_some_and(|p| p.iter().any(|p| p["ContentId"].as_str() == Some(id)))) { continue; }
            let mut packages = Vec::new();
            if let Some(offered) = sku["Properties"]["Packages"].as_array() {
                for package in offered {
                    if (if encrypted_only { !matches!(package["PackageFormat"].as_str(), Some("EAppxBundle" | "EAppx")) }
                        else { !matches!(package["PackageFormat"].as_str(), Some("Appx" | "AppxBundle" | "EAppxBundle" | "EAppx")) })
                        || content_id.is_some_and(|id| package["ContentId"].as_str() != Some(id)) { continue; }
                    let full = text(package, "PackageFullName")?;
                    let parts: Vec<_> = full.split('_').collect();
                    if parts.len() != 5 { return Err("delivery-binding-invalid"); }
                    if matches!(parts[2], "x64" | "neutral") || (parts[2] == "x86" && package["PackageFormat"] == "EAppx") { packages.push(package.clone()); }
                }
            }
            if packages.is_empty() { continue; }
            let mut scoped_row = row.clone();
            scoped_row["Sku"]["Properties"]["Packages"] = serde_json::json!(packages);
            let mut scoped = catalog.clone();
            scoped["Product"]["DisplaySkuAvailabilities"] = serde_json::json!([scoped_row]);
            let mut binding = select_content_format(product, explicit, content_id, &edge, &scoped, true, true)?;
            if let Some(old) = bindings.iter().find(|b| b.provenance.sku == binding.provenance.sku) {
                // Compare all catalog bindings, before FE3 has filled the first
                // candidate's update/size fields. Conflicting Content IDs or
                // delivery categories must not disappear during deduplication.
                let mut original = old.provenance.clone();
                original.update_id.clear();
                original.revision = 0;
                original.size = 0;
                if original != binding.provenance { return Err("delivery-binding-ambiguous"); }
                continue;
            }
            let sync = self.sync(&binding.provenance.category_id).await?;
            bind_file(&mut binding, &sync)?;
            bindings.push(binding);
        }
        if bindings.is_empty() { return Err("eligibility-missing"); }
        Ok(bindings)
    }
    async fn sync(&self, category: &str) -> Result<Node> {
        let now = chrono::Utc::now();
        let cookie = self.soap("GetCookie", &format!("<oldCookie/><lastChange>{}</lastChange><currentTime>{}</currentTime><protocolVersion>1.40</protocolVersion>", (now-chrono::Duration::days(730)).to_rfc3339(), now.to_rfc3339())).await?;
        let encrypted = one(cookie.all("EncryptedData"))?;
        let body = include_str!("store_delivery/sync.xml")
            .replace("{cookie}", &quick_xml::escape::escape(&encrypted.text))
            .replace("{category}", category)
            .replace("{device}", DEVICE);
        self.soap("SyncUpdates", &body).await
    }
    /// Requery the authorized application's delivery category, never a guessed
    /// product, arbitrary URL or separate account. Returned files are candidates;
    /// only verified manifests establish framework status and dependency edges.
    pub async fn framework_candidates(&self, application: &Binding) -> Result<Vec<Binding>> {
        let sync = self.sync(&application.provenance.category_id).await?;
        let mut candidates: Vec<Binding> = Vec::new();
        let mut offered = 0;
        for update in sync.all("Update") {
            for file in update.all("File") {
                let Some(full) = file.attrs.get("InstallerSpecificIdentifier") else {
                    continue;
                };
                let parts: Vec<_> = full.split('_').collect();
                if parts.len() != 5
                    || !super::uwp_package::framework_architecture_matches(application.provenance.package_full_name.split('_').nth(2).unwrap_or(""), parts[2])
                    || !parts[3].is_empty()
                {
                    continue;
                }
                offered += 1;
                if offered > 256 {
                    return Err("framework-candidate-limit");
                }
                version(parts[1])?;
                let properties = one(update.all("ExtendedProperties"))?;
                let sha = one(file
                    .all("AdditionalDigest")
                    .into_iter()
                    .filter(|d| d.attrs.get("Algorithm").is_some_and(|a| a == "SHA256"))
                    .collect())?;
                let mut candidate = Binding {
                    encrypted: false,
                    name: parts[0].into(),
                    version: parts[1].into(),
                    publisher_id: parts[4].into(),
                    sha1: String::new(),
                    provenance: Provenance {
                        content_id: uuid(properties.attr("PackageContentId")?)?,
                        package_full_name: full.clone(),
                        sha256: hex(&digest(&sha.text, 32)?),
                        ..application.provenance.clone()
                    },
                };
                bind_update_file(&mut candidate, &sync, update, file)?;
                if let Some(existing) = candidates.iter_mut().find(|old| {
                    old.provenance.package_full_name == candidate.provenance.package_full_name
                }) {
                    // FE3 may publish the same exact Content ID and bytes under
                    // multiple updates in this authorized delivery category.
                    if existing.provenance.content_id != candidate.provenance.content_id
                        || existing.provenance.sha256 != candidate.provenance.sha256
                        || existing.provenance.size != candidate.provenance.size
                        || existing.sha1 != candidate.sha1
                    {
                        return Err("delivery-binding-ambiguous");
                    }
                    if candidate.provenance.update_id < existing.provenance.update_id
                        || (candidate.provenance.update_id == existing.provenance.update_id
                            && candidate.provenance.revision > existing.provenance.revision)
                    {
                        *existing = candidate;
                    }
                } else {
                    candidates.push(candidate);
                }
            }
        }
        Ok(candidates)
    }
    async fn location(&self, binding: &Binding) -> Result<String> {
        let p = &binding.provenance;
        let body = format!(
            "<updateIDs><UpdateIdentity><UpdateID>{}</UpdateID><RevisionNumber>{}</RevisionNumber></UpdateIdentity></updateIDs><infoTypes><XmlUpdateFragmentType>FileUrl</XmlUpdateFragmentType><XmlUpdateFragmentType>FileDecryption</XmlUpdateFragmentType></infoTypes><deviceAttributes>{DEVICE}</deviceAttributes>",
            p.update_id, p.revision
        );
        let locations = self.soap("GetExtendedUpdateInfo2", &body).await?;
        let mut matches = Vec::new();
        for location in locations.all("FileLocation") {
            if location.child("FileDigest")?.text == binding.sha1 {
                let url = location.child("Url")?.text.clone();
                let parsed = reqwest::Url::parse(&url).map_err(|_| "delivery-host-invalid")?;
                let allowed = matches!(parsed.scheme(), "http" | "https")
                    && parsed
                        .host_str()
                        .is_some_and(|s| s == "dl.delivery.mp.microsoft.com" || s.ends_with(".dl.delivery.mp.microsoft.com"))
                    && parsed.username().is_empty()
                    && parsed.password().is_none()
                    && matches!(parsed.port(), None | Some(80) | Some(443));
                #[cfg(test)]
                let allowed = allowed
                    || self
                        .base
                        .as_ref()
                        .is_some_and(|b| url.starts_with(&format!("{b}/payload")));
                if !allowed {
                    return Err("delivery-host-invalid");
                }
                matches.push(url);
            }
        }
        matches.sort();
        matches.dedup();
        // Prefer HTTPS if offered; HTTP bytes still require both digest and SDK verification.
        matches.sort_by_key(|s| !s.starts_with("https:"));
        matches
            .into_iter()
            .next()
            .ok_or("delivery-location-missing")
    }
    pub async fn download_progress(&self, binding: &Binding, path: &Path,
        progress: &mut crate::bundle_operation::Progress, control: &crate::bundle_operation::Cancellation) -> Result<()> {
        use std::io::{Seek, Write};
        let mut file = std::fs::File::create(path).map_err(|_| "download-write")?;
        let mut hash = Sha256::new();
        let mut size = 0u64;
        for attempt in 0..3 {
            control.check()?;
            let location = progress.transfer(self.location(binding), control).await??;
            let url = if binding.encrypted { encrypted_delivery_url(&location)? }
                else { reqwest::Url::parse(&location).map_err(|_| "delivery-host-invalid")? };
            // Controlled commands exercise production host validation/rewrite
            // before substituting their account-free transport fixture.
            #[cfg(test)]
            let url = if binding.encrypted && self.base.is_some() {
                assert_eq!(url.scheme(), "https");
                if location.starts_with("http://tlu.dl.delivery.mp.microsoft.com/")
                    || location.starts_with("http://dl.delivery.mp.microsoft.com/") {
                    assert_eq!(url.host_str(), Some("catalog.sf.tlu.dl.delivery.mp.microsoft.com"));
                }
                let mut local = reqwest::Url::parse(self.base.as_ref().unwrap()).unwrap();
                local.set_path(url.path()); local.set_query(url.query());
                local
            } else { url };
            // This client has no account headers, cookies or content keys and
            // refuses redirects, including redirects away from validated HTTPS.
            let mut request = self.client.get(url).header("Accept-Encoding", "identity").timeout(Duration::from_secs(3600));
            if size > 0 { request = request.header(reqwest::header::RANGE, format!("bytes={size}-")); }
            let result = progress.transfer(request.send(), control).await?;
            if let Ok(mut response) = result {
                if response.status().is_success() {
                    if response.status() == reqwest::StatusCode::PARTIAL_CONTENT {
                        let expected = format!("bytes {size}-{}/{}", binding.provenance.size - 1, binding.provenance.size);
                        if response.headers().get(reqwest::header::CONTENT_RANGE).and_then(|header| header.to_str().ok()) != Some(expected.as_str()) {
                            return Err("delivery-range-mismatch");
                        }
                    } else if response.status() == reqwest::StatusCode::OK {
                        // A server may ignore Range. Restart this package visibly;
                        // aggregate network bytes still include the earlier transfer.
                        file.set_len(0).map_err(|_| "download-write")?;
                        file.rewind().map_err(|_| "download-write")?;
                        hash = Sha256::new(); size = 0;
                        progress.package_position(0);
                    } else { return Err("delivery-http"); }
                    let mut interrupted = false;
                    loop {
                        match progress.transfer(response.chunk(), control).await? {
                            Ok(Some(chunk)) => {
                                size = size.checked_add(chunk.len() as u64).ok_or("delivery-size-mismatch")?;
                                if size > binding.provenance.size { return Err("delivery-size-mismatch"); }
                                file.write_all(&chunk).map_err(|_| "download-write")?;
                                progress.transferred(chunk.len() as u64);
                                hash.update(chunk);
                            }
                            Ok(None) => break,
                            Err(_) => { interrupted = true; break; }
                        }
                    }
                    if !interrupted {
                        if size != binding.provenance.size { return Err("delivery-size-mismatch"); }
                        if hex(&hash.finalize()) != binding.provenance.sha256 { return Err("delivery-digest-mismatch"); }
                        file.sync_all().map_err(|_| "download-write")?;
                        return Ok(());
                    }
                } else if !matches!(response.status().as_u16(), 401 | 403 | 408 | 429 | 500..=599) {
                    return Err("delivery-http");
                }
            }
            if attempt < 2 { progress.transfer(tokio::time::sleep(Duration::from_millis(200 * (attempt + 1))), control).await?; }
        }
        Err("delivery-interrupted")
    }
}

fn select_content(product: &str, explicit: Option<&str>, content_id: Option<&str>, edge: &Value, catalog: &Value, accept_appx: bool) -> Result<Binding> {
    select_content_format(product, explicit, content_id, edge, catalog, accept_appx, false)
}
fn select_content_format(product: &str, explicit: Option<&str>, content_id: Option<&str>, edge: &Value, catalog: &Value, accept_appx: bool, accept_encrypted: bool) -> Result<Binding> {
    let payload = &edge["Payload"];
    let catalog = &catalog["Product"];
    if text(payload, "ProductId")? != product || text(catalog, "ProductId")? != product {
        return Err("product-sku-mismatch");
    }
    let skus = catalog["DisplaySkuAvailabilities"]
        .as_array()
        .ok_or("eligibility-unsupported")?;
    let mut full_skus = Vec::new();
    for availability in skus {
        let sku = &availability["Sku"];
        if sku["Properties"]["IsTrial"].as_bool() == Some(false)
            && sku["Properties"]["IsPreOrder"].as_bool() != Some(true)
            && content_id.is_none_or(|id| sku["Properties"]["Packages"].as_array().is_some_and(|packages|
                packages.iter().any(|package| package["ContentId"].as_str() == Some(id))))
            && !full_skus.iter().any(|old: &&Value| *old == sku)
        {
            full_skus.push(sku);
        }
    }
    if content_id.is_some() && full_skus.is_empty() { return Err("selected-content-mismatch"); }
    let sku = one(full_skus).map_err(|_| "eligibility-ambiguous")?;
    let sku_id = text(sku, "SkuId")?;
    if sku_id.len() != 4 || !sku_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("product-sku-mismatch");
    }
    let fulfillments = payload["Skus"]
        .as_array()
        .ok_or("delivery-binding-invalid")?;
    let matching = fulfillments
        .iter()
        .filter(|s| s["SkuId"].as_str() == Some(sku_id))
        .collect();
    let fulfillment: Value = serde_json::from_str(text(one(matching)?, "FulfillmentData")?)
        .map_err(|_| "delivery-binding-invalid")?;
    if text(&fulfillment, "ProductId")? != product || text(&fulfillment, "SkuId")? != sku_id {
        return Err("product-sku-mismatch");
    }
    let family = text(&fulfillment, "PackageFamilyName")?;
    let (name, publisher_id) = family.rsplit_once('_').ok_or("delivery-binding-invalid")?;
    let packages = sku["Properties"]["Packages"]
        .as_array()
        .ok_or("version-unavailable")?;
    let requested = explicit.map(version).transpose()?;
    let mut candidates = Vec::new();
    for package in packages {
        if content_id.is_some_and(|id| package["ContentId"].as_str() != Some(id)) { continue; }
        let full = text(package, "PackageFullName")?;
        let parts: Vec<_> = full.split('_').collect();
        if parts.len() != 5
            || parts[0] != name
            || parts[4] != publisher_id
            || !(matches!(parts[2], "x64" | "neutral")
                || (accept_encrypted && parts[2] == "x86" && package["PackageFormat"] == "EAppx"))
        {
            continue;
        }
        let v = version(parts[1])?;
        if requested.is_none_or(|r| r == v) {
            candidates.push((v, package));
        }
    }
    let newest = candidates
        .iter()
        .map(|(v, _)| *v)
        .max()
        .ok_or("version-unavailable")?;
    let package = one(candidates
        .into_iter()
        .filter(|(v, _)| *v == newest)
        .map(|(_, p)| p)
        .collect())
    .map_err(|_| "version-ambiguous")?;
    let format = text(package, "PackageFormat")?;
    let encrypted = accept_encrypted && matches!(format, "EAppxBundle" | "EAppx");
    let standalone = (format == "Appx" && accept_appx) || (format == "EAppx" && encrypted);
    if encrypted && !(super::package_plan::encrypted_bundle_eligible(catalog, sku, package)
        || super::package_plan::encrypted_appx_eligible(catalog, sku, package)) {
        return Err("format-unsupported");
    }
    if !encrypted && text(package, "PackageFormat")? != "AppxBundle" && !standalone {
        return Err("format-unsupported");
    }
    if standalone && !encrypted && !super::package_plan::appx_eligible(catalog, sku, package) {
        return Err("format-unsupported");
    }
    let full = text(package, "PackageFullName")?;
    if full.split('_').nth(3) != Some(if standalone { "" } else { "~" }) {
        return Err("format-unsupported");
    }
    if text(package, "HashAlgorithm")? != "SHA256" {
        return Err("delivery-digest-missing");
    }
    let sha256 = hex(&digest(
        package["Hash"].as_str().ok_or("delivery-digest-missing")?,
        32,
    )?);
    Ok(Binding {
        encrypted,
        name: name.into(),
        version: full.split('_').nth(1).unwrap().into(),
        publisher_id: publisher_id.into(),
        sha1: String::new(),
        provenance: Provenance {
            product: product.into(),
            sku: sku_id.into(),
            content_id: uuid(text(package, "ContentId")?)?,
            category_id: uuid(text(&fulfillment, "WuCategoryId")?)?,
            bundle_id: if standalone && fulfillment.get("WuBundleId").is_none() {
                String::new()
            } else { uuid(text(&fulfillment, "WuBundleId")?)? },
            update_id: String::new(),
            revision: 0,
            package_full_name: full.into(),
            sha256,
            size: 0,
        },
    })
}
fn bind_file(binding: &mut Binding, sync: &Node) -> Result<()> {
    let mut matches = Vec::new();
    for update in sync.all("Update") {
        for file in update.all("File") {
            if file.attrs.get("InstallerSpecificIdentifier")
                == Some(&binding.provenance.package_full_name)
            {
                matches.push((update, file));
            }
        }
    }
    let (update, file) = one(matches)?;
    bind_update_file(binding, sync, update, file)
}

fn bind_update_file(binding: &mut Binding, sync: &Node, update: &Node, file: &Node) -> Result<()> {
    let properties = one(update.all("ExtendedProperties"))?;
    if properties.attr("PackageContentId")? != binding.provenance.content_id
        || !properties
            .attr("PackageIdentityName")?
            .eq_ignore_ascii_case(&binding.name)
    {
        return Err("delivery-binding-invalid");
    }
    let number = &update.child("ID")?.text;
    let info = one(sync
        .all("UpdateInfo")
        .into_iter()
        .filter(|i| i.child("ID").is_ok_and(|n| n.text == *number))
        .collect())?;
    let fragment = info.child("Xml")?;
    let identity = fragment.child("UpdateIdentity")?;
    let app = one(info.all("AppxMetadata"))?;
    if app.attr("PackageMoniker")? != binding.provenance.package_full_name
        || app.attr("IsAppxBundle")?
            != if binding.provenance.package_full_name.split('_').nth(3) == Some("~") {
                "true"
            } else {
                "false"
            }
    {
        return Err("delivery-binding-invalid");
    }
    binding.provenance.update_id = uuid(identity.attr("UpdateID")?)?;
    binding.provenance.revision = identity
        .attr("RevisionNumber")?
        .parse()
        .map_err(|_| "delivery-binding-invalid")?;
    if binding.provenance.revision == 0 {
        return Err("delivery-binding-invalid");
    }
    binding.provenance.size = file
        .attr("Size")?
        .parse()
        .map_err(|_| "delivery-size-mismatch")?;
    if binding.provenance.size == 0 || binding.provenance.size > MAX_ARCHIVE {
        return Err("delivery-size-mismatch");
    }
    if file.attr("DigestAlgorithm")? != "SHA1" {
        return Err("delivery-digest-missing");
    }
    binding.sha1 = file.attr("Digest")?.into();
    digest(&binding.sha1, 20)?;
    let sha = one(file
        .all("AdditionalDigest")
        .into_iter()
        .filter(|d| d.attrs.get("Algorithm").is_some_and(|a| a == "SHA256"))
        .collect())?;
    if hex(&digest(&sha.text, 32)?) != binding.provenance.sha256 {
        return Err("delivery-digest-mismatch");
    }
    Ok(())
}

pub(crate) fn validate_provenance(
    p: &Provenance,
    source_hash: &str,
    name: &str,
    publisher: &str,
) -> Result<()> {
    let parts: Vec<_> = p.package_full_name.split('_').collect();
    if p.product.len() != 12
        || !p
            .product
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        || p.sku.len() != 4
        || !p.sku.bytes().all(|b| b.is_ascii_alphanumeric())
        || p.sha256 != source_hash
        || p.revision == 0
        || p.size == 0
        || p.size > MAX_ARCHIVE
        || parts.len() != 5
        || parts[0] != name
        || !matches!(parts[2], "neutral" | "x64" | "x86")
        || !matches!(parts[3], "~" | "")
        || parts[4] != publisher_id(publisher)
    {
        return Err("installed Store provenance is inconsistent");
    }
    version(parts[1])?;
    if !p.bundle_id.is_empty() || parts[3] == "~" { uuid(&p.bundle_id)?; }
    for id in [&p.content_id, &p.category_id, &p.update_id] {
        uuid(id)?;
    }
    Ok(())
}
