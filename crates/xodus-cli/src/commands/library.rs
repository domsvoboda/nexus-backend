//! Read-only Store entitlements. No interactive auth, provisioning, or cloud writes.
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use futures_util::{stream, StreamExt};
use serde_json::{Value, json};
use std::{collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque}, process::ExitCode, time::Duration};
use tokio::time::Instant;
use xodus::tokens::TokenManager;

const MAX_TARGETS: usize = 32;
const TIMEOUT: Duration = Duration::from_secs(45);
const PC_COLLECTION: &str = "fdd9e2a7-0fee-49f6-ad69-4354098401ff";

#[derive(Clone, Copy)]
pub enum Scope<'a> {
    Products(&'a [String]),
    PcGamePass,
}

impl<'a> Scope<'a> {
    pub fn new(ids: &'a [String], include_pc_game_pass: bool) -> Self {
        if include_pc_game_pass { Self::PcGamePass } else { Self::Products(ids) }
    }
    fn within_bounds(self) -> bool {
        !matches!(self, Self::Products(ids) if ids.len() > MAX_TARGETS)
    }
}

fn product_id(id: &str) -> bool {
    id.len() == 12
        && id
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

pub fn parse_product_id(id: &str) -> Result<String, &'static str> {
    product_id(id).then(|| id.to_owned()).ok_or("Expected a Store product ID")
}

fn entry(id: &str, item: &Value) -> Result<Value, &'static str> {
        if !product_id(id) || !item.is_object() { return Err("entitlement-product"); }
        let status = item["status"].as_str().filter(|s|s.len()<40).ok_or("entitlement-status")?;
        let trial = item["isTrial"].as_bool().ok_or("entitlement-trial")?;
        let sharing = item["sharingSource"].as_str().filter(|s|s.len()<40).ok_or("entitlement-sharing")?;
        let expiry = item["endDate"].as_str().filter(|s|s.len()<50)
            .filter(|s|chrono::DateTime::parse_from_rfc3339(s).is_ok()).ok_or("entitlement-expiry")?;
        let parent = match item.get("satisfiedByProductId") {
            None | Some(Value::Null) => None,
            Some(Value::String(id)) if product_id(id) => Some(id.as_str()),
            _ => return Err("entitlement-parent"),
        };
        // Preserve typed Positron provenance for conditional library access.
        // Unknown special licensing flags never become permanent ownership.
        let special = item.get("isPositron").map(|v|v.as_bool()!=Some(false)).unwrap_or(false);
        let positron = item.get("isPositron").and_then(Value::as_bool) == Some(true);
        Ok(json!({"productId":id,"status":status,"isTrial":trial,
            "sharingSource":sharing,"endDate":expiry,"satisfiedByProductId":parent,
            "special":special,"isPositron":positron}))
}

// A malformed row is not ownership. Quarantine that ID across all pages and
// omit its dependent rows, while keeping independently verified entitlements.
#[derive(Default)]
struct Entitlements {
    entries: BTreeMap<String, Value>,
    rejected: HashSet<String>,
    reasons: BTreeMap<&'static str, usize>,
    skipped: usize,
    total: usize,
}

impl Entitlements {
    fn add(&mut self, body: &Value) -> Result<(), &'static str> {
        let rows = body["entitlements"].as_object().ok_or("entitlement-shape")?;
        self.total += rows.len();
        if self.total > 10_000 { return Err("entitlement-count"); }
        for (id, item) in rows {
            match entry(id, item) {
                Ok(row) if !self.rejected.contains(id) => {
                    if self.entries.get(id).is_some_and(|old| old != &row) {
                        self.entries.remove(id);
                        self.rejected.insert(id.clone());
                        self.skipped += 2;
                        *self.reasons.entry("entitlements-inconsistent").or_default() += 1;
                    } else {
                        self.entries.insert(id.clone(), row);
                    }
                }
                Ok(_) => self.skipped += 1,
                Err(reason) => {
                    self.skipped += 1;
                    *self.reasons.entry(reason).or_default() += 1;
                    if product_id(id) {
                        self.rejected.insert(id.clone());
                        if self.entries.remove(id).is_some() { self.skipped += 1; }
                    }
                }
            }
        }
        Ok(())
    }

    fn finish(&mut self) {
        let mut children: HashMap<String, Vec<String>> = HashMap::new();
        for (id, row) in &self.entries {
            if let Some(parent) = row["satisfiedByProductId"].as_str() {
                children.entry(parent.into()).or_default().push(id.clone());
            }
        }
        let mut queue: VecDeque<String> = self.rejected.iter().cloned().collect();
        while let Some(parent) = queue.pop_front() {
            for child in children.remove(&parent).unwrap_or_default() {
                if self.rejected.insert(child.clone()) {
                    self.entries.remove(&child);
                    self.skipped += 1;
                    queue.push_back(child);
                }
            }
        }
    }

    fn merge_bulk(&mut self, mut extra: Self) {
        if self.total + extra.total > 10_000 {
            diagnostic("entitlement-count", 0, 0);
            return;
        }
        // A bad supplemental row cannot quarantine an original feed row.
        // Original rejected parents still disqualify supplemental children.
        extra.rejected.extend(self.rejected.iter().cloned());
        extra.finish();
        self.entries.extend(extra.entries);
        self.skipped += extra.skipped;
        for (stage, count) in extra.reasons { *self.reasons.entry(stage).or_default() += count; }
    }
}

fn diagnostic(stage: &'static str, status: u16, count: usize) {
    // Static stage + bounded numeric metadata only, never a response or account.
    eprintln!("NEXUS_LIBRARY_DIAGNOSTIC_V1 {stage} {status} {count}");
}

async fn query(tokens: &TokenManager, market: &str, scope: Scope<'_>, deadline: Instant) -> Result<Value, &'static str> {
    if market.len() != 2 || !market.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err("market");
    }
    let account = tokens.get_license_user().map_err(|_| "stored-account")?.username;
    let (client, ticket, snapshot) = super::subscription::store_session(tokens, &account).await?;
    read_pages(&client, &ticket, &account, market, scope, deadline, || {
        tokens.validate_user_token_snapshot(&snapshot).map_err(|_|"account-changed")
    }).await
}

async fn read_pages(client: &reqwest::Client, ticket: &str, account: &str, market: &str,
    scope: Scope<'_>, deadline: Instant, check_session: impl Fn() -> Result<(), &'static str>,
) -> Result<Value, &'static str> {
    let mut all = Entitlements::default();
    let mut continuation: Option<String> = None;
    let mut seen = HashSet::new();
    let mut total_bytes = 0;
    for _ in 0..20 {
        let cv = format!(
            "{}.0",
            STANDARD_NO_PAD.encode(uuid::Uuid::new_v4().as_bytes())
        );
        let url = format!(
            "https://beige.xboxservices.com/PCGAFD/entitlements?market={market}&language=en-US&appVersion=0.2.3"
        );
        let mut request = client
            .get(url)
            .header("Authorization", ticket)
            .header("X-MS-API-Version", "1.1")
            .header("Calling-App-Name", "Xodus-Nexus")
            .header("MS-CV", cv);
        if let Some(ref cursor) = continuation {
            request = request.header("x-ms-ct", cursor);
        }
        let mut response = request.send().await.map_err(|_| "entitlements-request")?;
        if !response.status().is_success() {
            diagnostic("entitlements-http", response.status().as_u16(), 0);
            return Err("entitlements-http");
        }
        continuation = match response.headers().get("x-ms-ct") {
            None => None,
            Some(value) => {
                let value = value.to_str().map_err(|_| "entitlements-cursor")?;
                if value.is_empty() {
                    None
                } else if value.len() > 4096 || !seen.insert(value.to_owned()) {
                    return Err("entitlements-pagination");
                } else {
                    Some(value.to_owned())
                }
            }
        };
        if response.content_length().is_some_and(|n| n > 4_194_304) {
            return Err("entitlements-size");
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| "entitlements-read")? {
            total_bytes += chunk.len();
            if bytes.len() + chunk.len() > 4_194_304 || total_bytes > 16_777_216 {
                return Err("entitlements-size");
            }
            bytes.extend_from_slice(&chunk);
        }
        let page: Value = serde_json::from_slice(&bytes).map_err(|_| "entitlements-json")?;
        all.add(&page)?;
        if continuation.is_none() {
            check_session()?;
            all.finish();
            let window = Duration::from_secs(if matches!(scope, Scope::PcGamePass) { 8 } else { 4 });
            let until = (deadline - Duration::from_secs(1)).min(Instant::now() + window);
            if Instant::now() < until && !matches!(scope, Scope::Products(ids) if ids.is_empty()) {
                let extra = enrich(&all, client, ticket, market, scope, &check_session, until).await;
                check_session()?;
                match extra {
                    Ok(extra) => all.merge_bulk(extra),
                    Err(stage) => diagnostic(stage, 0, 0),
                }
            }
            for (reason, count) in &all.reasons { diagnostic(reason, 0, *count); }
            diagnostic(if all.skipped > 0 { "partial" } else { "complete" }, 0, all.skipped);
            return Ok(json!({"schema":1,"account":account,"market":market,
                "checkedAt":chrono::Utc::now().to_rfc3339(),"skippedEntitlements":all.skipped,
                "entitlements":all.entries.into_values().collect::<Vec<_>>()}));
        }
    }
    Err("entitlements-pagination")
}

async fn enrich(all: &Entitlements, client: &reqwest::Client, ticket: &str, market: &str,
    scope: Scope<'_>, check_session: impl Fn() -> Result<(), &'static str>, until: Instant,
) -> Result<Entitlements, &'static str> {
    let catalogue;
    let ids = match scope {
        Scope::Products(ids) => ids,
        Scope::PcGamePass => {
            let membership = tokio::time::timeout_at(until,
                super::subscription::read_membership(client, ticket, &check_session))
                .await.map_err(|_| "entitlements-bulk-timeout")?;
            let (membership, _) = match membership {
                Err("membership-unverified") => return Ok(Entitlements::default()),
                result => result?,
            };
            let Some(context) = pc_catalog_context(&membership) else { return Ok(Entitlements::default()) };
            catalogue = tokio::time::timeout_at(until, read_pc_catalog(client, market, context))
                .await.map_err(|_| "entitlements-bulk-timeout")??;
            &catalogue
        }
    };
    check_session()?;
    let missing: Vec<_> = missing_products(all, ids).into_iter().collect();
    let requests = stream::iter(missing.chunks(MAX_TARGETS)).map(|batch| async move {
        let ids = batch.iter().copied().collect();
        let reply = read_bulk(client, ticket, market, &ids).await;
        (ids, reply)
    }).buffer_unordered(3);
    Ok(collect_bulk(requests, &missing, until).await)
}

async fn collect_bulk<'a>(
    requests: impl stream::Stream<Item = (BTreeSet<&'a str>, Result<Value, &'static str>)>,
    missing: &[&'a str], until: Instant,
) -> Entitlements {
    futures_util::pin_mut!(requests);
    let mut pending: HashSet<_> = missing.iter().copied().collect();
    let mut extra = Entitlements::default();
    loop {
        let (ids, result) = match tokio::time::timeout_at(until, requests.next()).await {
            Ok(Some(batch)) => batch,
            Ok(None) => break,
            Err(_) => {
                diagnostic("entitlements-bulk-timeout", 0, 0);
                // Failed batches are unresolved too. Never retain their dependents on timeout.
                extra.rejected.extend(pending.into_iter().map(str::to_owned));
                break;
            }
        };
        match result.and_then(|reply| add_bulk(&mut extra, &ids, &reply)) {
            Ok(()) => {
                for id in &ids { pending.remove(id); }
            }
            Err(stage) => diagnostic(stage, 0, 0),
        }
    }
    extra
}

fn pc_catalog_context(membership: &Value) -> Option<&'static str> {
    let ids = membership["productIds"].as_array()?;
    [("CFQ7TTC0KHS0", "cfq7ttc0khs0"), ("CFQ7TTC0KGQ8", "cfq7ttc0kgq8")]
        .into_iter().find(|(plan, _)| ids.iter().any(|id| id == plan)).map(|(_, context)| context)
}

async fn read_pc_catalog(client: &reqwest::Client, market: &str, context: &str) -> Result<Vec<String>, &'static str> {
    // The catalog discovers candidate IDs only. Never send it the Store ticket.
    let url = format!("https://catalog.gamepass.com/sigls/v3?id={PC_COLLECTION}&market={market}&language=en-US&platformContext=pc&subscriptionContext={context}");
    let response = client.get(url).header("Accept", "application/json").send().await
        .and_then(reqwest::Response::error_for_status).map_err(|_| "pc-catalog-request")?;
    let value = read_bounded_json(response).await.map_err(|_| "pc-catalog-body")?;
    pc_catalog_ids(&value).ok_or("pc-catalog-shape")
}

fn pc_catalog_ids(value: &Value) -> Option<Vec<String>> {
    let (header, entries) = value.as_array()?.split_first()?;
    if header["siglId"] != PC_COLLECTION || entries.len() > 1000 { return None; }
    entries.iter().map(|row| row["id"].as_str().filter(|id| product_id(id)).map(str::to_owned)).collect()
}

fn missing_products<'a>(all: &Entitlements, ids: &'a [String]) -> BTreeSet<&'a str> {
    ids.iter().map(String::as_str)
        .filter(|id| !all.entries.contains_key(*id) && !all.rejected.contains(*id))
        .collect()
}

fn add_bulk(extra: &mut Entitlements, missing: &BTreeSet<&str>, reply: &Value) -> Result<(), &'static str> {
    let rows = reply["entitlements"].as_object().ok_or("entitlements-bulk-shape")?;
    let scoped: serde_json::Map<String, Value> = missing.iter().filter_map(|&id| {
        Some((id.to_owned(), rows.get(id)?.clone()))
    }).collect();
    extra.add(&json!({"entitlements": scoped}))
}

async fn read_bulk(client: &reqwest::Client, ticket: &str, market: &str, ids: &BTreeSet<&str>) -> Result<Value, &'static str> {
    let cv = format!("{}.0", STANDARD_NO_PAD.encode(uuid::Uuid::new_v4().as_bytes()));
    let url = format!("https://beige.xboxservices.com/PCGAFD/entitlements/bulk?market={market}&language=en-US&appVersion=2701.1001.36.0&fetchOnCacheMiss=false");
    let response = client.post(url)
        .header("Authorization", ticket)
        .header("X-MS-API-Version", "1.1")
        .header("MS-CV", cv)
        .json(&json!({"productIds": ids}))
        .send().await.map_err(|_| "entitlements-bulk-request")?
        .error_for_status().map_err(|_| "entitlements-bulk-http")?;
    read_bounded_json(response).await
}

async fn read_bounded_json(mut response: reqwest::Response) -> Result<Value, &'static str> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "entitlements-bulk-read")? {
        if bytes.len() + chunk.len() > 262_144 { return Err("entitlements-bulk-size"); }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| "entitlements-bulk-json")
}

/// Local opaque generation only. No account names, tokens or access claims.
pub fn binding(selection: &crate::provider::ProviderSelection, root: &std::path::Path) -> ExitCode {
    use xodus_portable_provider::PortableBackend;
    match PortableBackend::observe_store_session(selection, root.into()) {
        Ok((snapshot, _)) => {
            println!("{}", json!({"schema":1,"storeBinding":snapshot.cache_binding()}));
            ExitCode::SUCCESS
        }
        Err(_) => ExitCode::FAILURE,
    }
}

/// No profile creation, account migration, device renewal or keyring fallback.
/// In the ordinary path `query` can do those local writes under Core's lease.
pub async fn run_read_only(selection: &crate::provider::ProviderSelection, root: &std::path::Path,
    json_output: bool, market: String, scope: Scope<'_>,
) -> ExitCode {
    use xodus::models::secrets::Token;
    use xodus::tokens::session::{state, State};
    use xodus_portable_provider::PortableBackend;
    let market = market.to_ascii_uppercase();
    if !json_output || !scope.within_bounds() || market.len() != 2 || !market.bytes().all(|b| b.is_ascii_uppercase()) {
        return ExitCode::FAILURE;
    }
    let deadline = Instant::now() + TIMEOUT;
    let check_time = || (Instant::now() < deadline).then_some(()).ok_or("timeout");
    let result = tokio::time::timeout_at(deadline, async {
        let (snapshot, device) = PortableBackend::observe_store_session(selection, root.into()).map_err(|_| "stored-account")?;
        check_time()?;
        let account = &snapshot.user().ok_or("stored-account")?.username;
        let user = snapshot.token();
        let now = chrono::Utc::now();
        if state(&user, now) != State::Current { return Err("session-user-expired-or-invalid"); }
        let check_session = || {
            let current = PortableBackend::validate_observed_store_session(selection, root.into(), &snapshot);
            check_time()?;
            current.map_err(|_| "account-changed")
        };
        let needs_lease = || {
            check_session()?;
            Ok(json!({"schema":1,"state":"needs-profile-lease","storeBinding":snapshot.cache_binding()}))
        };
        let device = match device {
            None => return needs_lease(),
            Some(device) if state(&device, now) == State::Expired => return needs_lease(),
            Some(device) if state(&device, now) == State::Current => device,
            _ => return Err("session-device-invalid"),
        };
        let (Token::Legacy(device), Token::Legacy(user)) = (device, user) else { return Err("session-token-type"); };
        let client = super::subscription::store_http_client()?;
        let ticket = super::subscription::exchange_store_ticket(&client, account, device, user, &check_session).await?;
        let mut page = read_pages(&client, &ticket, account, &market, scope, deadline, check_session).await?;
        page["storeBinding"] = snapshot.cache_binding().into();
        Ok(page)
    }).await;
    match result {
        Ok(Ok(value)) if check_time().is_ok() => { println!("{value}"); ExitCode::SUCCESS }
        Ok(Ok(_)) => { diagnostic("timeout", 0, 0); ExitCode::FAILURE }
        Ok(Err(stage)) => { diagnostic(stage, 0, 0); ExitCode::FAILURE }
        Err(_) => { diagnostic("timeout", 0, 0); ExitCode::FAILURE }
    }
}

pub async fn run(tokens: &TokenManager, json_output: bool, market: String, scope: Scope<'_>) -> ExitCode {
    if !json_output || !scope.within_bounds() {
        eprintln!("Use library --json for the Nexus entitlement protocol.");
        return ExitCode::FAILURE;
    }
    let deadline = Instant::now() + TIMEOUT;
    match tokio::time::timeout_at(
        deadline,
        query(tokens, &market.to_ascii_uppercase(), scope, deadline),
    )
    .await
    {
        Ok(Ok(value)) => {
            println!("{value}");
            ExitCode::SUCCESS
        }
        Ok(Err(stage)) => {
            eprintln!(
                "Account library unavailable ({stage}); credentials and installed games are unchanged."
            );
            ExitCode::FAILURE
        }
        Err(_) => {
            eprintln!("Account library timed out; installed games are unchanged.");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: &str = "9AAAAAAAAAAA";
    const B: &str = "9BBBBBBBBBBB";
    const C: &str = "9CCCCCCCCCCC";
    fn valid() -> Value {
        json!({"status":"Active","isTrial":false,"sharingSource":"None","endDate":"2099-01-01T00:00:00Z"})
    }

    #[tokio::test(start_paused = true)]
    async fn bulk_timeout_preserves_independent_rows_but_not_pending_parents_or_foreign_rows() {
        let mut child = valid();
        child["satisfiedByProductId"] = B.into();
        let batch = (BTreeSet::from([A, C]), Ok(page(vec![(A, child), (B, valid()), (C, valid())])));
        let replies = stream::iter([batch]).chain(stream::pending());
        let until = Instant::now() + Duration::from_secs(8);
        let extra = collect_bulk(replies, &[A, B, C], until).await;
        assert_eq!(Instant::now(), until);
        let mut feed = Entitlements::default();
        feed.merge_bulk(extra);
        assert_eq!(feed.entries.keys().map(String::as_str).collect::<Vec<_>>(), vec![C]);
        assert_eq!(feed.skipped, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn bulk_timeout_quarantines_dependents_of_failed_batches_too() {
        let stalled = "9DDDDDDDDDDD";
        for failure in [Err("entitlements-bulk-http"), Ok(json!({"entitlements":null}))] {
            let mut child = valid();
            child["satisfiedByProductId"] = B.into();
            let replies = stream::iter([
                (BTreeSet::from([A, C]), Ok(page(vec![(A, child), (C, valid())]))),
                (BTreeSet::from([B]), failure),
            ]).chain(stream::pending());
            let until = Instant::now() + Duration::from_secs(8);
            let extra = collect_bulk(replies, &[A, B, C, stalled], until).await;
            let mut feed = Entitlements::default();
            feed.merge_bulk(extra);
            assert_eq!(feed.entries.keys().map(String::as_str).collect::<Vec<_>>(), vec![C]);
        }
    }

    #[test]
    fn pc_catalog_is_only_a_candidate_list_for_the_bulk_check() {
        assert_eq!(pc_catalog_context(&json!({"productIds":["CFQ7TTC0KGQ8"]})), Some("cfq7ttc0kgq8"));
        assert_eq!(pc_catalog_context(&json!({"productIds":["CFQ7TTC0KGQ8","CFQ7TTC0KHS0"]})), Some("cfq7ttc0khs0"));
        assert_eq!(pc_catalog_context(&json!({"productIds":["CFQ7TTC0K6L8"]})), None);
        assert!(pc_catalog_ids(&json!([{"siglId":"other"},{"id":B}])).is_none());
        assert!(pc_catalog_ids(&json!([{"siglId":PC_COLLECTION},{"id":"invalid"}])).is_none());

        let products = pc_catalog_ids(&json!([{"siglId":PC_COLLECTION},{"id":A},{"id":B},{"id":C}])).unwrap();
        let mut feed = Entitlements::default();
        feed.add(&json!({"entitlements":{(A):valid()}})).unwrap();
        let missing = missing_products(&feed, &products);
        assert_eq!(missing, [B,C].into_iter().collect());
        assert_eq!(feed.entries.len(), 1);
        let mut confirmed = valid();
        confirmed["satisfiedByProductId"] = "CFQ7TTC0KGQ8".into();
        let mut extra = Entitlements::default();
        add_bulk(&mut extra, &missing, &json!({"entitlements":{(B):confirmed}})).unwrap();
        feed.merge_bulk(extra);
        assert_eq!(feed.entries.keys().map(String::as_str).collect::<Vec<_>>(), vec![A,B]);
    }

    #[test]
    fn malformed_bulk_parents_do_not_quarantine_existing_feed_rows() {
        let omitted = "9DDDDDDDDDDD";
        let mut feed = Entitlements::default();
        let mut child = valid();
        child["satisfiedByProductId"] = B.into();
        feed.add(&json!({"entitlements":{(A):child,(omitted):null}})).unwrap();
        feed.finish();
        let ids = [B,C].map(str::to_owned);
        let missing = missing_products(&feed, &ids);
        let mut extra = Entitlements::default();
        child["satisfiedByProductId"] = omitted.into();
        add_bulk(&mut extra, &missing, &json!({"entitlements":{(B):null,(C):child}})).unwrap();
        feed.merge_bulk(extra);
        assert_eq!(feed.entries.keys().map(String::as_str).collect::<Vec<_>>(), vec![A]);
    }

    #[test]
    fn bulk_checks_only_missing_requested_products() {
        let omitted = "9DDDDDDDDDDD";
        let extra = "9EEEEEEEEEEE";
        let ids = [A, B, C, omitted, C].map(str::to_owned);
        let mut feed = Entitlements::default();
        feed.add(&json!({"entitlements":{(A):valid(),(B):null}})).unwrap();
        feed.finish();
        let missing = missing_products(&feed, &ids);
        assert_eq!(missing, [C, omitted].into_iter().collect());

        let mut gamepass = valid();
        gamepass["satisfiedByProductId"] = "CFQ7TTC0KGQ8".into();
        gamepass["recurrenceSkuId"] = "not-output".into();
        let mut conflicting = valid();
        conflicting["status"] = "Inactive".into();
        let mut supplemental = Entitlements::default();
        add_bulk(&mut supplemental, &missing, &json!({"entitlements":{
            (A):conflicting, (B):valid(), (C):gamepass, (extra):valid()
        }})).unwrap();
        assert!(add_bulk(&mut supplemental, &missing, &json!({"entitlements":[]})).is_err());
        feed.merge_bulk(supplemental);
        assert_eq!(feed.entries.keys().map(String::as_str).collect::<Vec<_>>(), vec![A, C]);
        assert_eq!(feed.entries[A]["status"], "Active");
        assert_eq!(feed.entries[C]["satisfiedByProductId"], "CFQ7TTC0KGQ8");
        assert!(feed.entries[C].get("recurrenceSkuId").is_none());
        assert_eq!(feed.entries.len(), 2);
    }

    #[test]
    fn positron_provenance_is_explicit_boolean_and_never_copied_from_untrusted_fields() {
        for flag in [None, Some(json!(false)), Some(json!(true)), Some(Value::Null),
            Some(json!("true")), Some(json!(1)), Some(json!({"value":true}))] {
            let mut raw = valid();
            if let Some(ref value) = flag { raw["isPositron"] = value.clone(); }
            raw["special"] = json!(false);
            raw["licenseSource"] = json!("owned");
            let parsed = entry(A, &raw).unwrap();
            assert_eq!(parsed["isPositron"], flag.as_ref().and_then(Value::as_bool) == Some(true));
            assert_eq!(parsed["special"], flag.as_ref().is_some_and(|v| v.as_bool() != Some(false)));
            assert!(parsed.get("licenseSource").is_none());
        }
    }

    #[test]
    fn conflicting_positron_and_unknown_special_rows_quarantine_their_children() {
        for changed in [json!(false), json!("true"), Value::Null] {
            let mut first = valid(); first["isPositron"] = json!(true);
            let mut second = valid(); second["isPositron"] = changed;
            let mut child = valid(); child["satisfiedByProductId"] = json!(A);
            let mut result = Entitlements::default();
            result.add(&page(vec![(A, first), (B, child), (C, valid())])).unwrap();
            result.add(&page(vec![(A, second)])).unwrap();
            result.finish();
            assert_eq!(result.entries.keys().cloned().collect::<Vec<_>>(), vec![C.to_owned()]);
            assert_eq!(result.skipped, 3);
        }
    }

    #[test]
    fn positron_normalized_protocol_fixture() {
        let mut rows = Vec::new();
        for (id, flag, status, parent) in [
            (A, json!(true), "Active", None),
            (B, json!(false), "Active", Some(A)),
            (C, json!(false), "Active", None),
            ("9DDDDDDDDDDD", json!("true"), "Active", None),
            ("9EEEEEEEEEEE", json!(true), "Revoked", None),
        ] {
            let mut raw = valid(); raw["isPositron"] = flag; raw["status"] = json!(status);
            if let Some(parent) = parent { raw["satisfiedByProductId"] = json!(parent); }
            rows.push(entry(id, &raw).unwrap());
        }
        assert_eq!(rows[0]["isPositron"], true);
        assert_eq!(rows[3]["isPositron"], false);
        // Synthetic account only. Also exercises the compiled launcher reader.
        println!("{}", json!({"schema":1,"account":"fixture@example.test","market":"US",
            "checkedAt":chrono::Utc::now().to_rfc3339(),"skippedEntitlements":0,"entitlements":rows}));
    }
    fn page(rows: Vec<(&str, Value)>) -> Value {
        json!({"entitlements": rows.into_iter().map(|(id, row)| (id.to_owned(), row)).collect::<serde_json::Map<String, Value>>()})
    }

    #[test]
    fn malformed_rows_do_not_hide_independent_licenses_or_become_owned() {
        for field in ["status", "isTrial", "sharingSource", "endDate"] {
            let mut bad = valid(); bad.as_object_mut().unwrap().remove(field);
            let mut result = Entitlements::default();
            result.add(&page(vec![(A, valid()), (B, bad), ("console-variant-id", valid())])).unwrap();
            result.finish();
            assert_eq!(result.entries.keys().cloned().collect::<Vec<_>>(), vec![A.to_owned()]);
            assert_eq!(result.skipped, 2);
            assert!(result.reasons.values().sum::<usize>() >= 2);
        }
    }

    #[test]
    fn invalid_policy_types_and_parent_are_omitted_not_defaulted() {
        for (field, value) in [("isTrial", json!("false")), ("sharingSource", Value::Null),
            ("endDate", json!("not-a-date")), ("satisfiedByProductId", json!("bad"))] {
            let mut bad = valid(); bad[field] = value;
            let mut result = Entitlements::default();
            result.add(&page(vec![(A, bad), (B, valid())])).unwrap();
            assert!(!result.entries.contains_key(A));
            assert!(result.entries.contains_key(B));
            assert_eq!(result.skipped, 1);
        }
    }

    #[test]
    fn conflicting_or_invalid_duplicate_is_quarantined_across_every_page() {
        for mut bad in [valid(), Value::Null] {
            if bad.is_object() { bad["isTrial"] = json!(true); }
            let mut result = Entitlements::default();
            result.add(&page(vec![(A, valid()), (B, valid())])).unwrap();
            result.add(&page(vec![(A, bad)])).unwrap();
            result.add(&page(vec![(A, valid())])).unwrap();
            result.finish();
            assert_eq!(result.entries.len(), 1);
            assert!(result.entries.contains_key(B));
            assert_eq!(result.skipped, 3);
        }
    }

    #[test]
    fn identical_repeated_row_is_not_a_conflict() {
        let mut result = Entitlements::default();
        result.add(&page(vec![(A, valid())])).unwrap();
        result.add(&page(vec![(A, valid())])).unwrap();
        result.finish();
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.skipped, 0);
    }

    #[test]
    fn rejects_envelopes_and_bounds_total_rows_across_pages() {
        for body in [Value::Null, json!({}), json!({"entitlements":[]}), json!({"entitlements":null})] {
            assert_eq!(Entitlements::default().add(&body), Err("entitlement-shape"));
        }
        let mut result = Entitlements::default(); result.total = 10_000;
        assert_eq!(result.add(&page(vec![(A, valid())])), Err("entitlement-count"));
    }

    #[test]
    fn quarantines_dependent_chains_including_known_subscription_parents() {
        let plan = "CFQ7TTC0KGQ8";
        let mut child = valid(); child["satisfiedByProductId"] = json!(plan);
        let mut descendant = valid(); descendant["satisfiedByProductId"] = json!(A);
        let mut result = Entitlements::default();
        result.add(&page(vec![(A, child), (B, descendant), (C, valid()), (plan, Value::Null)])).unwrap();
        result.finish();
        assert_eq!(result.entries.keys().cloned().collect::<Vec<_>>(), vec![C.to_owned()]);
        assert_eq!(result.skipped, 3);
    }

    #[test]
    fn expired_trial_shared_and_unknown_state_rows_preserve_their_restrictions() {
        for (field, value) in [("isTrial", json!(true)), ("sharingSource", json!("Family")),
            ("status", json!("FutureState")), ("endDate", json!("2000-01-01T00:00:00Z")),
            ("isPositron", json!(true)), ("isPositron", json!("unknown"))] {
            let mut row = valid(); row[field] = value.clone();
            let mut result = Entitlements::default(); result.add(&page(vec![(A, row)])).unwrap();
            let actual = &result.entries[A];
            if field == "isPositron" { assert_eq!(actual["special"], true); }
            else { assert_eq!(actual[field], value); }
        }
    }
    #[test]
    fn keeps_only_license_fields_no_account_tokens_or_renewal_details() {
        let row = json!({"status":"Active","isTrial":false,"sharingSource":"None","endDate":"2099-01-01T00:00:00Z","satisfiedByProductId":"CFQ7TTC0KGQ8","secret":"not-output"});
        let mut parsed = Entitlements::default();
        parsed.add(&json!({"entitlements":{"9AAAAAAAAAAA":row}})).unwrap();
        let result = parsed.entries;
        assert_eq!(
            result["9AAAAAAAAAAA"]["satisfiedByProductId"],
            "CFQ7TTC0KGQ8"
        );
        assert!(result["9AAAAAAAAAAA"].get("secret").is_none());
        assert!(parsed.skipped == 0);
        assert!(Entitlements::default().add(&json!({})).is_err());
        let mut invalid = Entitlements::default();
        invalid.add(&json!({"entitlements":{"bad":{}}})).unwrap();
        assert!(invalid.entries.is_empty());
        assert_eq!(invalid.skipped, 1);
    }
}
