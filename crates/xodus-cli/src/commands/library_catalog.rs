//! PC Game Pass catalog fallback for `library --json`.
//!
//! Microsoft's Store entitlement feed can leave out a game that the
//! subscription includes. In the CR and US markets the public PC Game Pass
//! "All PC Games" catalog lists Microsoft Flight Simulator 2024 - Standard
//! Edition, but the feed has no row for that edition or for its base game,
//! and the content-license service still grants the base package to a
//! subscriber. Without a row the launcher can only offer a Store page.
//!
//! Only a plan that this same verified feed shows as current (PC Game Pass, or
//! Ultimate, which includes it) qualifies. For either plan the evidence is the
//! public PC Game Pass "All PC Games" list for the requested market. Ultimate's
//! own list only adds titles without Store packages, which could never be
//! filled and would only widen the gap. A product with any row of its own,
//! valid or quarantined, keeps Microsoft's answer: the catalog only fills a
//! complete absence. A filled row names the one product that package
//! resolution finds for the title, when that product is a single installable
//! PC game: the title itself, or the only game an edition wraps, never a
//! wrapper that brings add-ons. The row carries the plan's own end date. The
//! content license at install and launch stays the final authority, and any
//! failure adds nothing.
use crate::package_plan::{bundled, from_products};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::{collections::{BTreeMap, BTreeSet, HashSet}, future::Future, time::Duration};

/// Plans that include PC Game Pass; when both are current, Ultimate is used.
const PLANS: [&str; 2] = ["CFQ7TTC0KHS0", "CFQ7TTC0KGQ8"];
/// The catalog context: the PC Game Pass list, which both plans include.
const PC_GAME_PASS: &str = "cfq7ttc0kgq8";
const ALL_PC_GAMES: &str = "fdd9e2a7-0fee-49f6-ad69-4354098401ff";
const CATALOG: &str = "https://catalog.gamepass.com/sigls/v3";
const PRODUCTS: &str = "https://displaycatalog.mp.microsoft.com/v7.0/products";
const MAX_CATALOG: usize = 1_048_576;
const MAX_METADATA: usize = 8_000_000;
const MAX_GAMES: usize = 2_000;
/// About 4 of 480 catalog titles are absent from a subscriber's feed. A much
/// larger gap means the feed itself is incomplete, which the catalog must not
/// paper over. This also keeps each Store metadata read to one request.
const MAX_MISSING: usize = 16;
const TIMEOUT: Duration = Duration::from_secs(10);

/// Production entry point. Public catalog and Store metadata only: no ticket,
/// account or cookie is sent. A failure is reported, never fatal.
pub(super) async fn fill(client: &reqwest::Client, market: &str,
    entries: &mut BTreeMap<String, Value>, rejected: &HashSet<String>,
) -> Result<usize, &'static str> {
    let fill = fill_from(entries, rejected, Utc::now(),
        || fetch_catalog(client, CATALOG, market),
        |ids| fetch_products(client, PRODUCTS, market, ids));
    tokio::time::timeout(TIMEOUT, fill).await.map_err(|_| "catalog-timeout")?
}

/// Add an ordinary Game Pass row for each single PC game that the catalog
/// includes and the feed omits entirely. The caller supplies the catalog and
/// the batched Store metadata reader.
async fn fill_from<C, M>(entries: &mut BTreeMap<String, Value>, rejected: &HashSet<String>, now: DateTime<Utc>,
    catalog: impl FnOnce() -> C, metadata: impl Fn(Vec<String>) -> M,
) -> Result<usize, &'static str>
where
    C: Future<Output = Result<Vec<String>, &'static str>>,
    M: Future<Output = Result<BTreeMap<String, Value>, &'static str>>,
{
    let Some((plan, until)) = current_plan(entries, now) else { return Ok(0) };
    let listed = |id: &str| entries.contains_key(id) || rejected.contains(id);
    let missing: Vec<String> = catalog().await?.into_iter().filter(|id| !listed(id)).collect();
    if missing.is_empty() { return Ok(0); }
    if missing.len() > MAX_MISSING { return Err("catalog-gap"); }
    // One read for the titles, and one more only for the single game that an
    // edition wraps. Wrappers with several members need no second read.
    let mut store = metadata(missing.clone()).await?;
    let members: BTreeSet<String> = missing.iter()
        .filter_map(|id| bundled(store.get(id)?, id).ok())
        .filter_map(|members| match members.as_slice() { [only] => Some(only.clone()), _ => None })
        .filter(|id| !listed(id) && !store.contains_key(id)).collect();
    if !members.is_empty() { store.extend(metadata(members.into_iter().collect()).await?); }
    // Package resolution picks a game only when exactly one supported PC
    // package remains and it is a game. The members of a wrapper with several
    // are never read, so it cannot add a game that no other omitted title adds.
    let games: BTreeSet<String> = missing.iter()
        .filter_map(|id| Some(from_products(id, &store).ok()?.automatic()?.product_id.clone()))
        .filter(|id| !listed(id)).collect();
    for id in &games {
        entries.insert(id.clone(), json!({"productId":id,"status":"Active","isTrial":false,
            "sharingSource":"None","endDate":until,"satisfiedByProductId":plan,"special":false,"isPositron":false}));
    }
    Ok(games.len())
}

/// The catalog plan this feed shows as current, with the latest end date of
/// its own current, ordinary rows. Trial, shared and special rows never count.
fn current_plan(entries: &BTreeMap<String, Value>, now: DateTime<Utc>) -> Option<(&'static str, String)> {
    let mut latest: [Option<(DateTime<Utc>, &str)>; 2] = [None; 2];
    for row in entries.values() {
        let Some(index) = PLANS.iter().position(|plan| row["satisfiedByProductId"] == *plan) else { continue };
        if row["status"] != "Active" || row["isTrial"] != false || row["sharingSource"] != "None"
            || row["special"] != false || row["isPositron"] != false { continue; }
        let Some(text) = row["endDate"].as_str() else { continue };
        let Ok(until) = DateTime::parse_from_rfc3339(text) else { continue };
        let until = until.with_timezone(&Utc);
        if until > now && latest[index].is_none_or(|(old, _)| until > old) { latest[index] = Some((until, text)); }
    }
    PLANS.iter().zip(latest).find_map(|(plan, found)| Some((*plan, found?.1.to_owned())))
}

// The production endpoints are fixed above. Private parameters permit local
// HTTP regression fixtures, as for package resolution.
async fn fetch_catalog(client: &reqwest::Client, endpoint: &str, market: &str) -> Result<Vec<String>, &'static str> {
    let url = format!("{endpoint}?id={ALL_PC_GAMES}&language=en-US&market={market}&platformContext=pc&subscriptionContext={PC_GAME_PASS}");
    parse_catalog(&get_json(client, url, MAX_CATALOG, "catalog-unavailable").await?).ok_or("catalog-invalid")
}

/// Public Store metadata for up to MAX_MISSING products in one request, keyed
/// by the requested IDs only.
async fn fetch_products(client: &reqwest::Client, endpoint: &str, market: &str, ids: Vec<String>,
) -> Result<BTreeMap<String, Value>, &'static str> {
    let url = format!("{endpoint}?bigIds={}&market={market}&languages=en,neutral", ids.join(","));
    let mut body = get_json(client, url, MAX_METADATA, "catalog-metadata-unavailable").await?;
    let products = body.get_mut("Products").and_then(Value::as_array_mut).ok_or("catalog-metadata-unavailable")?;
    Ok(products.drain(..).filter_map(|product| {
        let id = product["ProductId"].as_str().filter(|id| ids.iter().any(|wanted| wanted == id))?.to_owned();
        Some((id, product))
    }).collect())
}

/// Exactly HTTP 200 and a bounded JSON body; the client follows no redirect.
async fn get_json(client: &reqwest::Client, url: String, limit: usize, stage: &'static str) -> Result<Value, &'static str> {
    let mut response = client.get(url).header("Accept", "application/json").send().await.map_err(|_| stage)?;
    if response.status() != reqwest::StatusCode::OK {
        super::diagnostic(stage, response.status().as_u16(), 0);
        return Err(stage);
    }
    if response.content_length().is_some_and(|n| n > limit as u64) { return Err(stage); }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| stage)? {
        if bytes.len() + chunk.len() > limit { return Err(stage); }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| stage)
}

/// Strict "All PC Games" response: the collection header, then Store IDs.
fn parse_catalog(body: &Value) -> Option<Vec<String>> {
    let (header, games) = body.as_array()?.split_first()?;
    if header["siglId"] != ALL_PC_GAMES || games.is_empty() || games.len() > MAX_GAMES { return None; }
    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    for game in games {
        let id = game["id"].as_str().filter(|id| super::product_id(id))?;
        if seen.insert(id) { ids.push(id.to_owned()); }
    }
    Some(ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::{Entitlements, entry};
    use std::{cell::{Cell, RefCell}, future::{Ready, ready}, io::{BufRead, BufReader, Write}, net::TcpListener,
        sync::{Arc, Mutex}, thread, time::Instant};

    const PASS: &str = "CFQ7TTC0KGQ8";
    const ULTIMATE: &str = "CFQ7TTC0KHS0";
    const EDITION: &str = "9P2VGCTBMM52";
    const BASE: &str = "9P38D19T7LRV";
    const LISTED: &str = "9PMQDM08SNK9";
    const ADDON: &str = "9ADDON000001";
    const SUITE: &str = "9SUITE000001";
    const CONSOLE: &str = "9CONSOLE0001";
    const XBOX_EDITION: &str = "9EDITIONXBX1";
    const UNTIL: &str = "2027-01-22T00:00:00Z";
    type Requests = RefCell<Vec<Vec<String>>>;

    fn now() -> DateTime<Utc> { DateTime::parse_from_rfc3339("2026-12-16T12:00:00Z").unwrap().with_timezone(&Utc) }
    fn raw(parent: Option<&str>, until: &str) -> Value {
        json!({"status":"Active","isTrial":false,"sharingSource":"None","endDate":until,"satisfiedByProductId":parent})
    }
    /// Rows go through the real feed parser, quarantine included.
    fn verified(rows: Vec<(&str, Value)>) -> Entitlements {
        let mut feed = Entitlements::default();
        feed.add(&json!({"entitlements": rows.into_iter().map(|(id, row)| (id.to_owned(), row))
            .collect::<serde_json::Map<String, Value>>()})).unwrap();
        feed.finish();
        feed
    }
    fn package(content: &str, platform: &str) -> Value {
        json!({"ContentId":content,"PackageFormat":if platform == "Windows.Desktop" {"MSIXVC"} else {"XVC"},
            "PlatformDependencies":[{"PlatformName":platform}]})
    }
    fn product(id: &str, kind: &str, packages: Vec<Value>, members: &[&str]) -> Value {
        json!({"ProductId":id,"ProductType":kind,"DisplaySkuAvailabilities":[{"Sku":{"Properties":{"Packages":packages,
            "BundledSkus":members.iter().map(|id| json!({"BigId":id})).collect::<Vec<_>>()}}}]})
    }
    /// Public Store metadata shaped like the real Flight Simulator 2024 pair,
    /// an edition with its own console package, a suite that also brings an
    /// add-on and a console-only game.
    fn store() -> BTreeMap<String, Value> {
        BTreeMap::from([
            (EDITION.into(), product(EDITION, "Game", vec![], &[BASE])),
            (XBOX_EDITION.into(), product(XBOX_EDITION, "Game", vec![package("55555555-5555-4555-8555-555555555555", "Windows.Xbox")], &[BASE])),
            (BASE.into(), product(BASE, "Game", vec![package("11111111-1111-4111-8111-111111111111", "Windows.Desktop"),
                package("22222222-2222-4222-8222-222222222222", "Windows.Xbox")], &[])),
            (ADDON.into(), product(ADDON, "Durable", vec![package("33333333-3333-4333-8333-333333333333", "Windows.Desktop")], &[])),
            (SUITE.into(), product(SUITE, "Game", vec![], &[BASE, ADDON])),
            (CONSOLE.into(), product(CONSOLE, "Game", vec![package("44444444-4444-4444-8444-444444444444", "Windows.Xbox")], &[])),
        ])
    }
    fn metadata(requests: &Requests) -> impl Fn(Vec<String>) -> Ready<Result<BTreeMap<String, Value>, &'static str>> + '_ {
        let store = store();
        move |ids| {
            requests.borrow_mut().push(ids.clone());
            ready(Ok(ids.iter().filter_map(|id| Some((id.clone(), store.get(id)?.clone()))).collect()))
        }
    }
    async fn run(feed: &mut Entitlements, titles: &[&str], requests: &Requests) -> Result<usize, &'static str> {
        let titles: Vec<String> = titles.iter().map(|id| id.to_string()).collect();
        fill_from(&mut feed.entries, &feed.rejected, now(),
            || ready(Ok(titles)), metadata(requests)).await
    }
    fn ids(batches: &[&[&str]]) -> Vec<Vec<String>> {
        batches.iter().map(|batch| batch.iter().map(|id| id.to_string()).collect()).collect()
    }

    #[tokio::test]
    async fn catalog_fills_the_one_pc_game_an_omitted_title_resolves_to() {
        for (title, reads) in [(EDITION, ids(&[&[EDITION], &[BASE]])), (XBOX_EDITION, ids(&[&[XBOX_EDITION], &[BASE]])),
            (BASE, ids(&[&[BASE]]))] {
            let mut feed = verified(vec![(LISTED, raw(Some(PASS), UNTIL))]);
            let listed = feed.entries[LISTED].clone();
            let requests = Requests::default();
            assert_eq!(run(&mut feed, &[title, LISTED], &requests).await, Ok(1), "{title}");
            // The same row Microsoft sends for an included game, for the base only.
            assert_eq!(feed.entries[BASE], entry(BASE, &raw(Some(PASS), UNTIL)).unwrap());
            assert_eq!(feed.entries[LISTED], listed);
            assert_eq!(feed.entries.len(), 2);
            assert!(feed.rejected.is_empty());
            assert_eq!(requests.into_inner(), reads, "{title}");
        }
    }

    #[tokio::test]
    async fn catalog_keeps_every_row_microsoft_sent_and_never_splits_a_wrapper() {
        let mut revoked = raw(Some(PASS), UNTIL); revoked["status"] = json!("Revoked");
        let mut trial = raw(None, UNTIL); trial["isTrial"] = json!(true);
        for (own, title, reads) in [
            (Some((EDITION, revoked.clone())), EDITION, vec![]),
            (Some((BASE, revoked)), EDITION, ids(&[&[EDITION]])),
            (Some((BASE, trial)), EDITION, ids(&[&[EDITION]])),
            (Some((BASE, Value::Null)), EDITION, ids(&[&[EDITION]])), // quarantined, never owned
            (None, SUITE, ids(&[&[SUITE]])),                          // base game plus an add-on
            (None, CONSOLE, ids(&[&[CONSOLE]])),                      // no PC package
            (None, "9NOMETADATA1", ids(&[&["9NOMETADATA1"]])),        // Store metadata unavailable
        ] {
            let mut rows = vec![(LISTED, raw(Some(PASS), UNTIL))];
            rows.extend(own.clone());
            let mut feed = verified(rows);
            let before = (feed.entries.clone(), feed.rejected.clone());
            let requests = Requests::default();
            assert_eq!(run(&mut feed, &[title], &requests).await, Ok(0), "{title} {own:?}");
            assert_eq!((feed.entries, feed.rejected), before);
            assert_eq!(requests.into_inner(), reads, "{title} {own:?}");
        }
    }

    #[tokio::test]
    async fn catalog_needs_a_current_ordinary_pc_or_ultimate_plan() {
        let mut cases = vec![vec![], vec![(LISTED, raw(None, UNTIL))], vec![(LISTED, raw(Some(PASS), "2026-12-01T00:00:00Z"))],
            vec![(LISTED, raw(Some("CFQ7TTC0K5DJ"), UNTIL))]];
        for (field, value) in [("status", json!("Revoked")), ("isTrial", json!(true)), ("sharingSource", json!("Family")),
            ("isPositron", json!(true)), ("isPositron", json!("unknown"))] {
            let mut row = raw(Some(PASS), UNTIL); row[field] = value;
            cases.push(vec![(LISTED, row)]);
        }
        for rows in cases {
            let mut feed = verified(rows);
            let before = feed.entries.clone();
            let (asked, requests) = (Cell::new(false), Requests::default());
            let result = fill_from(&mut feed.entries, &feed.rejected, now(),
                || { asked.set(true); ready(Ok(vec![EDITION.to_owned()])) }, metadata(&requests)).await;
            assert_eq!(result, Ok(0));
            assert!(!asked.get() && requests.borrow().is_empty(), "no public request without a current plan");
            assert_eq!(feed.entries, before);
        }
    }

    #[tokio::test]
    async fn ultimate_is_preferred_and_the_latest_plan_end_date_is_used() {
        let mut feed = verified(vec![("9AAAAAAAAAA1", raw(Some(PASS), "2027-03-01T00:00:00Z")),
            ("9AAAAAAAAAA2", raw(Some(ULTIMATE), "2027-01-01T00:00:00Z")),
            ("9AAAAAAAAAA3", raw(Some(ULTIMATE), "2027-02-01T00:00:00Z"))]);
        let requests = Requests::default();
        let result = fill_from(&mut feed.entries, &feed.rejected, now(),
            || ready(Ok(vec![EDITION.to_owned()])), metadata(&requests)).await;
        assert_eq!(result, Ok(1));
        assert_eq!(feed.entries[BASE], entry(BASE, &raw(Some(ULTIMATE), "2027-02-01T00:00:00Z")).unwrap());
    }

    #[tokio::test]
    async fn catalog_failures_and_wide_gaps_add_nothing() {
        let mut feed = verified(vec![(LISTED, raw(Some(PASS), UNTIL))]);
        let before = feed.entries.clone();
        let requests = Requests::default();
        let failed = fill_from(&mut feed.entries, &feed.rejected, now(), || ready(Err("catalog-unavailable")), metadata(&requests)).await;
        assert_eq!(failed, Err("catalog-unavailable"));
        let failed = fill_from(&mut feed.entries, &feed.rejected, now(), || ready(Ok(vec![EDITION.to_owned()])),
            |_| ready(Err("catalog-metadata-unavailable"))).await;
        assert_eq!(failed, Err("catalog-metadata-unavailable"));
        let wide: Vec<String> = (0..=MAX_MISSING).map(|n| format!("9Z{n:010}")).collect();
        let gap = fill_from(&mut feed.entries, &feed.rejected, now(), || ready(Ok(wide)), metadata(&requests)).await;
        assert_eq!(gap, Err("catalog-gap"));
        assert!(requests.borrow().is_empty());
        assert_eq!(feed.entries, before);
    }

    #[test]
    fn catalog_response_is_strict() {
        let header = json!({"siglId": ALL_PC_GAMES, "title": "All PC Games"});
        assert_eq!(parse_catalog(&json!([header.clone(), {"id": EDITION}, {"id": EDITION}, {"id": BASE}])),
            Some(vec![EDITION.to_owned(), BASE.to_owned()]));
        for body in [json!([]), json!([header.clone()]), json!({"siglId": ALL_PC_GAMES}), json!([{"siglId": "other"}, {"id": EDITION}]),
            json!([header.clone(), {"id": "lowercase000"}]), json!([header.clone(), {"id": EDITION}, {}]), json!([header.clone(), {"id": 9}])] {
            assert_eq!(parse_catalog(&body), None, "{body}");
        }
        let many: Vec<Value> = std::iter::once(header).chain((0..=MAX_GAMES).map(|n| json!({"id": format!("9Z{n:010}")}))).collect();
        assert_eq!(parse_catalog(&Value::Array(many)), None);
    }

    /// One synthetic HTTP exchange; returns the base URL and the request head.
    fn server(status: u16, body: String) -> (String, Arc<Mutex<String>>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let head = Arc::new(Mutex::new(String::new()));
        let captured = head.clone();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
                    Err(error) => panic!("synthetic public endpoint: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut text = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" { break; }
                text.push_str(&line);
            }
            *captured.lock().unwrap() = text.to_ascii_lowercase();
            // The client may stop reading an oversized body early.
            let _ = write!(stream, "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\
                Location: http://127.0.0.1:9/\r\nConnection: close\r\n\r\n{body}", body.len());
        });
        (base, head, worker)
    }
    fn client() -> reqwest::Client {
        reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap()
    }
    fn public(head: &str, target: &str) {
        assert!(head.starts_with(&format!("get {} http/1.1\r\n", target.to_ascii_lowercase())), "{head}");
        assert!(!head.contains("\r\nauthorization:") && !head.contains("\r\ncookie:"), "{head}");
    }

    #[tokio::test]
    async fn catalog_http_is_public_exact_and_bounded() {
        let ok = json!([{"siglId": ALL_PC_GAMES}, {"id": EDITION}]).to_string();
        let big = format!("[{{\"siglId\":\"{ALL_PC_GAMES}\"}}{}]", format!(",{{\"id\":\"{EDITION}\"}}").repeat(MAX_CATALOG / 20));
        for (status, body, expected) in [
            (200, ok.clone(), Ok(vec![EDITION.to_owned()])),
            (302, ok.clone(), Err("catalog-unavailable")),
            (503, ok, Err("catalog-unavailable")),
            (200, big, Err("catalog-unavailable")),
            (200, "<html>".to_owned(), Err("catalog-unavailable")),
            (200, json!([{"siglId": "another-collection"}, {"id": EDITION}]).to_string(), Err("catalog-invalid")),
        ] {
            let (base, head, worker) = server(status, body);
            assert_eq!(fetch_catalog(&client(), &format!("{base}/sigls/v3"), "CR").await, expected, "{status}");
            worker.join().unwrap();
            public(&head.lock().unwrap(), &format!("/sigls/v3?id={ALL_PC_GAMES}&language=en-US&market=CR&platformContext=pc&subscriptionContext=cfq7ttc0kgq8"));
        }
    }

    #[tokio::test]
    async fn store_metadata_http_is_one_public_batch_keyed_by_requested_ids() {
        let body = json!({"Products":[product(EDITION, "Game", vec![], &[BASE]), product(SUITE, "Game", vec![], &[BASE, ADDON])]});
        for (status, body, expected) in [
            (200, body.to_string(), Ok(vec![EDITION.to_owned()])),
            (500, body.to_string(), Err("catalog-metadata-unavailable")),
            (200, json!({"Products": null}).to_string(), Err("catalog-metadata-unavailable")),
            (200, json!(["not", "an", "object"]).to_string(), Err("catalog-metadata-unavailable")),
        ] {
            let (base, head, worker) = server(status, body);
            let products = fetch_products(&client(), &format!("{base}/v7.0/products"), "CR", vec![EDITION.into(), BASE.into()]).await;
            assert_eq!(products.map(|found| found.into_keys().collect::<Vec<_>>()), expected, "{status}");
            worker.join().unwrap();
            public(&head.lock().unwrap(), &format!("/v7.0/products?bigIds={EDITION},{BASE}&market=CR&languages=en,neutral"));
        }
    }
}
