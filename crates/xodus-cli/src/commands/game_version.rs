//! Standalone no-write version query; no writable account-service bootstrap.
use serde_json::{json, Value};
use std::{path::Path, process::ExitCode, time::Duration};
use xodus::{api::store_update, models::secrets::Token, tokens::session::{state, State}};
use xodus_portable_provider::{PortableBackend, ProviderSelection};

pub async fn run(selection: &ProviderSelection, root: &Path, product: &str, installed: &str, json_output: bool) -> ExitCode {
    if !json_output || store_update::validate(product, installed).is_err() {
        return ExitCode::FAILURE;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    let current_time = || tokio::time::Instant::now() < deadline;
    let query = async {
        let (snapshot, device) = PortableBackend::observe_store_session(selection, root.into()).map_err(|_| "store-session")?;
        if !current_time() { return Err("timeout"); }
        let account = &snapshot.user().ok_or("store-session")?.username;
        let now = chrono::Utc::now();
        let user = snapshot.token();
        let ready = state(&user, now) == State::Current && device.as_ref().is_some_and(|token| state(token, now) == State::Current);
        if !ready { return Ok::<Value, &'static str>(json!({"schema":1,"state":"session-unavailable"})); }
        let (Some(Token::Legacy(device)), Token::Legacy(user)) = (device, user) else { return Err("store-session"); };
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build().map_err(|_| "http-client")?;
        let latest = store_update::latest(&client, product, installed, device, user, ||
            PortableBackend::validate_observed_store_session(selection, root.into(), &snapshot).is_ok() && current_time())
            .await.map_err(|error| error.stage)?;
        Ok(json!({"schema":1,"productId":product,"installedVersion":installed,"latestVersion":latest,
            "account":account,"storeBinding":snapshot.cache_binding(),"checkedAt":chrono::Utc::now().to_rfc3339()}))
    };
    match tokio::time::timeout_at(deadline, query).await {
        Ok(Ok(reply)) if current_time() => { println!("{reply}"); ExitCode::SUCCESS }
        Ok(Err(stage)) if current_time() => {
            eprintln!("NEXUS_GAME_VERSION_DIAGNOSTIC_V1 {stage}"); ExitCode::FAILURE
        }
        _ => { eprintln!("NEXUS_GAME_VERSION_DIAGNOSTIC_V1 timeout"); ExitCode::FAILURE }
    }
}
