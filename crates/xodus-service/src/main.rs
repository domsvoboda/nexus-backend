use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use tokio::net::UnixListener;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use xodus::tokens::TokenManager;

mod connection;
mod account_metadata;
mod session_broker;
mod simple_context;
mod store_license;
mod store_updates;
mod utils;
mod provider;

const XML_MAGIC: u32 = 0x58445358;
const PROTO_MAGIC: u32 = 0x58445350;

#[tokio::main]
async fn main() {
    let filter = tracing_subscriber::EnvFilter::from_env("XODUS_LOG");
    let registry =
        tracing_subscriber::registry().with(tracing_subscriber::fmt::layer().with_filter(filter));

    #[cfg(feature = "tokio_console")]
    {
        use tracing::level_filters::LevelFilter;
        use tracing_subscriber::filter::Targets;

        let console_filter = Targets::new()
            .with_target("tokio", LevelFilter::TRACE)
            .with_target("runtime", LevelFilter::TRACE);
        let console_layer = console_subscriber::spawn().with_filter(console_filter);
        registry.with(console_layer).init();
    }
    #[cfg(not(feature = "tokio_console"))]
    {
        registry.init();
    }

    let session_policy = match session_broker::Policy::from_environment() {
        Ok(policy) => policy,
        Err(()) => {
            eprintln!("NEXUS_SESSION_ERROR_V1 invalid-policy");
            std::process::exit(1);
        }
    };
    // Explicit provider selection, captured BEFORE any global keychain init. The
    // service takes no CLI arguments: its parent passes the captured selection
    // through these inherited variables, so a portable selection never touches the
    // system wallet and a rejected selection never falls back to it.
    let tokens = match provider::compose_from_environment() {
        Ok(provider::Composition::Portable { tokens, .. }) => Arc::new(tokens),
        Ok(provider::Composition::LegacyKeychain) => {
            if let Err(error) = xodus::secrets::init_secrets() {
                xodus::tokens::store::TokenStoreError::from(error).report();
                std::process::exit(1);
            }
            Arc::new(TokenManager::with_keychain_and_memory())
        }
        Err(error) => {
            // No fallback: report the stable code and exit.
            eprintln!("NEXUS_CREDENTIAL_ERROR_V1 {}", error);
            std::process::exit(1);
        }
    };
    if let Err(error) =
        xodus::tokens::device::ensure_device_credentials(&reqwest::Client::new(), &tokens).await
    {
        error.report();
        std::process::exit(1);
    }
    let xodus::models::secrets::Token::Legacy(device_token) = (match tokens.get_device_sts_token() {
        Ok(token) => token,
        Err(error) => {
            error.report();
            std::process::exit(1);
        }
    }) else {
        xodus::tokens::store::TokenStoreError::DeviceAuthentication.report();
        std::process::exit(1);
    };

    let runtime_dir = utils::get_runtime_dir();
    let mut context = simple_context::SimpleContext::new(device_token, tokens);
    context.sessions = Arc::new(session_broker::Broker::new(session_policy));
    let cancellation = CancellationToken::new();
    let socket_path = format!("{runtime_dir}/xodus.sock");
    let trigger = cancellation.clone();
    tokio::spawn(async move {
        tokio::signal::ctrl_c()
            .await
            .expect("Failure to handle ctrl_c");
        trigger.cancel();
    });
    {
        let listener = UnixListener::bind(&socket_path).expect("Unable to bind to socket");
        let mode = 0o600;
        let perms = Permissions::from_mode(mode);
        _ = tokio::fs::set_permissions(&socket_path, perms).await;
        loop {
            let accept = tokio::select! {
                r = listener.accept() => r,
                _ = cancellation.cancelled() => break,
            }
            .expect("Failed to accept");

            let token = cancellation.clone();
            let context = context.clone();
            tokio::spawn(async move {
                connection::router::route(accept.0, token, context).await
            });
        }
    }

    _ = tokio::fs::remove_file(socket_path).await;
}
