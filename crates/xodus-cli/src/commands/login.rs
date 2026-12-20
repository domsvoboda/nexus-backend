use std::process::ExitCode;

use xodus::models::live::{DAProperty, ExchangeUserTokenOutcome};
use xodus::models::{secrets, soap};
use xodus::tokens::{AccountRole, PASSPORT_STS, TokenManager, session};

use crate::webview;

pub(super) const CLIENT_ID: &str = "000000004424da1f";
pub(crate) fn parse_locale(value: &str) -> Result<String, String> {
    let parts: Vec<_> = value.split('-').collect();
    let valid = value.len() <= 35
        && matches!(parts.len(), 2 | 3)
        && matches!(parts[0].len(), 2 | 3)
        && parts[0].bytes().all(|b| b.is_ascii_alphabetic())
        && (parts.len() != 3 || (
            parts[1].len() == 4
            && parts[1].bytes().all(|b| b.is_ascii_alphabetic())
        ))
        && parts.last().is_some_and(|region|
            (region.len() == 2
                && region.bytes().all(|b| b.is_ascii_alphabetic()))
            || (region.len() == 3
                && region.bytes().all(|b| b.is_ascii_digit()))
        );
    if valid {
        Ok(value.to_owned())
    } else {
        Err("Invalid sign-in locale".into())
    }
}
const USER_AUTH_SCOPE: &str = "scope=service::user.auth.xboxlive.com::MBI_SSL&api-version=2.0";

/// `player` signs in the separate Xbox player account instead of the account
/// that owns the games or subscription.
pub async fn run(client: &reqwest::Client, tokens: &TokenManager, player: bool, reauth: bool, locale: String) -> ExitCode {
    super::subscription::clear();
    let role = if player { AccountRole::Xbox } else { AccountRole::License };
    if reauth {
        // Unlike first login, never provision/replace a missing device or migrate
        // credentials. Renewal of the SAME existing device does not clear roles.
        if let Err(error) = tokens.check_role_reauthentication(role) {
            error.report();
            return ExitCode::FAILURE;
        }
        if let Err(error)=xodus::tokens::device::refresh_existing_device_credentials(client,tokens).await {error.report();return ExitCode::FAILURE;}
    }
    let pending=if reauth {tokens.begin_role_reauthentication(role)}else{tokens.begin_role_login(role)};
    let (attempt,token)=match pending {Ok(value)=>value,Err(error)=>{error.report();return ExitCode::FAILURE;}};
    let secrets::Token::Legacy(token) = token else {
        eprintln!("Invalid STS token");
        return ExitCode::FAILURE;
    };
    let handler = LoginHandler::new(client.clone(), token, locale);
    let output = match webview::run_sessions(handler) {
        Ok(output) => output.flatten(),
        Err(error) => {
            if let Some(error) = error.downcast_ref::<xodus::tokens::store::TokenStoreError>() {
                error.report();
            } else {
                eprintln!("Sign-in did not complete.");
            }
            return ExitCode::FAILURE;
        }
    };
    let Some((user, body)) = output else {
        eprintln!("Sign-in did not complete.");
        return ExitCode::FAILURE;
    };
    let issued = match login_credentials(body, player) {
        Ok(issued) => issued,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    let saved=tokens.complete_role_login(&attempt,user,issued);
    if let Err(error) = saved {
        error.report();
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn login_credentials(
    body: soap::BodyContent,
    player: bool,
) -> Result<std::collections::HashMap<String, secrets::Token>, &'static str> {
    let issued_tokens = match body {
        soap::BodyContent::RequestSecurityTokenResponseCollection(collection) => {
            collection.security_tokens
        }
        soap::BodyContent::RequestSecurityTokenResponse(token) => vec![*token],
        _ => return Err("Microsoft returned an unsupported sign-in response."),
    };
    if issued_tokens.is_empty() {
        return Err("Microsoft returned no sign-in credentials.");
    }
    let mut issued = std::collections::HashMap::new();
    for token in issued_tokens {
        let address = token.applies_to.endpoint_reference.address.clone();
        let token = secrets::Token::try_from(token).map_err(|_| "Microsoft returned an incomplete sign-in credential.")?;
        let address = if let secrets::Token::Legacy(legacy) = &token {
            legacy.key_name.clone().unwrap_or(address)
        } else {
            address
        };
        if !player && address == PASSPORT_STS && issued.contains_key(PASSPORT_STS) {
            return Err("Microsoft returned conflicting Store sign-in credentials.");
        }
        issued.insert(address, token);
    }
    // Library and content sessions read this exact credential. Do not occupy
    // the Store slot with a player-only result and prevent a clean retry.
    if !player && !issued.get(PASSPORT_STS).is_some_and(|t| {
        session::state(t, chrono::Utc::now()) == session::State::Current
    }) {
        return Err("Microsoft did not return a current Store account credential. Sign in again.");
    }
    Ok(issued)
}

#[cfg(test)]
#[path = "login_result_tests.rs"]
mod login_result_tests;

struct LoginHandler {
    client: reqwest::Client,
    device: xodus::models::secrets::LegacyToken,
    client_id: String,
    locale: String,
    finish: bool,
}

impl LoginHandler {
    fn new(client: reqwest::Client, device: xodus::models::secrets::LegacyToken, locale: String) -> Self {
        Self {
            client,
            device,
            client_id: CLIENT_ID.to_string(),
            locale,
            finish: false,
        }
    }

    fn exchange_user_token(
        &self,
        prop: DAProperty,
    ) -> Result<ExchangeUserTokenOutcome, Box<dyn std::error::Error>> {
        let client = self.client.clone();
        let device_token = self.device.clone();
        let client_id = self.client_id.clone();
        let username = prop.username;
        let inline_ft = prop.sts_inline_flow_token;
        let user_token = xodus::models::secrets::LegacyToken {
            key_name: None,
            token: prop.da_token,
            binary_secret: None,
            tpm_key: None,
            lifetime: soap::Timestamp {
                id: None,
                created: prop.da_start_time,
                expires: prop.da_expires,
            },
        };

        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                let mut scopes = vec![(
                    USER_AUTH_SCOPE.to_string(),
                    Some(soap::PolicyReference::token_broker()),
                )];

                if self.finish {
                    scopes.push(("http://Passport.NET/tb".to_string(), None));
                }

                xodus::api::live::exchange_user_token(
                    &client,
                    user_token,
                    username,
                    device_token,
                    Some(inline_ft),
                    None,
                    client_id,
                    &scopes,
                )
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)
            })
        })
    }
}

impl webview::SessionHandler for LoginHandler {
    type Output = Option<(secrets::User, soap::BodyContent)>;

    fn bootstrap(
        &mut self,
        runtime: &mut webview::RuntimeCommands,
    ) -> Result<(), Box<dyn std::error::Error>> {
        runtime.open_session(webview::login_request(
            self.client_id.clone(),
            self.locale.clone(),
        ));
        Ok(())
    }

    fn on_token(
        &mut self,
        session_id: webview::SessionId,
        data: DAProperty,
        runtime: &mut webview::RuntimeCommands,
    ) -> Result<webview::HandlerControl<Self::Output>, Box<dyn std::error::Error>> {
        let exchanged = self.exchange_user_token(data.clone())?;

        match exchanged {
            ExchangeUserTokenOutcome::Fault(pp) => {
                if let Some(pp) = pp
                    && let Some(auth_url) = pp.inline_auth_url
                {
                    runtime.close_session(session_id);
                    self.finish = true;
                    runtime.open_session(webview::finalize_request(auth_url));
                    return Ok(webview::HandlerControl::Continue);
                }

                println!("User token exchange returned a fault without inline auth");
                runtime.close_session(session_id);
                Ok(webview::HandlerControl::Complete(None))
            }
            ExchangeUserTokenOutcome::Issued(da) => {
                runtime.close_session(session_id);
                let user = secrets::User {
                    puid: data.puid,
                    username: data.username,
                };
                Ok(webview::HandlerControl::Complete(Some((user, da))))
            }
        }
    }

    fn on_closed(
        &mut self,
        _session_id: webview::SessionId,
        _runtime: &mut webview::RuntimeCommands,
    ) -> Result<webview::HandlerControl<Self::Output>, Box<dyn std::error::Error>> {
        Ok(webview::HandlerControl::Complete(None))
    }
}


#[cfg(test)]
mod login_locale_tests {
    use super::parse_locale;

    #[test]
    fn accepts_supported_locale_shapes() {
        for locale in ["pl-PL", "en-US", "de-DE", "zh-Hans-CN", "es-419"] {
            assert_eq!(parse_locale(locale).unwrap(), locale);
        }
    }

    #[test]
    fn rejects_invalid_and_injected_values() {
        for locale in ["", "pl_PL", "pl-PL&hosted=0",
                       "en-US?x=1", "en-US\n", "../pl-PL"] {
            assert!(parse_locale(locale).is_err());
        }
    }
}
