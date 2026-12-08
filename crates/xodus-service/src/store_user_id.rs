// SPDX-License-Identifier: GPL-3.0-only
// Adapted from Irori #578 (including SNZ2X's original Irori #575 work).
//! Forward a publisher request for an opaque Microsoft-issued Store user key.
use crate::simple_context::SimpleContext;
use quick_xml::{Reader, events::Event};
use serde::{Deserialize, Serialize};
use std::{sync::LazyLock, time::Duration};
use tokio::time::{Instant, timeout_at};
use xodus::{api::xbox, models::secrets::Token};

const INVALID: u32 = 0x8007_0057;
const DENIED: u32 = 0x8007_0005;
const FAIL: u32 = 0x8000_4005;
const MAX_TICKET: usize = 32 * 1024;
const MAX_KEY: usize = 32 * 1024;
const MAX_RESPONSE: usize = 64 * 1024;
const BUDGET: Duration = Duration::from_secs(85);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(45);
const ROOT: &str = "StoreUserStoreIdRequest";

#[derive(Clone, Copy, Deserialize)]
enum KeyType {
    Collections,
    Purchase,
}

impl KeyType {
    fn endpoint(self) -> (&'static str, &'static str) {
        match self {
            Self::Collections => (
                "https://collections.mp.microsoft.com/v7.0/beneficiaries/me/keys",
                "http://licensing.xboxlive.com",
            ),
            Self::Purchase => (
                "https://purchase.mp.microsoft.com/v7.0/users/me/keys",
                "http://mp.microsoft.com/",
            ),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Request {
    key_type: KeyType,
    service_ticket: String,
    #[serde(default)]
    publisher_user_id: String,
}

fn parse_request(body: &[u8]) -> Option<Request> {
    let xml = std::str::from_utf8(body).ok()?;
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let (mut depth, mut root, mut declaration) = (0, false, false);
    loop {
        match reader.read_event().ok()? {
            Event::Decl(_) if !root && !declaration => declaration = true,
            Event::Start(elem)
                if depth == 0
                    && !root
                    && elem.name().as_ref() == ROOT
                    && elem.attributes_raw().is_empty() =>
            {
                root = true;
                depth = 1;
            }
            Event::Start(elem) if depth == 1 && elem.attributes_raw().is_empty() => depth = 2,
            Event::Empty(elem) if depth == 1 && elem.attributes_raw().is_empty() => {}
            Event::Text(_) | Event::GeneralRef(_) if depth == 2 => {}
            Event::End(_) if depth != 0 => depth -= 1,
            Event::Eof if root && depth == 0 => break,
            _ => return None,
        }
    }
    let request: Request = quick_xml::de::from_str(xml).ok()?;
    (!request.service_ticket.is_empty()
        && request.service_ticket.len() <= MAX_TICKET
        && request.publisher_user_id.len() <= 512
        && !request.service_ticket.chars().any(char::is_control)
        && !request.publisher_user_id.chars().any(char::is_control))
    .then_some(request)
}

#[derive(Serialize)]
#[serde(rename = "StoreUserStoreIdResponse", rename_all = "PascalCase")]
struct Reply<'a> {
    hresult: u32,
    key: &'a str,
}

fn encode_reply(result: Result<String, u32>) -> Vec<u8> {
    const FAILED_REPLY: &[u8] =
        b"<StoreUserStoreIdResponse><Hresult>2147500037</Hresult><Key/></StoreUserStoreIdResponse>";
    let reply = match &result {
        Ok(key) => Reply { hresult: 0, key },
        Err(hresult) => Reply {
            hresult: *hresult,
            key: "",
        },
    };
    quick_xml::se::to_string(&reply)
        .ok()
        .filter(|xml| xml.len() <= u16::MAX as usize)
        .map_or_else(|| FAILED_REPLY.to_vec(), String::into_bytes)
}

// Separate from the normal verbose IPC HTTP client. A 307/308 must never
// forward the publisher ticket in the body to a redirect target.
fn client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
}

static CLIENT: LazyLock<Result<reqwest::Client, reqwest::Error>> =
    LazyLock::new(|| client_builder().https_only(true).build());

pub async fn handle(context: &SimpleContext, body: &[u8]) -> Vec<u8> {
    let result = match parse_request(body) {
        Some(request) => {
            let deadline = Instant::now() + BUDGET;
            timeout_at(deadline, issue(context, request, deadline))
                .await
                .unwrap_or(Err(FAIL))
        }
        None => Err(INVALID),
    };
    if let Err(hresult) = result {
        tracing::debug!(hresult, "Store user ID request failed");
    }
    encode_reply(result)
}

async fn issue(
    context: &SimpleContext,
    request: Request,
    deadline: Instant,
) -> Result<String, u32> {
    let device = context.device_token.clone().ok_or(DENIED)?;
    let snapshot = context.store_user_id_snapshot().ok_or(DENIED)?;
    let Token::Legacy(user) = snapshot.token() else {
        return Err(DENIED);
    };
    let (endpoint, relying_party) = request.key_type.endpoint();
    let client = CLIENT.as_ref().map_err(|_| FAIL)?;
    let xsts = xbox::run(client, device, user, relying_party)
        .await
        .map_err(|err| {
            if matches!(err, xbox::SessionError::Refused) {
                DENIED
            } else {
                FAIL
            }
        })?;
    context
        .tokens()
        .validate_user_token_snapshot(&snapshot)
        .map_err(|_| DENIED)?;
    let authorization = xbox::get_xsts_auth_header(xsts).map_err(|_| FAIL)?;
    let key = request_key(client, endpoint, &authorization, &request, deadline).await?;
    context
        .tokens()
        .validate_user_token_snapshot(&snapshot)
        .map_err(|_| DENIED)?;
    Ok(key)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KeyBody<'a> {
    service_ticket: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    publisher_user_id: &'a str,
}

#[derive(Deserialize)]
struct KeyResponse {
    key: String,
}

fn decode_key(bytes: &[u8]) -> Result<String, u32> {
    let KeyResponse { key } = serde_json::from_slice(bytes).map_err(|_| FAIL)?;
    // The documented return type is a Microsoft-signed compact JWT. These
    // checks validate framing only; the fixed HTTPS endpoint issues the key.
    let valid_segment = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if key.len() > MAX_KEY || key.split('.').count() != 3 || !key.split('.').all(valid_segment) {
        return Err(FAIL);
    }
    Ok(key)
}

async fn request_key(
    client: &reqwest::Client,
    endpoint: &str,
    authorization: &str,
    request: &Request,
    deadline: Instant,
) -> Result<String, u32> {
    let budget = deadline
        .saturating_duration_since(Instant::now())
        .min(REQUEST_TIMEOUT);
    if budget.is_zero() {
        return Err(FAIL);
    }
    let mut response = client
        .post(endpoint)
        .timeout(budget)
        .header(reqwest::header::AUTHORIZATION, authorization)
        .header(reqwest::header::USER_AGENT, "XboxGameRuntime")
        .json(&KeyBody {
            service_ticket: &request.service_ticket,
            publisher_user_id: &request.publisher_user_id,
        })
        .send()
        .await
        .map_err(|_| FAIL)?;
    if !response.status().is_success() {
        return Err(if matches!(response.status().as_u16(), 401 | 403) {
            DENIED
        } else {
            FAIL
        });
    }
    if response
        .content_length()
        .is_some_and(|len| len > MAX_RESPONSE as u64)
    {
        return Err(FAIL);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| FAIL)? {
        if body.len() + chunk.len() > MAX_RESPONSE {
            return Err(FAIL);
        }
        body.extend_from_slice(&chunk);
    }
    decode_key(&body)
}

#[cfg(test)]
mod tests;
