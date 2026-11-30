//! Selected-account broker wire v1. No Xbox proof keys or Xbox authentication.
use crate::simple_context::SimpleContext;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, io::Read, sync::Mutex};
use xodus::{
    models::{live::ExchangeUserTokenOutcome, secrets::Token, soap},
    tokens::{manager::UserTokenSnapshot, store::TokenStoreError},
};

const PROVIDER: &str = "https://xsts.auth.xboxlive.com";
const MAX_SESSIONS: usize = 128;
const LEASE_SECONDS: i64 = 3600;
const MAX_REQUEST: usize = 8192;

#[derive(Default, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum CredentialMode {
    #[default]
    AppScoped,
    UserOnly,
}
impl CredentialMode {
    fn is_app_scoped(&self) -> bool { *self == Self::AppScoped }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Context {
    package: String,
    title: u32,
    #[serde(default)]
    client: String,
    #[serde(default)]
    credential_mode: CredentialMode,
}
#[derive(Default)]
pub struct Policy(Vec<Context>);
impl Policy {
    // An explicit hosting-user authorization policy, fixed for this service
    // instance. Never learn an authorized tuple from a game request.
    pub fn from_environment() -> Result<Self, ()> {
        match std::env::var("XODUS_SESSION_CONTEXTS") {
            Err(std::env::VarError::NotPresent) => Ok(Self::default()),
            Err(_) => Err(()),
            Ok(value) => Self::parse(&value),
        }
    }
    fn parse(value: &str) -> Result<Self, ()> {
        if value.len() > 32768 {
            return Err(());
        }
        let entries: Vec<Context> = serde_json::from_str(value).map_err(|_| ())?;
        if entries.len() > 64 || entries.iter().any(|c| !c.valid()) {
            return Err(());
        }
        Ok(Self(entries))
    }
}
impl Context {
    fn valid(&self) -> bool {
        let safe = |s: &str| {
            !s.is_empty()
                && s.len() <= 256
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-{}".contains(&b))
        };
        safe(&self.package) && match self.credential_mode {
            CredentialMode::AppScoped => safe(&self.client) && (!self.client.starts_with("S-1-15-2-")
                || xodus::package_identity::package_client(&self.package).as_ref() == Some(&self.client)),
            CredentialMode::UserOnly => self.client.is_empty(),
        }
    }
}

#[derive(Default, Clone, Deserialize, Serialize)]
#[serde(
    rename = "SessionBrokerRequest",
    rename_all = "PascalCase",
    deny_unknown_fields
)]
pub struct Request {
    version: u32,
    correlation: u64,
    operation: String,
    #[serde(default)]
    provider: String,
    #[serde(default)]
    account: String,
    #[serde(default)]
    generation: u64,
    #[serde(default)]
    ticket_generation: u64,
    #[serde(default)]
    package: String,
    #[serde(default)]
    title: u32,
    #[serde(default)]
    client: String,
    #[serde(default)]
    intent: String,
    #[serde(default)]
    refresh: bool,
    #[serde(default, skip_serializing_if = "CredentialMode::is_app_scoped")]
    credential_mode: CredentialMode,
}
impl Request {
    fn context(&self) -> Context {
        Context {
            package: self.package.clone(),
            title: self.title,
            client: self.client.clone(),
            credential_mode: self.credential_mode,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Error {
    InvalidRequest,
    UnsupportedVersion,
    UnsupportedCapability,
    ContextDenied,
    AccountChanged,
    InteractionRequired,
    Cancelled,
    Expired,
    TransportFailure,
    ProviderFailure,
    CredentialsUnavailable,
    MetadataUnavailable,
    Busy,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(rename = "SessionBrokerResponse", rename_all = "PascalCase")]
struct Response {
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_mode: Option<CredentialMode>,
    version: u32,
    correlation: u64,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Error>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capabilities: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ticket_generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_expires: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_expires: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires: Option<u64>,
}
// No Debug: contains opaque identity/session bindings.
struct Binding {
    context: Context,
    generation: u64,
    epoch: String,
    device: String,
    account_id: String,
    deadline: i64,
    monotonic_deadline: std::time::Instant,
    ticket_generation: u64,
    ticket_expiry: Option<i64>,
    ticket_deadline: Option<std::time::Instant>,
}
pub struct Broker {
    policy: Policy,
    entries: Mutex<HashMap<String, Binding>>,
}
fn random() -> Result<[u8; 32], Error> {
    let mut bytes = [0; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|_| Error::CredentialsUnavailable)?;
    Ok(bytes)
}
fn filetime(seconds: i64) -> Result<u64, Error> {
    seconds
        .checked_add(11_644_473_600)
        .and_then(|v| u64::try_from(v).ok())
        .and_then(|v| v.checked_mul(10_000_000))
        .ok_or(Error::Expired)
}
fn store_error(e: TokenStoreError) -> Error {
    match e {
        TokenStoreError::SessionChanged => Error::AccountChanged,
        TokenStoreError::NotFound => Error::InteractionRequired,
        _ => Error::CredentialsUnavailable,
    }
}
impl Broker {
    pub fn new(policy: Policy) -> Self {
        Self {
            policy,
            entries: Mutex::new(HashMap::new()),
        }
    }
    fn authorize(&self, req: &Request) -> Result<(), Error> {
        if req.provider != PROVIDER {
            return Err(Error::UnsupportedCapability);
        }
        if !req.context().valid() || !self.policy.0.contains(&req.context()) {
            return Err(Error::ContextDenied);
        }
        if req.intent != "silent" {
            return Err(Error::InteractionRequired);
        }
        Ok(())
    }
    // Discover only a client explicitly authorized by the service host for
    // this package and title. Ambiguous policies are never resolved by order.
    fn resolve_client(&self, req: &Request) -> Result<Response, Error> {
        if req.credential_mode == CredentialMode::UserOnly { return Err(Error::UnsupportedCapability); }
        if req.provider != PROVIDER {
            return Err(Error::UnsupportedCapability);
        }
        if !req.client.is_empty() || !req.account.is_empty() || req.generation != 0
            || req.ticket_generation != 0 || req.refresh || req.intent != "silent"
        {
            return Err(Error::InvalidRequest);
        }
        let mut matches = self.policy.0.iter().filter(|context| {
            context.credential_mode == CredentialMode::AppScoped && context.package == req.package && context.title == req.title
        });
        let first = matches.next().ok_or(Error::ContextDenied)?;
        if matches.any(|context| context.client != first.client) {
            return Err(Error::ContextDenied);
        }
        Ok(Response { client: Some(first.client.clone()), ..Default::default() })
    }
    fn open(&self, ctx: &SimpleContext, req: &Request, now: i64) -> Result<Response, Error> {
        self.authorize(req)?;
        if !req.account.is_empty()
            || req.generation != 0
            || req.ticket_generation != 0
            || req.refresh
        {
            return Err(Error::InvalidRequest);
        }
        let snapshot = ctx.tokens().user_token_snapshot().map_err(store_error)?;
        let id = snapshot
            .broker_account_id()
            .ok_or(Error::MetadataUnavailable)?;
        let device = ctx
            .tokens()
            .device_identity_binding()
            .map_err(store_error)?;
        ctx.tokens()
            .validate_user_token_snapshot(&snapshot)
            .map_err(store_error)?;
        let bytes = random()?;
        let handle: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let generation = u64::from_le_bytes(bytes[..8].try_into().unwrap()) | 1;
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| Error::CredentialsUnavailable)?;
        entries.retain(|_, b| b.deadline > now && b.monotonic_deadline > std::time::Instant::now());
        if entries.len() >= MAX_SESSIONS {
            return Err(Error::Busy);
        }
        entries.insert(
            handle.clone(),
            Binding {
                context: req.context(),
                generation,
                epoch: snapshot.cache_binding(),
                device,
                account_id: id.clone(),
                deadline: now + LEASE_SECONDS,
                monotonic_deadline: std::time::Instant::now()
                    + std::time::Duration::from_secs(LEASE_SECONDS as u64),
                ticket_generation: 0,
                ticket_expiry: None,
                ticket_deadline: None,
            },
        );
        Ok(Response {
            account: Some(handle),
            account_id: Some(id),
            generation: Some(generation),
            identity_source: Some("authenticated-msa-derived-v1".into()),
            expires: Some(filetime(now + LEASE_SECONDS)?),
            ..Default::default()
        })
    }
    fn validate(
        &self,
        ctx: &SimpleContext,
        req: &Request,
        now: i64,
    ) -> Result<UserTokenSnapshot, Error> {
        self.authorize(req)?;
        let snapshot = ctx.tokens().user_token_snapshot().map_err(|e| match e {
            TokenStoreError::NotFound => Error::AccountChanged,
            other => store_error(other),
        })?;
        let device = ctx
            .tokens()
            .device_identity_binding()
            .map_err(store_error)?;
        let entries = self
            .entries
            .lock()
            .map_err(|_| Error::CredentialsUnavailable)?;
        let b = entries.get(&req.account).ok_or(Error::AccountChanged)?;
        if b.generation != req.generation
            || b.context != req.context()
            || b.epoch != snapshot.cache_binding()
            || b.device != device
            || snapshot.broker_account_id().as_ref() != Some(&b.account_id)
        {
            return Err(Error::AccountChanged);
        }
        if b.deadline <= now || b.monotonic_deadline <= std::time::Instant::now() {
            return Err(Error::Expired);
        }
        if req.ticket_generation != 0 {
            if req.ticket_generation != b.ticket_generation {
                return Err(Error::AccountChanged);
            }
            if b.ticket_expiry.is_none_or(|expiry| expiry <= now + 60)
                || b.ticket_deadline.is_none_or(|deadline| {
                    deadline <= std::time::Instant::now() + std::time::Duration::from_secs(60)
                })
            {
                return Err(Error::Expired);
            }
        }
        Ok(snapshot)
    }
    fn begin_tickets(
        &self,
        ctx: &SimpleContext,
        req: &Request,
        now: i64,
    ) -> Result<(UserTokenSnapshot, u64), Error> {
        let snapshot = self.validate(
            ctx,
            &Request {
                ticket_generation: 0,
                ..req.clone()
            },
            now,
        )?;
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| Error::CredentialsUnavailable)?;
        let b = entries.get_mut(&req.account).ok_or(Error::AccountChanged)?;
        b.ticket_generation = b
            .ticket_generation
            .checked_add(1)
            .ok_or(Error::AccountChanged)?;
        b.ticket_expiry = None; // Invalidate previous tickets even if renewal later fails/cancels.
        b.ticket_deadline = None;
        Ok((snapshot, b.ticket_generation))
    }
    fn finish_tickets(
        &self,
        ctx: &SimpleContext,
        req: &Request,
        revision: u64,
        issued: Issued,
        now: i64,
    ) -> Result<Response, Error> {
        // Check the binding independently of the request's old ticket revision.
        let check = Request {
            ticket_generation: 0,
            ..req.clone()
        };
        self.validate(ctx, &check, now)?;
        if issued.user_expiry <= now + 60 || issued.device_expiry <= now + 60 {
            return Err(Error::Expired);
        }
        if !safe_ticket(&issued.user) || !safe_ticket(&issued.device) {
            return Err(Error::ProviderFailure);
        }
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| Error::CredentialsUnavailable)?;
        let b = entries.get_mut(&req.account).ok_or(Error::AccountChanged)?;
        if b.ticket_generation != revision {
            return Err(Error::AccountChanged);
        }
        let expiry = issued.user_expiry.min(issued.device_expiry).min(b.deadline);
        if expiry <= now + 60 {
            return Err(Error::Expired);
        }
        let result = Response {
            account_id: Some(b.account_id.clone()),
            generation: Some(b.generation),
            ticket_generation: Some(revision),
            identity_source: Some("authenticated-msa-derived-v1".into()),
            user: Some(issued.user),
            device: Some(issued.device),
            user_expires: Some(filetime(issued.user_expiry)?),
            device_expires: Some(filetime(issued.device_expiry)?),
            expires: Some(filetime(expiry)?),
            ..Default::default()
        };
        b.ticket_expiry = Some(expiry);
        b.ticket_deadline =
            Some(std::time::Instant::now() + std::time::Duration::from_secs((expiry - now) as u64));
        Ok(result)
    }
}
fn safe_ticket(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 24000
        && value != "d="
        && value != "t="
        && value
            .bytes()
            .all(|c| (0x21..0x7f).contains(&c) && c != b'"' && c != b'\\')
}
struct Issued {
    user: String,
    device: String,
    user_expiry: i64,
    device_expiry: i64,
}
trait Issuer {
    async fn issue(
        &self,
        ctx: &SimpleContext,
        req: &Request,
        snapshot: &mut UserTokenSnapshot,
    ) -> Result<Issued, Error>;
}
struct Network;
impl Issuer for Network {
    async fn issue(
        &self,
        ctx: &SimpleContext,
        req: &Request,
        snapshot: &mut UserTokenSnapshot,
    ) -> Result<Issued, Error> {
        let Token::Legacy(user) = snapshot.token() else {
            return Err(Error::UnsupportedCapability);
        };
        // Refresh the registered device only; never provision or select an account here.
        if ctx.tokens().get_device_sts_token().is_ok_and(|t| {
            xodus::tokens::session::state(&t, chrono::Utc::now())
                != xodus::tokens::session::State::Current
        }) {
            xodus::tokens::device::refresh_existing_device_credentials(&ctx.client, ctx.tokens())
                .await
                .map_err(store_error)?;
        }
        let Token::Legacy(device) = ctx.tokens().get_device_sts_token().map_err(store_error)?
        else {
            return Err(Error::UnsupportedCapability);
        };
        ctx.sessions.validate(
            ctx,
            &Request {
                ticket_generation: 0,
                ..req.clone()
            },
            chrono::Utc::now().timestamp(),
        )?;
        let device_response = xodus::api::live::exchange_device_token(
            &ctx.client,
            device.clone(),
            "{28C08266-F973-4AE6-FFE4-409B249F138F}".into(),
            "scope=service::user.auth.xboxlive.com::MBI_SSL".into(),
            Some(soap::PolicyReference::token_broker()),
        )
        .await
        .map_err(|_| Error::TransportFailure)?;
        let device_expiry = lifetime(&device_response.lifetime, chrono::Utc::now().timestamp())?;
        let Token::Compact(device_ticket) =
            Token::try_from(device_response).map_err(|_| Error::ProviderFailure)?
        else {
            return Err(Error::ProviderFailure);
        };
        let (hosting_app, scopes) = ticket_plan(req);
        let outcome = xodus::api::live::exchange_user_token(
            &ctx.client,
            user,
            "USERNAME".into(),
            device,
            None,
            Some("Silent".into()),
            hosting_app,
            &scopes,
        )
        .await
        .map_err(|_| Error::TransportFailure)?;
        if req.credential_mode == CredentialMode::UserOnly { validate_user_only_audience(&outcome)?; }
        let selected = select_user(outcome, chrono::Utc::now().timestamp())?;
        if selected.expiry <= chrono::Utc::now().timestamp() + 60
            || device_expiry <= chrono::Utc::now().timestamp() + 60
        {
            return Err(Error::Expired);
        }
        if !safe_ticket(&selected.token) || !safe_ticket(&device_ticket) {
            return Err(Error::ProviderFailure);
        }
        ctx.tokens()
            .accept_user_token_refresh(snapshot, selected.refreshed)
            .map_err(store_error)?;
        Ok(Issued {
            user: selected.token,
            device: device_ticket,
            user_expiry: selected.expiry,
            device_expiry,
        })
    }
}
// HostingApp is the existing account-flow host identity, never a title client.
fn ticket_plan(req: &Request) -> (String, Vec<(String, Option<soap::PolicyReference>)>) {
    let (host, scope, policy) = match req.credential_mode {
        CredentialMode::AppScoped if req.client.starts_with("S-1-15-2-") => (
            "{d6d5a677-0872-4ab0-9442-bb792fce85c5}".into(),
            format!("scope=xboxlive.signin&api-version=2.0&clientid=ms-app://{}", req.client),
            soap::PolicyReference::token_broker()),
        CredentialMode::AppScoped => (req.client.clone(), format!("scope=xboxlive.signin&api-version=2.0&clientid={}", req.client), soap::PolicyReference::token_broker()),
        CredentialMode::UserOnly => ("{d6d5a677-0872-4ab0-9442-bb792fce85c5}".into(), "user.auth.xboxlive.com".into(), soap::PolicyReference::mbi_ssl()),
    };
    let mut scopes = vec![(scope, Some(policy))];
    if req.credential_mode == CredentialMode::AppScoped { scopes.push(("http://Passport.NET/tb".into(), None)); }
    (host, scopes)
}
fn validate_user_only_audience(outcome: &ExchangeUserTokenOutcome) -> Result<(), Error> {
    let responses: Vec<&soap::RequestSecurityTokenResponse> = match outcome {
        ExchangeUserTokenOutcome::Issued(soap::BodyContent::RequestSecurityTokenResponse(r)) => vec![r],
        ExchangeUserTokenOutcome::Issued(soap::BodyContent::RequestSecurityTokenResponseCollection(c)) => c.security_tokens.iter().collect(),
        ExchangeUserTokenOutcome::Fault(_) => return Err(Error::InteractionRequired),
        _ => return Err(Error::ProviderFailure),
    };
    let mut user_tickets = 0;
    let mut parent_credentials = 0;
    for response in responses {
        match (response.applies_to.endpoint_reference.address.as_str(), response.token_type.as_str()) {
            ("user.auth.xboxlive.com", "urn:passport:compact" | "urn:passport:delegationcompact") => user_tickets += 1,
            (xodus::tokens::manager::PASSPORT_STS, "urn:passport:legacy") => parent_credentials += 1,
            _ => return Err(Error::ProviderFailure),
        }
    }
    if user_tickets != 1 || parent_credentials > 1 {
        return Err(Error::ProviderFailure);
    }
    Ok(())
}
fn lifetime(value: &soap::Timestamp, now: i64) -> Result<i64, Error> {
    let created = chrono::DateTime::parse_from_rfc3339(&value.created)
        .map_err(|_| Error::ProviderFailure)?
        .timestamp();
    let expires = chrono::DateTime::parse_from_rfc3339(&value.expires)
        .map_err(|_| Error::ProviderFailure)?
        .timestamp();
    if created > now + 300 || expires <= created {
        return Err(Error::ProviderFailure);
    }
    if expires <= now + 60 {
        return Err(Error::Expired);
    }
    Ok(expires)
}
fn select_user(
    outcome: ExchangeUserTokenOutcome,
    now: i64,
) -> Result<xodus::auth::IssuedUserTokens, Error> {
    match &outcome {
        ExchangeUserTokenOutcome::Fault(_) => return Err(Error::InteractionRequired),
        ExchangeUserTokenOutcome::Issued(soap::BodyContent::RequestSecurityTokenResponse(r)) => {
            lifetime(&r.lifetime, now)?;
        }
        ExchangeUserTokenOutcome::Issued(
            soap::BodyContent::RequestSecurityTokenResponseCollection(c),
        ) => {
            for r in &c.security_tokens {
                lifetime(&r.lifetime, now)?;
            }
        }
        _ => return Err(Error::ProviderFailure),
    }
    let selected = xodus::auth::issued_user_tokens(outcome).map_err(|_| Error::ProviderFailure)?;
    if selected
        .refreshed
        .as_ref()
        .is_some_and(|(address, _)| address != xodus::tokens::manager::PASSPORT_STS)
    {
        return Err(Error::ProviderFailure);
    }
    Ok(selected)
}
fn parse(bytes: &[u8]) -> Result<Request, Error> {
    if bytes.len() > MAX_REQUEST {
        return Err(Error::InvalidRequest);
    }
    let mut reader = quick_xml::Reader::from_reader(bytes);
    let mut depth = 0usize;
    let mut roots = 0;
    loop {
        use quick_xml::events::Event;
        match reader.read_event().map_err(|_| Error::InvalidRequest)? {
            Event::Start(e) => {
                if e.attributes().next().is_some() {
                    return Err(Error::InvalidRequest);
                }
                if depth == 0 {
                    roots += 1;
                    if e.name().as_ref() != "SessionBrokerRequest" {
                        return Err(Error::InvalidRequest);
                    }
                }
                depth += 1;
                if depth > 2 {
                    return Err(Error::InvalidRequest);
                }
            }
            Event::Empty(e) => {
                if e.attributes().next().is_some() {
                    return Err(Error::InvalidRequest);
                }
                if depth == 0 || e.name().as_ref() == "SessionBrokerRequest" {
                    return Err(Error::InvalidRequest);
                }
            }
            Event::End(_) => {
                depth = depth.checked_sub(1).ok_or(Error::InvalidRequest)?;
            }
            Event::DocType(_) | Event::PI(_) => return Err(Error::InvalidRequest),
            Event::Eof => break,
            Event::Text(t)
                if depth == 0 && !t.as_ref().bytes().all(|b| b.is_ascii_whitespace()) =>
            {
                return Err(Error::InvalidRequest);
            }
            _ => {}
        }
    }
    if roots != 1 || depth != 0 {
        return Err(Error::InvalidRequest);
    }
    quick_xml::de::from_reader(bytes).map_err(|_| Error::InvalidRequest)
}
async fn execute(
    ctx: &SimpleContext,
    req: &Request,
    issuer: &impl Issuer,
) -> Result<Response, Error> {
    if req.version != 1 {
        return Err(Error::UnsupportedVersion);
    }
    let now = chrono::Utc::now().timestamp();
    match req.operation.as_str() {
        "capabilities" => Ok(Response { capabilities: Some("open tickets validate invalidate silent refresh msa-binding-v1 ticket-generation-v1 resolve-client-v1 user-only-rps-v1".into()), ..Default::default() }),
        "resolve-client" => ctx.sessions.resolve_client(req),
        "open" => ctx.sessions.open(ctx, req, now),
        "validate" => { ctx.sessions.validate(ctx, req, now)?; Ok(Response::default()) }
        "invalidate" => {
            ctx.sessions.validate(ctx, req, now)?;
            ctx.sessions.entries.lock().map_err(|_| Error::CredentialsUnavailable)?.remove(&req.account);
            Ok(Response::default())
        }
        "tickets" => {
            let (mut snapshot, revision) = ctx.sessions.begin_tickets(ctx, req, now)?;
            let issued = issuer.issue(ctx, req, &mut snapshot).await?;
            ctx.sessions.finish_tickets(ctx, req, revision, issued, chrono::Utc::now().timestamp())
        }
        _ => Err(Error::UnsupportedCapability),
    }
}
pub async fn handle(ctx: &SimpleContext, bytes: &[u8]) -> Vec<u8> {
    handle_with(ctx, bytes, &Network).await
}
async fn handle_with(ctx: &SimpleContext, bytes: &[u8], issuer: &impl Issuer) -> Vec<u8> {
    let request = parse(bytes);
    let correlation = request.as_ref().map_or(0, |r| r.correlation);
    let request_mode = request.as_ref().map_or(CredentialMode::AppScoped, |r| r.credential_mode);
    let result = match request {
        Ok(req) => execute(ctx, &req, issuer).await,
        Err(e) => Err(e),
    };
    let mut response = match result {
        Ok(mut r) => {
            if request_mode == CredentialMode::UserOnly { r.credential_mode = Some(request_mode); }
            r.status = "ok".into();
            r
        }
        Err(e) => Response {
            status: "error".into(),
            error: Some(e),
            ..Default::default()
        },
    };
    response.version = 1;
    response.correlation = correlation;
    let encoded = quick_xml::se::to_string(&response).expect("fixed broker serialization");
    if encoded.len() > u16::MAX as usize {
        // Never truncate or wrap framing, and never expose a partial ticket.
        return format!("<SessionBrokerResponse><Version>1</Version><Correlation>{correlation}</Correlation><Status>error</Status><Error>provider-failure</Error></SessionBrokerResponse>").into_bytes();
    }
    encoded.into_bytes()
}

#[cfg(test)]
mod tests;
