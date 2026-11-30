use super::*;
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use xodus::{
    models::secrets::{Device, LegacyToken, User},
    tokens::{TokenManager, manager::PASSPORT_STS},
};

fn save(ctx: &SimpleContext, puid: &str) {
    ctx.tokens()
        .save_user_session(
            User {
                puid: puid.into(),
                username: "fixture@example.invalid".into(),
            },
            HashMap::from([(PASSPORT_STS.into(), Token::Compact("synthetic-sts".into()))]),
        )
        .unwrap();
}
fn context() -> SimpleContext {
    let manager = Arc::new(TokenManager::with_memory());
    manager
        .save_device_license(&Device {
            puid: "device".into(),
            hwid: "fixture".into(),
            device_id: "fixture".into(),
            splicense: "synthetic".into(),
            username: "synthetic".into(),
            password: "synthetic".into(),
        })
        .unwrap();
    let mut ctx = SimpleContext::new(
        LegacyToken {
            key_name: None,
            token: "unused".into(),
            binary_secret: None,
            tpm_key: None,
            lifetime: soap::Timestamp {
                id: None,
                created: "2000-01-01T00:00:00Z".into(),
                expires: "2099-01-01T00:00:00Z".into(),
            },
        },
        manager,
    );
    ctx.sessions = Arc::new(Broker::new(
        Policy::parse(
            r#"[{"package":"Fixture.Package_123","title":4660,"client":"fixture-client"}]"#,
        )
        .unwrap(),
    ));
    save(&ctx, "0123456789abcdef");
    ctx
}
fn request(operation: &str) -> Request {
    Request {
        version: 1,
        correlation: 123,
        operation: operation.into(),
        provider: PROVIDER.into(),
        package: "Fixture.Package_123".into(),
        title: 4660,
        client: "fixture-client".into(),
        intent: "silent".into(),
        ..Default::default()
    }
}
fn open(ctx: &SimpleContext) -> Request {
    let result = ctx.sessions.open(ctx, &request("open"), 1000).unwrap();
    Request {
        account: result.account.unwrap(),
        generation: result.generation.unwrap(),
        ..request("tickets")
    }
}
fn issued(now: i64) -> Issued {
    Issued {
        user: "synthetic-user-ticket".into(),
        device: "synthetic-device-ticket".into(),
        user_expiry: now + 900,
        device_expiry: now + 600,
    }
}
#[test]
fn session_broker_binding_rejects_each_context_field_and_unselected_account() {
    let ctx = context();
    let req = open(&ctx);
    for field in 0..6 {
        let mut bad = req.clone();
        match field {
            0 => bad.account.push('0'),
            1 => bad.generation ^= 1,
            2 => bad.package.push('x'),
            3 => bad.title += 1,
            4 => bad.client.push('x'),
            _ => bad.provider.push('x'),
        }
        assert!(ctx.sessions.validate(&ctx, &bad, 1001).is_err());
    }
    assert!(ctx.sessions.validate(&ctx, &req, 1001).is_ok());
}
#[test]
fn session_broker_switch_signout_identical_relogin_and_restart_reject_old_bindings() {
    for mode in 0..4 {
        let mut ctx = context();
        let req = open(&ctx);
        match mode {
            0 => save(&ctx, "fedcba9876543210"),
            1 => ctx.tokens().remove_persistent().unwrap(),
            2 => {
                ctx.tokens().remove_persistent().unwrap();
                save(&ctx, "0123456789abcdef");
            }
            _ => ctx.sessions = Arc::new(Broker::new(
                Policy::parse(
                    r#"[{"package":"Fixture.Package_123","title":4660,"client":"fixture-client"}]"#,
                )
                .unwrap(),
            )),
        }
        assert!(ctx.sessions.validate(&ctx, &req, 1001).is_err());
    }
}
#[test]
fn session_broker_player_selection_never_silently_retargets_store() {
    let ctx = context();
    let store = open(&ctx);
    ctx.tokens()
        .save_player_session(
            User {
                puid: "fedcba9876543210".into(),
                username: "player".into(),
            },
            HashMap::from([(PASSPORT_STS.into(), Token::Compact("player".into()))]),
        )
        .unwrap();
    assert_eq!(
        ctx.sessions.validate(&ctx, &store, 1001).err(),
        Some(Error::AccountChanged)
    );
    let player = open(&ctx);
    let store_id = ctx
        .tokens()
        .user_token_snapshot_role(xodus::tokens::AccountRole::License)
        .unwrap()
        .broker_account_id();
    let player_id = ctx
        .tokens()
        .user_token_snapshot()
        .unwrap()
        .broker_account_id();
    assert_ne!(store_id, player_id);
    ctx.tokens().remove_player().unwrap();
    assert_eq!(
        ctx.sessions.validate(&ctx, &player, 1001).err(),
        Some(Error::AccountChanged)
    );
}
#[test]
fn session_broker_device_replacement_and_invalidation_reject_late_tickets() {
    let ctx = context();
    let req = open(&ctx);
    let (_, revision) = ctx.sessions.begin_tickets(&ctx, &req, 1001).unwrap();
    let mut device = ctx.tokens().get_device_license().unwrap();
    device.device_id = "replacement".into();
    ctx.tokens().save_device_license(&device).unwrap();
    assert_eq!(
        ctx.sessions
            .finish_tickets(&ctx, &req, revision, issued(1001), 1002)
            .err(),
        Some(Error::AccountChanged)
    );
    let req = open(&ctx);
    let (_, revision) = ctx.sessions.begin_tickets(&ctx, &req, 1001).unwrap();
    ctx.sessions.entries.lock().unwrap().remove(&req.account);
    assert_eq!(
        ctx.sessions
            .finish_tickets(&ctx, &req, revision, issued(1001), 1002)
            .err(),
        Some(Error::AccountChanged)
    );
}
#[test]
fn session_broker_refresh_race_never_revives_old_tickets_and_expired_tickets_can_renew() {
    let ctx = context();
    let req = open(&ctx);
    let (_, early) = ctx.sessions.begin_tickets(&ctx, &req, 1001).unwrap();
    let (_, late) = ctx.sessions.begin_tickets(&ctx, &req, 1001).unwrap();
    assert_eq!(
        ctx.sessions
            .finish_tickets(&ctx, &req, early, issued(1001), 1002)
            .err(),
        Some(Error::AccountChanged)
    );
    let result = ctx
        .sessions
        .finish_tickets(&ctx, &req, late, issued(1001), 1002)
        .unwrap();
    assert_eq!(result.expires, Some(filetime(1601).unwrap()));
    let old = Request {
        ticket_generation: late,
        ..req.clone()
    };
    assert!(ctx.sessions.validate(&ctx, &old, 1003).is_ok());
    assert_eq!(
        ctx.sessions.validate(&ctx, &old, 1601).err(),
        Some(Error::Expired)
    );
    let (_, renewed) = ctx.sessions.begin_tickets(&ctx, &old, 1601).unwrap();
    assert_eq!(
        ctx.sessions.validate(&ctx, &old, 1003).err(),
        Some(Error::AccountChanged)
    );
    assert!(
        ctx.sessions
            .finish_tickets(&ctx, &old, renewed, issued(1601), 1602)
            .is_ok()
    );
    assert_eq!(
        ctx.sessions.validate(&ctx, &req, 4600).err(),
        Some(Error::Expired)
    );
}
#[test]
fn session_broker_failed_refresh_does_not_keep_previous_ticket_valid() {
    let ctx = context();
    let req = open(&ctx);
    let (_, revision) = ctx.sessions.begin_tickets(&ctx, &req, 1001).unwrap();
    ctx.sessions
        .finish_tickets(&ctx, &req, revision, issued(1001), 1002)
        .unwrap();
    let old = Request {
        ticket_generation: revision,
        ..req.clone()
    };
    let (_, next) = ctx.sessions.begin_tickets(&ctx, &old, 1003).unwrap();
    let mut malformed = issued(1003);
    malformed.user = "invalid\"ticket".into();
    assert_eq!(
        ctx.sessions
            .finish_tickets(&ctx, &old, next, malformed, 1004)
            .err(),
        Some(Error::ProviderFailure)
    );
    let mut expired = issued(1003);
    expired.device_expiry = 1003;
    assert_eq!(
        ctx.sessions
            .finish_tickets(&ctx, &old, next, expired, 1004)
            .err(),
        Some(Error::Expired)
    );
    assert_eq!(
        ctx.sessions.validate(&ctx, &old, 1004).err(),
        Some(Error::AccountChanged)
    );
    let new = Request {
        ticket_generation: next,
        ..req
    };
    assert_eq!(
        ctx.sessions.validate(&ctx, &new, 1004).err(),
        Some(Error::Expired)
    );
}
#[test]
fn session_broker_identity_has_explicit_provenance_and_case_canonicalization() {
    let ctx = context();
    let first = ctx
        .tokens()
        .user_token_snapshot()
        .unwrap()
        .broker_account_id()
        .unwrap();
    save(&ctx, "0123456789ABCDEF");
    assert_eq!(
        ctx.tokens()
            .user_token_snapshot()
            .unwrap()
            .broker_account_id(),
        Some(first.clone())
    );
    assert!(first.starts_with("nexus-msa:"));
    assert!(!first.contains("0123456789abcdef"));
    save(&ctx, "0000000000000000");
    assert_eq!(
        ctx.sessions.open(&ctx, &request("open"), 1000).err(),
        Some(Error::MetadataUnavailable)
    );
}
struct Fake {
    calls: AtomicUsize,
    error: Option<Error>,
    switch: bool,
}
impl Fake {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            error: None,
            switch: false,
        }
    }
}
impl Issuer for Fake {
    async fn issue(
        &self,
        ctx: &SimpleContext,
        _: &Request,
        _: &mut UserTokenSnapshot,
    ) -> Result<Issued, Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.switch {
            save(ctx, "fedcba9876543210");
        }
        if let Some(e) = self.error {
            return Err(e);
        }
        Ok(issued(chrono::Utc::now().timestamp()))
    }
}
async fn wire(ctx: &SimpleContext, req: &Request, fake: &impl Issuer) -> Response {
    quick_xml::de::from_reader(
        handle_with(ctx, quick_xml::se::to_string(req).unwrap().as_bytes(), fake)
            .await
            .as_slice(),
    )
    .unwrap()
}
#[tokio::test]
async fn session_broker_wire_discovery_errors_intents_and_no_default_policy() {
    let ctx = context();
    let fake = Fake::new();
    let cap = wire(&ctx, &request("capabilities"), &fake).await;
    assert_eq!(cap.correlation, 123);
    assert!(cap.capabilities.unwrap().contains("ticket-generation-v1"));
    for (mut req, error) in [
        (request("unknown"), Error::UnsupportedCapability),
        (
            Request {
                version: 99,
                ..request("open")
            },
            Error::UnsupportedVersion,
        ),
        (
            Request {
                intent: "interactive".into(),
                ..request("open")
            },
            Error::InteractionRequired,
        ),
        (
            Request {
                intent: "switch".into(),
                ..request("open")
            },
            Error::InteractionRequired,
        ),
    ] {
        let response = wire(&ctx, &req, &fake).await;
        assert_eq!(response.error, Some(error));
        assert!(response.user.is_none());
        req.account.clear();
    }
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
    let mut ctx = ctx;
    ctx.sessions = Arc::new(Broker::new(Policy::default()));
    assert_eq!(
        wire(&ctx, &request("open"), &fake).await.error,
        Some(Error::ContextDenied)
    );
}
#[tokio::test]
async fn session_broker_wire_ticket_validation_and_errors_never_expose_payloads() {
    let ctx = context();
    let fake = Fake::new();
    let binding = wire(&ctx, &request("open"), &fake).await;
    let req = Request {
        account: binding.account.unwrap(),
        generation: binding.generation.unwrap(),
        ..request("tickets")
    };
    let tickets = wire(&ctx, &req, &fake).await;
    assert_eq!(tickets.status, "ok");
    assert_eq!(tickets.user.as_deref(), Some("synthetic-user-ticket"));
    assert_eq!(
        tickets.identity_source.as_deref(),
        Some("authenticated-msa-derived-v1")
    );
    let check = Request {
        operation: "validate".into(),
        ticket_generation: tickets.ticket_generation.unwrap(),
        ..req.clone()
    };
    assert_eq!(wire(&ctx, &check, &fake).await.status, "ok");
    for error in [
        Error::TransportFailure,
        Error::ProviderFailure,
        Error::Cancelled,
        Error::InteractionRequired,
    ] {
        let fake = Fake {
            error: Some(error),
            ..Fake::new()
        };
        let response = wire(&ctx, &req, &fake).await;
        assert_eq!(response.error, Some(error));
        assert!(response.user.is_none());
        assert!(response.account_id.is_none());
    }
    let switch = Fake {
        switch: true,
        ..Fake::new()
    };
    assert_eq!(
        wire(&ctx, &req, &switch).await.error,
        Some(Error::AccountChanged)
    );
}
#[tokio::test]
async fn session_broker_protocol_rejects_malformed_duplicate_unknown_and_oversized_input() {
    let ctx = context();
    let fake = Fake::new();
    for bytes in [b"<Wrong/>".to_vec(), vec![b'x'; 8193],
        b"<!DOCTYPE SessionBrokerRequest><SessionBrokerRequest/>".to_vec(),
        b"<SessionBrokerRequest><Version>1</Version><Version>1</Version></SessionBrokerRequest>".to_vec(),
        b"<SessionBrokerRequest><Version>1</Version><Unknown>secret</Unknown></SessionBrokerRequest>".to_vec(),
        b"<SessionBrokerRequest></SessionBrokerRequest><SessionBrokerRequest/>".to_vec()] {
        let response: Response = quick_xml::de::from_reader(handle_with(&ctx, &bytes, &fake).await.as_slice()).unwrap();
        assert_eq!(response.error, Some(Error::InvalidRequest));
    }
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
}
#[test]
fn session_broker_policy_rejects_injected_client_and_unknown_fields() {
    assert!(Policy::parse(r#"[{"package":"p","title":1,"client":"a&scope=other"}]"#).is_err());
    assert!(Policy::parse(r#"[{"package":"p","title":1,"client":"c","xuid":"guessed"}]"#).is_err());
}

struct Held;
impl Issuer for Held {
    async fn issue(
        &self,
        _: &SimpleContext,
        _: &Request,
        _: &mut UserTokenSnapshot,
    ) -> Result<Issued, Error> {
        std::future::pending().await
    }
}
#[tokio::test]
async fn session_broker_cancelled_refresh_future_cannot_leave_old_tickets_valid() {
    let ctx = context();
    let fake = Fake::new();
    let binding = wire(&ctx, &request("open"), &fake).await;
    let req = Request {
        account: binding.account.unwrap(),
        generation: binding.generation.unwrap(),
        ..request("tickets")
    };
    let tickets = wire(&ctx, &req, &fake).await;
    let old = Request {
        ticket_generation: tickets.ticket_generation.unwrap(),
        ..req.clone()
    };
    let bytes = quick_xml::se::to_string(&old).unwrap();
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(10),
            handle_with(&ctx, bytes.as_bytes(), &Held)
        )
        .await
        .is_err()
    );
    assert_eq!(
        ctx.sessions
            .validate(&ctx, &old, chrono::Utc::now().timestamp())
            .err(),
        Some(Error::AccountChanged)
    );
}
#[test]
fn session_broker_real_response_lifetimes_and_refresh_destinations_fail_closed() {
    let value = |created: &str, expires: &str| soap::Timestamp {
        id: None,
        created: created.into(),
        expires: expires.into(),
    };
    assert_eq!(
        lifetime(
            &value("2026-11-15T00:00:00Z", "2026-11-15T02:00:00+01:00"),
            1794700800
        ),
        Ok(1794704400)
    );
    assert_eq!(
        lifetime(&value("bad", "2099-01-01T00:00:00Z"), 1000),
        Err(Error::ProviderFailure)
    );
    assert_eq!(
        lifetime(&value("2099-01-01T00:00:00Z", "2099-01-02T00:00:00Z"), 1000),
        Err(Error::ProviderFailure)
    );
    assert_eq!(
        lifetime(
            &value("2000-01-02T00:00:00Z", "2000-01-01T00:00:00Z"),
            1794700800
        ),
        Err(Error::ProviderFailure)
    );
    assert_eq!(
        lifetime(
            &value("2000-01-01T00:00:00Z", "2000-01-02T00:00:00Z"),
            1794700800
        ),
        Err(Error::Expired)
    );
    assert!(matches!(
        select_user(ExchangeUserTokenOutcome::Fault(None), 1000),
        Err(Error::InteractionRequired)
    ));
}
#[tokio::test]
async fn session_broker_xml_framing_and_invalidation_use_dedicated_message_pair() {
    let mut ctx = context();
    let bytes = quick_xml::se::to_string(&request("open"))
        .unwrap()
        .into_bytes();
    let response = crate::connection::xml::parse_message(
        &mut ctx,
        xodus::proto::xodus::XodusMessageType::SessionBrokerRequest,
        bytes,
    )
    .await
    .unwrap();
    let binding: Response = quick_xml::de::from_reader(response.as_slice()).unwrap();
    let req = Request {
        account: binding.account.unwrap(),
        generation: binding.generation.unwrap(),
        ..request("invalidate")
    };
    assert_eq!(wire(&ctx, &req, &Fake::new()).await.status, "ok");
    assert_eq!(
        wire(
            &ctx,
            &Request {
                operation: "validate".into(),
                ..req
            },
            &Fake::new()
        )
        .await
        .error,
        Some(Error::AccountChanged)
    );
}

#[test]
fn session_broker_ticket_deadline_does_not_extend_with_wall_clock_rollback() {
    let ctx = context();
    let req = open(&ctx);
    let (_, revision) = ctx.sessions.begin_tickets(&ctx, &req, 1001).unwrap();
    ctx.sessions
        .finish_tickets(&ctx, &req, revision, issued(1001), 1002)
        .unwrap();
    ctx.sessions
        .entries
        .lock()
        .unwrap()
        .get_mut(&req.account)
        .unwrap()
        .ticket_deadline = Some(std::time::Instant::now());
    let check = Request {
        ticket_generation: revision,
        ..req
    };
    assert_eq!(
        ctx.sessions.validate(&ctx, &check, 1000).err(),
        Some(Error::Expired)
    );
}
#[test]
fn session_broker_user_response_rejects_foreign_refresh_destination_and_ambiguous_tickets() {
    fn token(kind: &str) -> soap::RequestSecurityTokenResponse {
        let mut r: soap::RequestSecurityTokenResponse = serde_json::from_value(serde_json::json!({
            "TokenType":kind, "AppliesTo":{"EndpointReference":{"Address":"http://Passport.NET/tb"}},
            "Lifetime":{"Created":"2026-11-15T00:00:00Z", "Expires":"2026-11-15T01:00:00Z"},
            "RequestedSecurityToken":{"BinarySecurityToken":{"@Id":"fixture","$value":"synthetic"}}
        })).unwrap();
        if kind == "urn:passport:legacy" {
            r.requested_security_token.binary_security_token = None;
            r.requested_security_token.encrypted_data =
                Some(soap::EncryptedData::devicesoftware("synthetic".into()));
        }
        r
    }
    let outcome = |tokens| {
        ExchangeUserTokenOutcome::Issued(soap::BodyContent::RequestSecurityTokenResponseCollection(
            soap::RequestSecurityTokenResponseCollection {
                security_tokens: tokens,
            },
        ))
    };
    let now = 1794700800;
    let mut foreign = token("urn:passport:legacy");
    foreign
        .requested_security_token
        .encrypted_data
        .as_mut()
        .unwrap()
        .key_info
        .key_name = Some("foreign-address".into());
    assert!(matches!(
        select_user(outcome(vec![token("urn:passport:compact"), foreign]), now),
        Err(Error::ProviderFailure)
    ));
    assert!(matches!(
        select_user(
            outcome(vec![
                token("urn:passport:compact"),
                token("urn:passport:compact")
            ]),
            now
        ),
        Err(Error::ProviderFailure)
    ));
    let valid = select_user(
        outcome(vec![
            token("urn:passport:legacy"),
            token("urn:passport:compact"),
        ]),
        now,
    )
    .unwrap();
    assert_eq!(valid.refreshed.unwrap().0, PASSPORT_STS);
}

#[test]
fn session_broker_user_only_requires_exact_ticket_audience_and_role() {
    fn token(address: &str, kind: &str) -> soap::RequestSecurityTokenResponse {
        let mut response: soap::RequestSecurityTokenResponse = serde_json::from_value(serde_json::json!({
            "TokenType": kind,
            "AppliesTo": {"EndpointReference": {"Address": address}},
            "Lifetime": {"Created": "2026-11-15T00:00:00Z", "Expires": "2026-11-15T01:00:00Z"},
            "RequestedSecurityToken": {"BinarySecurityToken": {"@Id": "fixture", "$value": "synthetic"}}
        })).unwrap();
        if kind == "urn:passport:legacy" {
            response.requested_security_token.binary_security_token = None;
            response.requested_security_token.encrypted_data =
                Some(soap::EncryptedData::devicesoftware("synthetic".into()));
        }
        response
    }
    let outcome = |tokens| ExchangeUserTokenOutcome::Issued(
        soap::BodyContent::RequestSecurityTokenResponseCollection(
            soap::RequestSecurityTokenResponseCollection { security_tokens: tokens }
        )
    );
    let user = || token("user.auth.xboxlive.com", "urn:passport:compact");
    let parent = || token(PASSPORT_STS, "urn:passport:legacy");
    for tokens in [
        vec![],
        vec![token(PASSPORT_STS, "urn:passport:compact")],
        vec![parent()],
        vec![user(), token(PASSPORT_STS, "urn:passport:compact")],
        vec![token("user.auth.xboxlive.com", "urn:passport:legacy"), token(PASSPORT_STS, "urn:passport:compact")],
        vec![token("foreign.example", "urn:passport:compact")],
        vec![user(), user()],
        vec![user(), parent(), parent()],
    ] {
        assert!(matches!(validate_user_only_audience(&outcome(tokens)), Err(Error::ProviderFailure)));
    }
    let wrong_single = ExchangeUserTokenOutcome::Issued(
        soap::BodyContent::RequestSecurityTokenResponse(Box::new(token(PASSPORT_STS, "urn:passport:compact")))
    );
    assert!(matches!(validate_user_only_audience(&wrong_single), Err(Error::ProviderFailure)));
    let now = 1794700800;
    for tokens in [vec![user()], vec![user(), parent()], vec![parent(), user()],
        vec![token("user.auth.xboxlive.com", "urn:passport:delegationcompact")]] {
        let response = outcome(tokens);
        validate_user_only_audience(&response).unwrap();
        let selected = select_user(response, now).unwrap();
        assert!(selected.token == "synthetic" || selected.token == "d=synthetic");
        assert!(selected.refreshed.is_none_or(|(address, _)| address == PASSPORT_STS));
    }
    let correct_single = ExchangeUserTokenOutcome::Issued(
        soap::BodyContent::RequestSecurityTokenResponse(Box::new(user()))
    );
    validate_user_only_audience(&correct_single).unwrap();
    assert_eq!(select_user(correct_single, now).unwrap().token, "synthetic");
}

struct LargeReply;
impl Issuer for LargeReply {
    async fn issue(
        &self,
        _: &SimpleContext,
        _: &Request,
        _: &mut UserTokenSnapshot,
    ) -> Result<Issued, Error> {
        let mut value = issued(chrono::Utc::now().timestamp());
        value.user = "&".repeat(20000);
        value.device = "&".repeat(20000);
        Ok(value)
    }
}
#[tokio::test]
async fn session_broker_xml_expansion_never_wraps_frame_or_returns_partial_credentials() {
    let ctx = context();
    let binding = wire(&ctx, &request("open"), &Fake::new()).await;
    let req = Request {
        account: binding.account.unwrap(),
        generation: binding.generation.unwrap(),
        ..request("tickets")
    };
    let bytes = handle_with(
        &ctx,
        quick_xml::se::to_string(&req).unwrap().as_bytes(),
        &LargeReply,
    )
    .await;
    assert!(bytes.len() < u16::MAX as usize);
    let reply: Response = quick_xml::de::from_reader(bytes.as_slice()).unwrap();
    assert_eq!(reply.error, Some(Error::ProviderFailure));
    assert!(reply.user.is_none() && reply.device.is_none() && reply.account_id.is_none());
}

#[test]
fn session_broker_resolves_only_unambiguous_host_authorized_clients() {
    let broker = Broker::new(Policy::parse(r#"[
        {"package":"Fixture.Package_123","title":4660,"client":"fixture-client"},
        {"package":"Fixture.Package_123","title":4660,"client":"fixture-client"},
        {"package":"Other.Package_123","title":4660,"client":"other-client"}
    ]"#).unwrap());
    let mut req = request("resolve-client");
    req.client.clear();
    assert_eq!(broker.resolve_client(&req).unwrap().client.as_deref(), Some("fixture-client"));
    req.package = "Unknown.Package_123".into();
    assert!(matches!(broker.resolve_client(&req), Err(Error::ContextDenied)));
    req.package = "Fixture.Package_123".into();
    req.title += 1;
    assert!(matches!(broker.resolve_client(&req), Err(Error::ContextDenied)));
    req.title -= 1;
    req.provider.push('x');
    assert!(matches!(broker.resolve_client(&req), Err(Error::UnsupportedCapability)));
    req.provider = PROVIDER.into();
    req.client = "caller-selected".into();
    assert!(matches!(broker.resolve_client(&req), Err(Error::InvalidRequest)));
    req.client.clear();
    req.account = "unexpected".into();
    assert!(matches!(broker.resolve_client(&req), Err(Error::InvalidRequest)));

    let ambiguous = Broker::new(Policy::parse(r#"[
        {"package":"Fixture.Package_123","title":4660,"client":"first"},
        {"package":"Fixture.Package_123","title":4660,"client":"second"}
    ]"#).unwrap());
    req.account.clear();
    assert!(matches!(ambiguous.resolve_client(&req), Err(Error::ContextDenied)));
}

#[tokio::test]
async fn session_broker_client_resolution_is_an_explicit_wire_capability() {
    let ctx = context();
    let mut req = request("resolve-client");
    req.client.clear();
    let encoded = quick_xml::se::to_string(&req).unwrap();
    let response = handle_with(&ctx, encoded.as_bytes(), &Network).await;
    let parsed: Response = quick_xml::de::from_reader(response.as_slice()).unwrap();
    assert_eq!(parsed.status, "ok");
    assert_eq!(parsed.correlation, req.correlation);
    assert_eq!(parsed.client.as_deref(), Some("fixture-client"));
    assert!(parsed.account.is_none() && parsed.user.is_none() && parsed.device.is_none());
    let capabilities = handle_with(&ctx, quick_xml::se::to_string(&request("capabilities")).unwrap().as_bytes(), &Network).await;
    let parsed: Response = quick_xml::de::from_reader(capabilities.as_slice()).unwrap();
    assert!(parsed.capabilities.unwrap().split_whitespace().any(|cap| cap == "resolve-client-v1"));
}

#[test]
fn session_broker_user_only_policy_is_explicit_and_has_no_title_client() {
    assert!(Policy::parse(r#"[{"package":"Fixture.Package_123","title":4660}]"#).is_err());
    assert!(Policy::parse(r#"[{"package":"Fixture.Package_123","title":4660,"credential_mode":"user-only"}]"#).is_ok());
    assert!(Policy::parse(r#"[{"package":"Fixture.Package_123","title":4660,"client":"foreign","credential_mode":"user-only"}]"#).is_err());
    let mut req = request("tickets");
    req.client.clear(); req.credential_mode = CredentialMode::UserOnly;
    let (host, scopes) = ticket_plan(&req);
    assert!(!host.is_empty());
    assert_eq!(scopes[0].0, "user.auth.xboxlive.com");
    assert!(scopes.iter().all(|(scope, _)| !scope.contains("clientid") && !scope.contains("xboxlive.signin")));
}

#[tokio::test]
async fn session_broker_user_only_binding_cannot_be_upgraded_or_retargeted() {
    let mut ctx = context();
    ctx.sessions = Arc::new(Broker::new(Policy::parse(r#"[
        {"package":"Fixture.Package_123","title":4660,"client":"fixture-client"},
        {"package":"Fixture.Package_123","title":4660,"credential_mode":"user-only"}
    ]"#).unwrap()));
    let fake = Fake::new();
    let mut resolution = request("resolve-client"); resolution.client.clear();
    let resolved = wire(&ctx, &resolution, &fake).await;
    assert_eq!(resolved.client.as_deref(), Some("fixture-client"));
    let mut user = request("open"); user.client.clear(); user.credential_mode = CredentialMode::UserOnly;
    let cap = wire(&ctx, &request("capabilities"), &fake).await;
    assert!(cap.capabilities.unwrap().contains("user-only-rps-v1"));
    for (source, target) in [(user.clone(), request("tickets")), (request("open"), user.clone())] {
        let binding = wire(&ctx, &source, &fake).await;
        assert_eq!(binding.status, "ok");
        assert_eq!(binding.credential_mode.is_some(), source.credential_mode == CredentialMode::UserOnly);
        let invalid = Request { operation:"tickets".into(), account:binding.account.clone().unwrap(),
            generation:binding.generation.unwrap(), ..target };
        assert_eq!(wire(&ctx, &invalid, &fake).await.error, Some(Error::AccountChanged));
        let valid = Request { operation:"tickets".into(), account:binding.account.unwrap(),
            generation:binding.generation.unwrap(), ..source };
        let tickets = wire(&ctx, &valid, &fake).await;
        assert_eq!(tickets.status, "ok");
        assert_eq!(tickets.credential_mode.is_some(), valid.credential_mode == CredentialMode::UserOnly);
    }
    assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
    let mut unapproved = user; unapproved.package = "Other.Package_123".into();
    assert_eq!(wire(&ctx, &unapproved, &fake).await.error, Some(Error::ContextDenied));
}
