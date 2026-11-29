use super::*;
use xodus::tokens::{AccountRole, PASSPORT_STS};
use xodus_portable_provider::{ProviderSelection, compose::{Composition, compose, profile_root}};

// Local typed fixtures exercise finalization only, not Microsoft authorization.
fn response(legacy: bool, address: &str) -> soap::RequestSecurityTokenResponse {
    soap::RequestSecurityTokenResponse {
        token_type: if legacy { "urn:passport:legacy" } else { "urn:passport:compact" }.into(),
        applies_to: soap::AppliesTo { endpoint_reference: soap::EndpointReference { address: address.into() } },
        lifetime: soap::Timestamp { id: None, created: "2000-01-01T00:00:00Z".into(), expires: "2099-01-01T00:00:00Z".into() },
        requested_security_token: soap::RequestedSecurityToken {
            encrypted_data: legacy.then(|| soap::EncryptedData::devicesoftware("local-fixture".into())),
            binary_security_token: (!legacy).then(|| soap::BinarySecurityTokenRes { id: "fixture".into(), value: "fixture-compact".into(), value_type: None }),
        },
        requested_proof_token: None,
    }
}

fn single(r: soap::RequestSecurityTokenResponse) -> soap::BodyContent {
    soap::BodyContent::RequestSecurityTokenResponse(Box::new(r))
}

#[test]
fn incomplete_store_result_leaves_encrypted_profile_available_for_retry() {
    let dir = tempfile::tempdir().unwrap();
    let selection = ProviderSelection::parse(Some("portable"), Some("signin-test")).unwrap().unwrap();
    let root = profile_root(dir.path(), "signin-test").unwrap();
    let open = || match compose(&selection, root.clone()).unwrap() {
        Composition::Portable { tokens, .. } => tokens,
        _ => panic!("expected the portable provider"),
    };
    let manager = open();
    manager.save_device_token(PASSPORT_STS.into(), secrets::Token::try_from(response(true, "device-fixture")).unwrap()).unwrap();
    let (attempt, _) = manager.begin_role_login(AccountRole::License).unwrap();
    let commit = |issued| manager.complete_role_login(&attempt, secrets::User { puid: "fixture-id".into(), username: "fixture-user".into() }, issued);
    let incomplete = login_credentials(single(response(false, USER_AUTH_SCOPE)), false);
    if let Ok(issued) = incomplete { commit(issued).unwrap(); }
    assert!(open().account_users().unwrap().0.is_none(), "A player-only response occupied the fresh Store slot");
    let issued = login_credentials(single(response(true, "http://Passport.NET/tb")), false).unwrap();
    commit(issued).unwrap();
    drop(manager);
    let reopened = open();
    assert!(matches!(reopened.user_token_snapshot_role(AccountRole::License).unwrap().token(), secrets::Token::Legacy(_)));
}

#[test]
fn store_login_rejects_unusable_or_ambiguous_session_credentials() {
    assert!(login_credentials(single(response(false, PASSPORT_STS)), false).is_err());
    let mut expired = response(true, "http://Passport.NET/tb");
    expired.lifetime.expires = "2001-01-01T00:00:00Z".into();
    assert!(login_credentials(single(expired), false).is_err());
    let session = response(true, "http://Passport.NET/tb");
    let collection = |security_tokens| soap::BodyContent::RequestSecurityTokenResponseCollection(soap::RequestSecurityTokenResponseCollection { security_tokens });
    assert!(login_credentials(collection(vec![session.clone(), session.clone()]), false).is_err());
    let issued = login_credentials(collection(vec![response(false, USER_AUTH_SCOPE), session]), false).unwrap();
    assert!(issued.contains_key(USER_AUTH_SCOPE) && issued.contains_key(PASSPORT_STS));
    // The distinct advanced player-only path keeps its previous contract.
    assert!(login_credentials(single(response(false, USER_AUTH_SCOPE)), true).is_ok());
}
