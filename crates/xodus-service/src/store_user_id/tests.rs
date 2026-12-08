use super::*;
use std::{collections::HashMap, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixStream},
};
use tokio_util::sync::CancellationToken;
use xodus::{
    models::{
        secrets::{LegacyToken, User},
        soap,
    },
    tokens::{AccountRole, TokenManager},
};

const VALID: &str = "<?xml version=\"1.0\"?><StoreUserStoreIdRequest><KeyType>Collections</KeyType><ServiceTicket>synthetic-ticket</ServiceTicket></StoreUserStoreIdRequest>";

fn legacy() -> LegacyToken {
    LegacyToken {
        key_name: None,
        token: "synthetic-unused".into(),
        binary_secret: None,
        tpm_key: None,
        lifetime: soap::Timestamp {
            id: None,
            created: "2026-01-01T00:00:00Z".into(),
            expires: "2099-01-01T00:00:00Z".into(),
        },
    }
}

fn empty_context() -> SimpleContext {
    SimpleContext::new(legacy(), Arc::new(TokenManager::with_memory()))
}

fn identity(name: &str) -> User {
    User {
        puid: name.into(),
        username: name.into(),
    }
}

fn tickets() -> HashMap<String, Token> {
    HashMap::from([(xodus::tokens::PASSPORT_STS.into(), Token::Legacy(legacy()))])
}

#[test]
fn service_keeps_store_binding_across_player_changes_but_refuses_a_store_switch() {
    let tokens = Arc::new(TokenManager::with_memory());
    let signed_out = SimpleContext::new(legacy(), tokens.clone());
    tokens
        .save_user_session(identity("store-a"), tickets())
        .unwrap();
    tokens
        .save_player_session(identity("player-a"), tickets())
        .unwrap();
    let context = SimpleContext::new(legacy(), tokens.clone());
    assert!(signed_out.store_user_id_snapshot().is_none());
    let mut snapshot = context.store_user_id_snapshot().unwrap();
    assert_eq!(snapshot.user().unwrap().username, "store-a");
    tokens
        .save_player_session(identity("player-b"), tickets())
        .unwrap();
    assert_eq!(
        context
            .store_user_id_snapshot()
            .unwrap()
            .user()
            .unwrap()
            .username,
        "store-a"
    );
    tokens
        .accept_user_token_refresh(
            &mut snapshot,
            Some((xodus::tokens::PASSPORT_STS.into(), Token::Legacy(legacy()))),
        )
        .unwrap();
    assert!(context.store_user_id_snapshot().is_some());
    tokens
        .save_user_session(identity("store-b"), tickets())
        .unwrap();
    assert!(context.store_user_id_snapshot().is_none());
    assert!(tokens.validate_user_token_snapshot(&snapshot).is_err());
    tokens
        .save_user_session(identity("store-a"), tickets())
        .unwrap();
    assert!(
        context.store_user_id_snapshot().is_none(),
        "reselecting A revived a stale epoch"
    );
}

#[test]
fn strict_request_envelope() {
    let parsed = parse_request(VALID.as_bytes()).unwrap();
    assert_eq!(parsed.service_ticket, "synthetic-ticket");
    assert!(parsed.publisher_user_id.is_empty());
    let plus = VALID.replace(
        "</StoreUserStoreIdRequest>",
        "<PublisherUserId>p&amp;q</PublisherUserId></StoreUserStoreIdRequest>",
    );
    assert_eq!(
        parse_request(plus.as_bytes()).unwrap().publisher_user_id,
        "p&q"
    );
    for rejected in [
        VALID.replace("StoreUserStoreIdRequest", "Wrong"),
        VALID.replace("<KeyType>", "<!DOCTYPE test><KeyType>"),
        VALID.replace("<KeyType>", "<KeyType x=\"x\">"),
        VALID.replace("Collections", "Collections<KeyType>Purchase</KeyType>"),
        VALID.replace(
            "Collections</KeyType>",
            "Collections</KeyType><KeyType>Purchase</KeyType>",
        ),
        VALID.replace("Collections", "Unexpected"),
        VALID.replace("synthetic-ticket", ""),
        VALID.replace("synthetic-ticket", "one\ntwo"),
        VALID.replace("synthetic-ticket", "one&#10;two"),
        VALID.replace("synthetic-ticket", &"x".repeat(MAX_TICKET + 1)),
        format!("{VALID}<Other/>"),
    ] {
        assert!(parse_request(rejected.as_bytes()).is_none());
    }
}

#[test]
fn compact_signed_key_and_bridge_size() {
    let key = decode_key(br#"{"key":"header.payload.signature"}"#).unwrap();
    assert_eq!(key, "header.payload.signature");
    for body in [
        "{}",
        r#"{"key":"a..b"}"#,
        r#"{"key":"a.b.c.d.e"}"#,
        r#"{"key":"a.b.<>"}"#,
        r#"{"key":"a.b.c="}"#,
    ] {
        assert_eq!(decode_key(body.as_bytes()), Err(FAIL));
    }
    let fail = String::from_utf8(encode_reply(Ok("&".repeat(15_000)))).unwrap();
    assert!(fail.contains(&format!("<Hresult>{FAIL}</Hresult>")));
    assert!(!fail.contains("&amp;"));
}

#[tokio::test]
async fn wire_7_replies_8_and_never_uses_player_without_store() {
    let context = empty_context();
    context
        .tokens()
        .save_player_session(identity("player-only"), tickets())
        .unwrap();
    assert!(
        context
            .tokens()
            .user_token_snapshot_role(AccountRole::Xbox)
            .is_ok()
    );
    assert!(
        context
            .tokens()
            .user_token_snapshot_role(AccountRole::License)
            .is_err()
    );
    let (mut client, server) = UnixStream::pair().unwrap();
    let token = CancellationToken::new();
    let task = tokio::spawn(crate::connection::router::route(
        server,
        token.clone(),
        context,
    ));
    for (body, expected) in [("<Wrong/>", INVALID), (VALID, DENIED)] {
        let frame =
            crate::connection::encode_message(crate::XML_MAGIC, 7, body.as_bytes().to_vec());
        client.write_all(&frame).await.unwrap();
        let mut header = [0; 8];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut header))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&header[..4], &crate::XML_MAGIC.to_le_bytes());
        assert_eq!(&header[4..6], &8u16.to_le_bytes());
        let mut body = vec![0; u16::from_le_bytes(header[6..8].try_into().unwrap()) as usize];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut body))
            .await
            .unwrap()
            .unwrap();
        let body = String::from_utf8(body).unwrap();
        assert!(body.starts_with("<StoreUserStoreIdResponse>"));
        assert!(body.contains(&format!("<Hresult>{expected}</Hresult>")));
        assert!(!body.contains("synthetic-ticket") && !body.contains("player-only"));
    }
    token.cancel();
    task.await.unwrap();
}

async fn exchange(reply: &'static [u8]) -> (Result<String, u32>, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(socket.read_u8().await.unwrap());
            assert!(headers.len() < 4096);
        }
        let mut request = String::from_utf8(headers).unwrap();
        let len = request
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap();
        assert!(len < 4096);
        let mut body = vec![0; len];
        socket.read_exact(&mut body).await.unwrap();
        request.push_str(std::str::from_utf8(&body).unwrap());
        socket.write_all(reply).await.unwrap();
        request
    });
    let client = client_builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let request = parse_request(VALID.as_bytes()).unwrap();
    let result = request_key(
        &client,
        &format!("http://{addr}/keys"),
        "XBL3.0 x=fixture;synthetic",
        &request,
        Instant::now() + Duration::from_secs(3),
    )
    .await;
    (
        result,
        tokio::time::timeout(Duration::from_secs(2), received)
            .await
            .unwrap()
            .unwrap(),
    )
}

#[tokio::test]
async fn fixed_provider_request_forwards_the_ticket_and_refuses_redirects() {
    let (result, request) = exchange(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 34\r\nConnection: close\r\n\r\n{\"key\":\"header.payload.signature\"}").await;
    assert_eq!(result, Ok("header.payload.signature".into()));
    assert!(request.contains("authorization: XBL3.0 x=fixture;synthetic"));
    assert!(request.ends_with(r#"{"serviceTicket":"synthetic-ticket"}"#));
    assert_eq!(exchange(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /wrong\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.0, Err(FAIL));
    assert_eq!(
        exchange(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .0,
        Err(DENIED)
    );
    assert_eq!(
        exchange(b"HTTP/1.1 200 OK\r\nContent-Length: 65537\r\nConnection: close\r\n\r\n")
            .await
            .0,
        Err(FAIL)
    );
}

#[tokio::test]
#[ignore = "requires the paired SDK probe and an isolated Wine prefix"]
async fn paired_sdk_observes_missing_store_account() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_port = listener.local_addr().unwrap().port().to_string();
    let bridge_key = "a".repeat(64);
    let mut wine =
        tokio::process::Command::new(std::env::var_os("NEXUS_TEST_STORE_ID_WINE").unwrap());
    let mut child = wine
        .arg(std::env::var_os("NEXUS_TEST_STORE_ID_PROBE").unwrap())
        .arg("80070005")
        .env_remove("XODUS_SOCKET")
        .env("XODUS_BRIDGE_PORT", bridge_port)
        .env("XODUS_BRIDGE_KEY", &bridge_key)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let scratch = empty_context();
    let (mut tcp, _) = tokio::time::timeout(Duration::from_secs(30), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut supplied = [0; 64];
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut supplied))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(supplied.as_slice(), bridge_key.as_bytes());
    // Match the native launcher's loopback preamble and deliver the remaining
    // stream to the actual backend router, not a simulated type-8 reply.
    let (mut relay, socket) = UnixStream::pair().unwrap();
    let relay =
        tokio::spawn(async move { tokio::io::copy_bidirectional(&mut tcp, &mut relay).await });
    let stop = CancellationToken::new();
    let task = tokio::spawn(crate::connection::router::route(
        socket,
        stop.clone(),
        scratch,
    ));
    let status = tokio::time::timeout(Duration::from_secs(15), child.wait())
        .await
        .unwrap()
        .unwrap();
    stop.cancel();
    task.await.unwrap();
    let (request_bytes, response_bytes) = relay.await.unwrap().unwrap();
    assert!(request_bytes > 8 && response_bytes > 8);
    assert!(
        status.success(),
        "the Wine probe did not observe the backend's denial"
    );
}
