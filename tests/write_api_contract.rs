use serde_json::json;
use vaultwarden_cli::api::{ApiClient, ApiErrorDetail};
use wiremock::matchers::{body_json, body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const MALICIOUS_CIPHER_ID: &str = "../admin?x=1#frag";
const ENCODED_CIPHER_PATH: &str = "/api/ciphers/..%2Fadmin%3Fx=1%23frag";
const ENCODED_PARTIAL_PATH: &str = "/api/ciphers/..%2Fadmin%3Fx=1%23frag/partial";
const ENCODED_COLLECTIONS_PATH: &str = "/api/ciphers/..%2Fadmin%3Fx=1%23frag/collections_v2";

fn cipher_response_json() -> serde_json::Value {
    json!({
        "id": "cipher-1",
        "type": 1,
        "name": "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "organizationId": null,
        "collectionIds": []
    })
}

fn token_response_json() -> serde_json::Value {
    json!({
        "access_token": "target-token",
        "expires_in": 3600,
        "token_type": "Bearer"
    })
}

fn access_token_with_sub(sub: &str) -> String {
    use base64::Engine as _;

    let header =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&json!({ "sub": sub })).expect("claims JSON"));
    format!("{header}.{payload}.signature")
}

async fn mount_admin_guard(server: &MockServer) {
    Mock::given(path("/api/admin"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(server)
        .await;
}

#[tokio::test]
async fn create_cipher_uses_expected_route_and_auth() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .and(header("authorization", "Bearer test-token"))
        .and(body_partial_json(json!({
            "type": 1,
            "name": "enc-name"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(cipher_response_json()))
        .mount(&server)
        .await;

    let api = ApiClient::new(&server.uri()).expect("client");
    let cipher = api
        .create_cipher(
            "test-token",
            &json!({
                "type": 1,
                "name": "enc-name",
                "login": {"username": "enc-user"}
            }),
        )
        .await
        .expect("create should succeed");

    assert_eq!(cipher.id, "cipher-1");
}

#[tokio::test]
async fn update_cipher_uses_expected_route_and_auth() {
    let server = MockServer::start().await;

    Mock::given(method("PUT"))
        .and(path("/api/ciphers/cipher-1"))
        .and(header("authorization", "Bearer test-token"))
        .and(body_partial_json(json!({
            "lastKnownRevisionDate": "2026-04-21T00:00:00.000000Z"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(cipher_response_json()))
        .mount(&server)
        .await;

    let api = ApiClient::new(&server.uri()).expect("client");
    let cipher = api
        .update_cipher(
            "test-token",
            "cipher-1",
            &json!({
                "type": 1,
                "name": "enc-name",
                "lastKnownRevisionDate": "2026-04-21T00:00:00.000000Z"
            }),
        )
        .await
        .expect("update should succeed");

    assert_eq!(cipher.id, "cipher-1");
}

#[tokio::test]
async fn partial_update_uses_partial_route() {
    let server = MockServer::start().await;

    Mock::given(method("PUT"))
        .and(path("/api/ciphers/cipher-1/partial"))
        .and(header("authorization", "Bearer test-token"))
        .and(body_partial_json(json!({
            "folderId": "folder-1",
            "favorite": true
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(cipher_response_json()))
        .mount(&server)
        .await;

    let api = ApiClient::new(&server.uri()).expect("client");
    let cipher = api
        .update_cipher_partial("test-token", "cipher-1", Some("folder-1"), true)
        .await
        .expect("partial should succeed");

    assert_eq!(cipher.id, "cipher-1");
}

#[tokio::test]
async fn delete_cipher_uses_expected_route_and_auth() {
    let server = MockServer::start().await;

    Mock::given(method("DELETE"))
        .and(path("/api/ciphers/cipher-1"))
        .and(header("authorization", "Bearer test-token"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    let api = ApiClient::new(&server.uri()).expect("client");
    api.delete_cipher("test-token", "cipher-1")
        .await
        .expect("delete should succeed");
}

#[tokio::test]
async fn login_does_not_follow_307_or_308_redirects() {
    for status in [307_u16, 308] {
        let server = MockServer::start().await;
        let location = format!("{}/target", server.uri());

        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .respond_with(
                ResponseTemplate::new(status).append_header("Location", location.as_str()),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/target"))
            .respond_with(ResponseTemplate::new(200).set_body_json(token_response_json()))
            .expect(0)
            .mount(&server)
            .await;

        let api = ApiClient::new(&server.uri()).expect("client");
        api.login("client-id", "client-secret")
            .await
            .expect_err("redirect must not be followed");
        server.verify().await;
    }
}

#[tokio::test]
async fn api_requests_do_not_follow_307_or_308_redirects() {
    for status in [307_u16, 308] {
        let server = MockServer::start().await;
        let location = format!("{}/target", server.uri());

        Mock::given(method("GET"))
            .and(path("/api/ciphers"))
            .respond_with(
                ResponseTemplate::new(status).append_header("Location", location.as_str()),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/target"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "data": [] })))
            .expect(0)
            .mount(&server)
            .await;

        let api = ApiClient::new(&server.uri()).expect("client");
        api.ciphers("test-token")
            .await
            .expect_err("redirect must not be followed");
        server.verify().await;
    }
}

#[tokio::test]
async fn error_response_body_is_truncated_at_4096_bytes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/ciphers"))
        .respond_with(ResponseTemplate::new(400).set_body_string("x".repeat(5000)))
        .mount(&server)
        .await;

    let api = ApiClient::new(&server.uri()).expect("client");
    let error = api
        .ciphers("test-token")
        .await
        .expect_err("error response should fail");
    let detail = error
        .downcast_ref::<ApiErrorDetail>()
        .expect("API error detail");
    let suffix = " [truncated after 4096 bytes]";
    assert!(detail.body.ends_with(suffix));
    assert_eq!(detail.body.len(), 4096 + suffix.len());
}

#[tokio::test]
async fn error_response_body_control_characters_are_sanitized() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/ciphers"))
        .respond_with(ResponseTemplate::new(400).set_body_string("bad\n\0\x1b[31m"))
        .mount(&server)
        .await;

    let api = ApiClient::new(&server.uri()).expect("client");
    let error = api
        .ciphers("test-token")
        .await
        .expect_err("error response should fail");
    let detail = error
        .downcast_ref::<ApiErrorDetail>()
        .expect("API error detail");
    assert!(!detail.body.contains('\n'));
    assert!(!detail.body.contains('\0'));
    assert!(!detail.body.contains('\x1b'));
    assert!(detail.body.contains("\\n"));
    assert!(detail.body.contains("\\u{0}"));
    assert!(detail.body.contains("\\u{1b}"));
}

#[tokio::test]
async fn update_cipher_encodes_id_as_one_path_segment() {
    let server = MockServer::start().await;
    mount_admin_guard(&server).await;
    Mock::given(method("PUT"))
        .and(path(ENCODED_CIPHER_PATH))
        .respond_with(ResponseTemplate::new(200).set_body_json(cipher_response_json()))
        .expect(1)
        .mount(&server)
        .await;

    let api = ApiClient::new(&server.uri()).expect("client");
    api.update_cipher("test-token", MALICIOUS_CIPHER_ID, &json!({}))
        .await
        .expect("encoded update should succeed");
    server.verify().await;
}

#[tokio::test]
async fn partial_update_encodes_id_as_one_path_segment() {
    let server = MockServer::start().await;
    mount_admin_guard(&server).await;
    Mock::given(method("PUT"))
        .and(path(ENCODED_PARTIAL_PATH))
        .respond_with(ResponseTemplate::new(200).set_body_json(cipher_response_json()))
        .expect(1)
        .mount(&server)
        .await;

    let api = ApiClient::new(&server.uri()).expect("client");
    api.update_cipher_partial("test-token", MALICIOUS_CIPHER_ID, Some("folder-1"), true)
        .await
        .expect("encoded partial update should succeed");
    server.verify().await;
}

#[tokio::test]
async fn collections_update_encodes_id_as_one_path_segment() {
    let server = MockServer::start().await;
    mount_admin_guard(&server).await;
    Mock::given(method("PUT"))
        .and(path(ENCODED_COLLECTIONS_PATH))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    let api = ApiClient::new(&server.uri()).expect("client");
    api.update_collections_v2(
        "test-token",
        MALICIOUS_CIPHER_ID,
        &["collection-1".to_string()],
    )
    .await
    .expect("encoded collections update should succeed");
    server.verify().await;
}

#[tokio::test]
async fn delete_cipher_encodes_id_as_one_path_segment() {
    let server = MockServer::start().await;
    mount_admin_guard(&server).await;
    Mock::given(method("DELETE"))
        .and(path(ENCODED_CIPHER_PATH))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let api = ApiClient::new(&server.uri()).expect("client");
    api.delete_cipher("test-token", MALICIOUS_CIPHER_ID)
        .await
        .expect("encoded delete should succeed");
    server.verify().await;
}

#[tokio::test]
async fn bitwarden_client_version_header_is_sent() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/ciphers"))
        .and(header("bitwarden-client-version", "2026.10.1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "data": [] })))
        .expect(1)
        .mount(&server)
        .await;

    let api = ApiClient::new(&server.uri()).expect("client");
    api.ciphers("test-token")
        .await
        .expect("cipher list should succeed");
    server.verify().await;
}

#[tokio::test]
async fn create_cipher_injects_encrypted_for_from_jwt() {
    let server = MockServer::start().await;
    let token = access_token_with_sub("user-123");
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .and(body_partial_json(json!({ "encryptedFor": "user-123" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(cipher_response_json()))
        .expect(1)
        .mount(&server)
        .await;

    let api = ApiClient::new(&server.uri()).expect("client");
    api.create_cipher(&token, &json!({ "type": 1, "name": "enc-name" }))
        .await
        .expect("create should succeed");
    server.verify().await;
}

#[tokio::test]
async fn update_cipher_injects_encrypted_for_from_jwt() {
    let server = MockServer::start().await;
    let token = access_token_with_sub("user-123");
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/cipher-1"))
        .and(body_partial_json(json!({ "encryptedFor": "user-123" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(cipher_response_json()))
        .expect(1)
        .mount(&server)
        .await;

    let api = ApiClient::new(&server.uri()).expect("client");
    api.update_cipher(
        &token,
        "cipher-1",
        &json!({ "type": 1, "name": "enc-name" }),
    )
    .await
    .expect("update should succeed");
    server.verify().await;
}

#[tokio::test]
async fn create_org_cipher_injects_encrypted_for_from_jwt() {
    let server = MockServer::start().await;
    let token = access_token_with_sub("user-123");
    Mock::given(method("POST"))
        .and(path("/api/ciphers/create"))
        .and(body_json(json!({
            "cipher": {
                "type": 1,
                "name": "enc-name",
                "encryptedFor": "user-123"
            },
            "collectionIds": ["collection-1"]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(cipher_response_json()))
        .expect(1)
        .mount(&server)
        .await;

    let api = ApiClient::new(&server.uri()).expect("client");
    api.create_org_cipher(
        &token,
        &json!({ "type": 1, "name": "enc-name" }),
        &["collection-1".to_string()],
    )
    .await
    .expect("org cipher create should succeed");
    server.verify().await;
}

#[tokio::test]
async fn token_response_over_one_mib_is_rejected() {
    let server = MockServer::start().await;
    let oversized_response = json!({
        "access_token": "x".repeat(1024 * 1024),
        "expires_in": 3600,
        "token_type": "Bearer"
    });
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(oversized_response))
        .expect(1)
        .mount(&server)
        .await;

    let api = ApiClient::new(&server.uri()).expect("client");
    let error = api
        .login("client-id", "client-secret")
        .await
        .expect_err("oversized token response should fail");
    assert!(error.to_string().contains("exceeds"));
    server.verify().await;
}
