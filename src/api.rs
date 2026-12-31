use crate::config::Config;
use crate::models::{Cipher, CipherListResponse, SyncResponse, TokenResponse};
use anyhow::{Context, Result};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use reqwest::{Client, Response};
use serde_json::{Value, json};
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
#[error("{operation} failed ({status}): {body}")]
pub struct ApiErrorDetail {
    pub operation: String,
    pub status: u16,
    pub body: String,
}

pub struct ApiClient {
    client: Client,
    base_url: String,
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const API_ERROR_BODY_LIMIT_BYTES: usize = 4096;
const API_TOKEN_RESPONSE_BODY_LIMIT_BYTES: usize = 1024 * 1024;
const API_SUCCESS_BODY_LIMIT_BYTES: usize = 16 * 1024 * 1024;

const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'/')
    .add(b'\\')
    .add(b'^')
    .add(b'[')
    .add(b']')
    .add(b'|')
    .add(b'%');

/// Vaultwarden 1.37+ requires `encryptedFor` (the authenticated user id) on
/// cipher create and update. Older servers ignore unknown fields, so always
/// send it when the access token has a `sub` claim.
fn user_id_from_access_token(access_token: &str) -> Option<String> {
    use base64::Engine as _;
    let payload = access_token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    let claims: Value = serde_json::from_slice(&bytes).ok()?;
    claims.get("sub")?.as_str().map(str::to_string)
}

fn with_encrypted_for(access_token: &str, payload: &Value) -> Value {
    let mut body = payload.clone();
    if let Some(user_id) = user_id_from_access_token(access_token)
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("encryptedFor".to_string(), Value::String(user_id));
    }
    body
}

fn is_loopback_host(host: url::Host<&str>) -> bool {
    match host {
        url::Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
    }
}

fn encode_path_segment(id: &str) -> Result<String> {
    if id.is_empty() {
        anyhow::bail!("ID must not be empty");
    }

    Ok(utf8_percent_encode(id, PATH_SEGMENT_ENCODE_SET).to_string())
}

fn sanitize_error_body_snippet(body: &[u8]) -> String {
    String::from_utf8_lossy(body)
        .chars()
        .flat_map(char::escape_default)
        .collect()
}

async fn read_bounded_body(response: &mut Response, limit: usize) -> Result<(Vec<u8>, bool)> {
    let mut body = Vec::with_capacity(limit.min(8 * 1024));
    let mut truncated = false;

    while let Some(chunk) = response
        .chunk()
        .await
        .context("Failed to read HTTP response body")?
    {
        let chunk = chunk.as_ref();
        let remaining = limit.saturating_sub(body.len());
        if chunk.len() > remaining {
            body.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        body.extend_from_slice(chunk);
    }

    Ok((body, truncated))
}

async fn read_error_body(response: &mut Response) -> Result<String> {
    let (body, truncated) = read_bounded_body(response, API_ERROR_BODY_LIMIT_BYTES).await?;
    let mut snippet = sanitize_error_body_snippet(&body);
    if truncated {
        snippet.push_str(" [truncated after 4096 bytes]");
    }
    Ok(snippet)
}

async fn read_json_body<T: serde::de::DeserializeOwned>(
    response: &mut Response,
    limit: usize,
    parse_context: &str,
) -> Result<T> {
    let (body, truncated) = read_bounded_body(response, limit).await?;
    if truncated {
        anyhow::bail!("Response body exceeds {limit} bytes");
    }

    serde_json::from_slice(&body).with_context(|| parse_context.to_string())
}

impl ApiClient {
    pub fn new(base_url: &str) -> Result<Self> {
        let parsed_url = reqwest::Url::parse(base_url).context("Invalid server URL")?;
        let scheme = parsed_url.scheme();

        if scheme == "http" {
            let host = parsed_url
                .host()
                .context("Server URL must include a host")?;
            if !is_loopback_host(host) {
                anyhow::bail!(
                    "Insecure http:// server URLs are only allowed for localhost or loopback addresses"
                );
            }
        } else if scheme != "https" {
            anyhow::bail!("Unsupported server URL scheme '{}'", scheme);
        }

        if parsed_url.query().is_some() || parsed_url.fragment().is_some() {
            anyhow::bail!("Server URL must not include a query or fragment");
        }

        if !parsed_url.username().is_empty() || parsed_url.password().is_some() {
            anyhow::bail!("Server URL must not include embedded credentials");
        }

        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            "Bitwarden-Client-Version",
            reqwest::header::HeaderValue::from_static("2026.10.1"),
        );
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .default_headers(headers)
            .build()
            .context("Failed to create HTTP client")?;

        // Normalize base URL (remove trailing slash)
        let base_url = parsed_url.as_str().trim_end_matches('/').to_string();

        Ok(Self { client, base_url })
    }

    pub fn from_config(config: &Config) -> Result<Self> {
        let server = config.get_server().context("No server configured")?;
        Self::new(server)
    }

    // OAuth2 token endpoint using client credentials
    pub async fn login(&self, client_id: &str, client_secret: &str) -> Result<TokenResponse> {
        let params = [
            ("grant_type", "client_credentials"),
            ("scope", "api"),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("deviceType", "14"), // CLI device type
            ("deviceIdentifier", "vaultwarden-cli"),
            ("deviceName", "Vaultwarden CLI"),
        ];

        self.post_form(
            "/identity/connect/token",
            &params,
            "login",
            "Login",
            "Failed to parse token response",
        )
        .await
    }

    // Refresh access token
    pub async fn refresh_token(&self, refresh_token: &str) -> Result<TokenResponse> {
        let params = [
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ];

        self.post_form(
            "/identity/connect/token",
            &params,
            "token refresh",
            "Token refresh",
            "Failed to parse token response",
        )
        .await
    }

    // Sync vault data
    pub async fn sync(&self, access_token: &str) -> Result<SyncResponse> {
        self.get_json(
            "/api/sync",
            access_token,
            "sync",
            "Sync",
            "Failed to parse sync response",
        )
        .await
    }

    pub async fn ciphers(&self, access_token: &str) -> Result<CipherListResponse> {
        self.get_json(
            "/api/ciphers",
            access_token,
            "cipher list",
            "Cipher list",
            "Failed to parse cipher list response",
        )
        .await
    }

    pub async fn create_cipher(&self, access_token: &str, payload: &Value) -> Result<Cipher> {
        let payload = with_encrypted_for(access_token, payload);
        self.post_json(
            "/api/ciphers",
            access_token,
            &payload,
            "cipher create",
            "Cipher create",
            "Failed to parse cipher create response",
        )
        .await
    }

    pub async fn update_cipher(
        &self,
        access_token: &str,
        cipher_id: &str,
        payload: &Value,
    ) -> Result<Cipher> {
        let encoded_cipher_id = encode_path_segment(cipher_id)?;
        let payload = with_encrypted_for(access_token, payload);
        self.put_json(
            &format!("/api/ciphers/{}", encoded_cipher_id),
            access_token,
            &payload,
            "cipher update",
            "Cipher update",
            "Failed to parse cipher update response",
        )
        .await
    }

    pub async fn create_org_cipher(
        &self,
        access_token: &str,
        payload: &Value,
        collection_ids: &[String],
    ) -> Result<Cipher> {
        let cipher = with_encrypted_for(access_token, payload);
        let body = json!({
            "cipher": cipher,
            "collectionIds": collection_ids
        });

        self.post_json(
            "/api/ciphers/create",
            access_token,
            &body,
            "org cipher create",
            "Org cipher create",
            "Failed to parse org cipher create response",
        )
        .await
    }

    pub async fn update_collections_v2(
        &self,
        access_token: &str,
        cipher_id: &str,
        collection_ids: &[String],
    ) -> Result<Value> {
        let encoded_cipher_id = encode_path_segment(cipher_id)?;
        self.put_json(
            &format!("/api/ciphers/{}/collections_v2", encoded_cipher_id),
            access_token,
            &json!({ "collectionIds": collection_ids }),
            "collections_v2 update",
            "Collections update",
            "Failed to parse collections update response",
        )
        .await
    }

    pub async fn update_cipher_partial(
        &self,
        access_token: &str,
        cipher_id: &str,
        folder_id: Option<&str>,
        favorite: bool,
    ) -> Result<Cipher> {
        let encoded_cipher_id = encode_path_segment(cipher_id)?;
        self.put_json(
            &format!("/api/ciphers/{}/partial", encoded_cipher_id),
            access_token,
            &json!({
                "folderId": folder_id,
                "favorite": favorite
            }),
            "cipher partial update",
            "Cipher partial update",
            "Failed to parse partial update response",
        )
        .await
    }

    pub async fn delete_cipher(&self, access_token: &str, cipher_id: &str) -> Result<()> {
        let encoded_cipher_id = encode_path_segment(cipher_id)?;
        let url = format!("{}/api/ciphers/{}", self.base_url, encoded_cipher_id);
        let mut response = self
            .client
            .delete(&url)
            .bearer_auth(access_token)
            .send()
            .await
            .context("Failed to send cipher delete request")?;

        if !response.status().is_success() {
            let status = response.status();
            let body = read_error_body(&mut response).await?;
            return Err(ApiErrorDetail {
                operation: "Cipher delete".to_string(),
                status: status.as_u16(),
                body,
            }
            .into());
        }

        Ok(())
    }

    // Check server status/health
    pub async fn check_server(&self) -> Result<bool> {
        let url = format!("{}/alive", self.base_url);

        let response = self
            .client
            .get(&url)
            .send()
            .await
            .context("Failed to check server status")?;

        Ok(response.status().is_success())
    }

    async fn post_form<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        params: &[(&str, &str)],
        operation: &str,
        error_prefix: &str,
        parse_context: &str,
    ) -> Result<T> {
        let url = format!("{}{}", self.base_url, path);
        let mut response = self
            .client
            .post(&url)
            .form(params)
            .send()
            .await
            .with_context(|| format!("Failed to send {} request", operation))?;

        if !response.status().is_success() {
            let status = response.status();
            let body = read_error_body(&mut response).await?;
            return Err(ApiErrorDetail {
                operation: error_prefix.to_string(),
                status: status.as_u16(),
                body,
            }
            .into());
        }

        read_json_body(
            &mut response,
            API_TOKEN_RESPONSE_BODY_LIMIT_BYTES,
            parse_context,
        )
        .await
    }

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        access_token: &str,
        operation: &str,
        error_prefix: &str,
        parse_context: &str,
    ) -> Result<T> {
        let url = format!("{}{}", self.base_url, path);
        let mut response = self
            .client
            .get(&url)
            .bearer_auth(access_token)
            .send()
            .await
            .with_context(|| format!("Failed to send {} request", operation))?;

        if !response.status().is_success() {
            let status = response.status();
            let body = read_error_body(&mut response).await?;
            return Err(ApiErrorDetail {
                operation: error_prefix.to_string(),
                status: status.as_u16(),
                body,
            }
            .into());
        }

        read_json_body(&mut response, API_SUCCESS_BODY_LIMIT_BYTES, parse_context).await
    }

    async fn post_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        access_token: &str,
        payload: &Value,
        operation: &str,
        error_prefix: &str,
        parse_context: &str,
    ) -> Result<T> {
        let url = format!("{}{}", self.base_url, path);
        let mut response = self
            .client
            .post(&url)
            .bearer_auth(access_token)
            .json(payload)
            .send()
            .await
            .with_context(|| format!("Failed to send {} request", operation))?;

        if !response.status().is_success() {
            let status = response.status();
            let body = read_error_body(&mut response).await?;
            return Err(ApiErrorDetail {
                operation: error_prefix.to_string(),
                status: status.as_u16(),
                body,
            }
            .into());
        }

        read_json_body(&mut response, API_SUCCESS_BODY_LIMIT_BYTES, parse_context).await
    }

    async fn put_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        access_token: &str,
        payload: &Value,
        operation: &str,
        error_prefix: &str,
        parse_context: &str,
    ) -> Result<T> {
        let url = format!("{}{}", self.base_url, path);
        let mut response = self
            .client
            .put(&url)
            .bearer_auth(access_token)
            .json(payload)
            .send()
            .await
            .with_context(|| format!("Failed to send {} request", operation))?;

        if !response.status().is_success() {
            let status = response.status();
            let body = read_error_body(&mut response).await?;
            return Err(ApiErrorDetail {
                operation: error_prefix.to_string(),
                status: status.as_u16(),
                body,
            }
            .into());
        }

        read_json_body(&mut response, API_SUCCESS_BODY_LIMIT_BYTES, parse_context).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn api_client_allows_https_servers() {
        assert!(ApiClient::new("https://vault.example.com").is_ok());
    }

    #[test]
    fn api_client_rejects_non_loopback_http_servers() {
        let err = ApiClient::new("http://vault.example.com")
            .err()
            .expect("non-loopback http should be rejected");
        assert!(
            err.to_string()
                .contains("Insecure http:// server URLs are only allowed")
        );
    }

    #[test]
    fn api_client_allows_loopback_http_servers() {
        assert!(ApiClient::new("http://127.0.0.1:8080").is_ok());
        assert!(ApiClient::new("http://localhost:8080").is_ok());
    }

    #[test]
    fn api_client_allows_ipv6_loopback_http_server() {
        assert!(ApiClient::new("http://[::1]:8080").is_ok());
    }

    #[test]
    fn api_client_rejects_non_loopback_ipv6_http_server() {
        assert!(ApiClient::new("http://[2001:db8::1]:8080").is_err());
    }

    #[test]
    fn api_client_rejects_query_and_fragment() {
        for url in [
            "https://vault.example.com?query=1",
            "https://vault.example.com#fragment",
        ] {
            assert!(
                ApiClient::new(url).is_err(),
                "URL should be rejected: {url}"
            );
        }
    }

    #[test]
    fn encode_path_segment_encodes_reserved_characters_and_rejects_empty() {
        assert_eq!(
            encode_path_segment("../admin?x=1#frag").expect("encode ID"),
            "..%2Fadmin%3Fx=1%23frag"
        );
        assert!(encode_path_segment("").is_err());
    }

    #[tokio::test]
    async fn read_bounded_body_enforces_limit_and_accepts_exact_limit() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/over"))
            .respond_with(ResponseTemplate::new(200).set_body_string("12345"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/exact"))
            .respond_with(ResponseTemplate::new(200).set_body_string("1234"))
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let mut over_response = client
            .get(format!("{}/over", server.uri()))
            .send()
            .await
            .expect("over-limit response");
        let (body, truncated) = read_bounded_body(&mut over_response, 4)
            .await
            .expect("read over-limit body");
        assert_eq!(body.as_slice(), b"1234");
        assert!(truncated);

        let mut exact_response = client
            .get(format!("{}/exact", server.uri()))
            .send()
            .await
            .expect("exact-limit response");
        let (body, truncated) = read_bounded_body(&mut exact_response, 4)
            .await
            .expect("read exact-limit body");
        assert_eq!(body.as_slice(), b"1234");
        assert!(!truncated);
    }

    #[test]
    fn sanitize_error_body_snippet_escapes_control_characters() {
        let sanitized = sanitize_error_body_snippet(b"line\nnul\0escape\x1b[31m");
        assert_eq!(sanitized, "line\\nnul\\u{0}escape\\u{1b}[31m");
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\0'));
        assert!(!sanitized.contains('\x1b'));
    }
}
