use crate::config::resolver::ResolvedAuthConfig;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// OpenID Connect Discovery document fields used by Holonomy.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OidcDiscoveryDocument {
    pub issuer: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub device_authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub jwks_uri: Option<String>,
    pub revocation_endpoint: Option<String>,
    pub scopes_supported: Option<Vec<String>>,
}

/// Resolved OIDC endpoints (from discovery with Keycloak-compatible fallbacks).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedOidcEndpoints {
    pub authorization_endpoint: String,
    pub device_authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: Option<String>,
    pub revocation_endpoint: String,
    pub scopes_supported: Option<Vec<String>>,
}

/// Local credential store supporting refresh tokens, expiry tracking, and legacy raw tokens.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct StoredCredentials {
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
}

impl fmt::Debug for StoredCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredCredentials")
            .field("access_token", &"<REDACTED>")
            .field(
                "refresh_token",
                &if self.refresh_token.is_some() {
                    "<REDACTED>"
                } else {
                    "None"
                },
            )
            .field("expires_at", &self.expires_at)
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field("issuer", &self.issuer)
            .finish()
    }
}

static DISCOVERY_CACHE: OnceLock<RwLock<HashMap<String, (i64, OidcDiscoveryDocument)>>> =
    OnceLock::new();
static CLIENT_CREDS_CACHE: OnceLock<RwLock<HashMap<String, StoredCredentials>>> = OnceLock::new();

const DISCOVERY_CACHE_TTL_SECS: i64 = 300;

fn discovery_cache() -> &'static RwLock<HashMap<String, (i64, OidcDiscoveryDocument)>> {
    DISCOVERY_CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn client_creds_cache() -> &'static RwLock<HashMap<String, StoredCredentials>> {
    CLIENT_CREDS_CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn current_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Validates that an OIDC endpoint URL uses HTTPS, or HTTP only on localhost / dev override.
pub fn validate_oidc_url(url_str: &str) -> Result<reqwest::Url, String> {
    let parsed_url = reqwest::Url::parse(url_str)
        .map_err(|e| format!("Invalid OIDC URL '{}': {}", url_str, e))?;

    match parsed_url.scheme() {
        "https" => Ok(parsed_url),
        "http" => {
            let is_localhost = matches!(
                parsed_url.host_str(),
                Some("localhost") | Some("127.0.0.1") | Some("::1")
            );
            let allow_insecure = std::env::var("HOLONOMY_ALLOW_INSECURE_JWKS")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);

            if is_localhost || allow_insecure {
                Ok(parsed_url)
            } else {
                Err(
                    "Insecure OIDC endpoint is blocked. Use HTTPS or set HOLONOMY_ALLOW_INSECURE_JWKS=true for development."
                        .to_string(),
                )
            }
        }
        other => Err(format!("Unsupported OIDC URL scheme: {}", other)),
    }
}

/// Fetches and caches `{issuer}/.well-known/openid-configuration`.
pub async fn discover_oidc_document(
    client: &Client,
    issuer: &str,
) -> Result<OidcDiscoveryDocument, String> {
    let trimmed_issuer = issuer.trim().trim_end_matches('/');
    if trimmed_issuer.is_empty() {
        return Err("OIDC issuer must not be empty".to_string());
    }

    let discovery_url = format!("{}/.well-known/openid-configuration", trimmed_issuer);
    let parsed_url = validate_oidc_url(&discovery_url)?;
    let is_loopback = matches!(
        parsed_url.host_str(),
        Some("localhost") | Some("127.0.0.1") | Some("::1")
    );

    if !is_loopback {
        let now = current_unix_timestamp();
        let cache = discovery_cache().read().await;
        if let Some((fetched_at, doc)) = cache.get(trimmed_issuer)
            && now - *fetched_at < DISCOVERY_CACHE_TTL_SECS
        {
            return Ok(doc.clone());
        }
    }

    let response = client.get(&discovery_url).send().await.map_err(|e| {
        format!(
            "OIDC discovery request failed for '{}': {}",
            discovery_url, e
        )
    })?;

    if !response.status().is_success() {
        return Err(format!(
            "OIDC discovery returned status {} for '{}'",
            response.status(),
            discovery_url
        ));
    }

    let doc: OidcDiscoveryDocument = response
        .json()
        .await
        .map_err(|e| format!("Failed to parse OIDC discovery document: {}", e))?;

    if !is_loopback {
        let mut cache = discovery_cache().write().await;
        cache.insert(
            trimmed_issuer.to_string(),
            (current_unix_timestamp(), doc.clone()),
        );
    }
    Ok(doc)
}

/// Discovers `jwks_uri` from `{issuer}/.well-known/openid-configuration`.
pub async fn discover_jwks_uri(issuer: &str) -> Result<String, String> {
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| format!("Failed to build HTTP client for OIDC discovery: {}", e))?;

    let doc = discover_oidc_document(&client, issuer).await?;
    doc.jwks_uri
        .filter(|uri| !uri.trim().is_empty())
        .ok_or_else(|| {
            format!(
                "OIDC discovery document for '{}' did not include 'jwks_uri'",
                issuer.trim().trim_end_matches('/')
            )
        })
}

/// Resolves OIDC endpoints from discovery, falling back per-field to standard Keycloak paths.
pub async fn resolve_oidc_endpoints(client: &Client, issuer: &str) -> ResolvedOidcEndpoints {
    let base = issuer.trim().trim_end_matches('/');
    let doc = discover_oidc_document(client, base).await.ok();

    let non_empty = |opt: Option<String>| -> Option<String> {
        opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    };

    let authorization_endpoint = doc
        .as_ref()
        .and_then(|d| non_empty(d.authorization_endpoint.clone()))
        .unwrap_or_else(|| format!("{}/protocol/openid-connect/auth", base));

    let device_authorization_endpoint = doc
        .as_ref()
        .and_then(|d| non_empty(d.device_authorization_endpoint.clone()))
        .unwrap_or_else(|| format!("{}/protocol/openid-connect/auth/device", base));

    let token_endpoint = doc
        .as_ref()
        .and_then(|d| non_empty(d.token_endpoint.clone()))
        .unwrap_or_else(|| format!("{}/protocol/openid-connect/token", base));

    let jwks_uri = doc.as_ref().and_then(|d| non_empty(d.jwks_uri.clone()));

    let revocation_endpoint = doc
        .as_ref()
        .and_then(|d| non_empty(d.revocation_endpoint.clone()))
        .unwrap_or_else(|| format!("{}/protocol/openid-connect/revoke", base));

    let scopes_supported = doc.and_then(|d| d.scopes_supported);

    ResolvedOidcEndpoints {
        authorization_endpoint,
        device_authorization_endpoint,
        token_endpoint,
        jwks_uri,
        revocation_endpoint,
        scopes_supported,
    }
}

/// Extracts the `exp` claim from a JWT payload without validating signatures.
pub fn extract_jwt_exp(token: &str) -> Option<i64> {
    let mut parts = token.trim().split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let decoded = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let payload: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    payload.get("exp").and_then(|v| v.as_i64())
}

/// Parses either structured JSON `StoredCredentials` or legacy plaintext token strings.
pub fn parse_credentials_content(content: &str) -> Result<StoredCredentials, String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("Credentials content is empty".to_string());
    }

    if trimmed.starts_with('{') {
        let mut creds: StoredCredentials = serde_json::from_str(trimmed)
            .map_err(|e| format!("Failed to parse credentials JSON: {}", e))?;
        if creds.access_token.trim().is_empty() {
            return Err("Credentials JSON missing non-empty 'access_token'".to_string());
        }
        if creds.expires_at.is_none() {
            creds.expires_at = extract_jwt_exp(&creds.access_token);
        }
        return Ok(creds);
    }

    Ok(StoredCredentials {
        access_token: trimmed.to_string(),
        refresh_token: None,
        expires_at: extract_jwt_exp(trimmed),
        token_endpoint: None,
        client_id: None,
        issuer: None,
    })
}

/// Reads and parses credentials from disk.
pub fn read_credentials_file(path: &Path) -> Result<StoredCredentials, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read credentials file {:?}: {}", path, e))?;
    parse_credentials_content(&raw)
}

/// Writes structured credentials to disk, enforcing `0700`/`0600` permissions on Unix.
pub fn write_credentials_file(
    path: &Path,
    creds: &StoredCredentials,
) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent()
        && !parent.exists()
    {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
    }

    let serialized = serde_json::to_string_pretty(creds).map_err(std::io::Error::other)?;
    fs::write(path, serialized)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }

    Ok(())
}

/// Returns true when the credential has a known expiry within `leeway_secs` of now.
pub fn is_expiring_soon(creds: &StoredCredentials, leeway_secs: i64) -> bool {
    let Some(exp) = creds
        .expires_at
        .or_else(|| extract_jwt_exp(&creds.access_token))
    else {
        return false;
    };
    current_unix_timestamp() + leeway_secs >= exp
}

/// Computes Unix expiration timestamp from an OAuth2 token response (`expires_in` or JWT `exp`).
pub fn compute_expires_at(token_json: &serde_json::Value, access_token: &str) -> Option<i64> {
    if let Some(expires_in) = token_json.get("expires_in").and_then(|v| v.as_i64()) {
        return Some(current_unix_timestamp() + expires_in);
    }
    extract_jwt_exp(access_token)
}

/// Silently refreshes an expiring credential file if a `refresh_token` is present.
pub async fn refresh_credentials_file(
    path: &Path,
    auth_cfg: &ResolvedAuthConfig,
) -> Result<StoredCredentials, String> {
    let creds = read_credentials_file(path)?;

    if !is_expiring_soon(&creds, 60) {
        return Ok(creds);
    }

    let Some(refresh_token) = creds
        .refresh_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(creds);
    };

    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("Failed to build HTTP client for token refresh: {}", e))?;

    let effective_issuer = creds
        .issuer
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| auth_cfg.issuer.trim());

    let token_endpoint = if let Some(ep) = creds
        .token_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ep.to_string()
    } else if !effective_issuer.is_empty() {
        resolve_oidc_endpoints(&client, effective_issuer)
            .await
            .token_endpoint
    } else {
        return Err(
            "Cannot refresh token: neither token_endpoint nor issuer is configured".to_string(),
        );
    };

    validate_oidc_url(&token_endpoint)?;

    let client_id = creds
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let cfg_id = auth_cfg.client_id.trim();
            if cfg_id.is_empty() {
                None
            } else {
                Some(cfg_id)
            }
        })
        .unwrap_or("holonomy-cli");

    let mut form_params: Vec<(&str, &str)> = vec![
        ("grant_type", "refresh_token"),
        ("client_id", client_id),
        ("refresh_token", refresh_token),
    ];
    if let Some(secret) = auth_cfg
        .client_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        form_params.push(("client_secret", secret));
    }

    let resp = client
        .post(&token_endpoint)
        .form(&form_params)
        .send()
        .await
        .map_err(|e| format!("Refresh token request failed: {}", e))?;

    let status = resp.status();
    let token_json: serde_json::Value = resp.json().await.unwrap_or_else(|_| serde_json::json!({}));

    if !status.is_success() {
        let err_code = token_json
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("token_refresh_failed");
        let err_desc = token_json
            .get("error_description")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        return Err(if err_desc.is_empty() {
            format!("Token refresh failed ({}): {}", status, err_code)
        } else {
            format!(
                "Token refresh failed ({}): {} ({})",
                status, err_code, err_desc
            )
        });
    }

    let new_access_token = token_json
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Refresh token response missing 'access_token'".to_string())?
        .to_string();

    let new_refresh_token = token_json
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| creds.refresh_token.clone());

    let expires_at = compute_expires_at(&token_json, &new_access_token);

    let updated = StoredCredentials {
        access_token: new_access_token,
        refresh_token: new_refresh_token,
        expires_at,
        token_endpoint: Some(token_endpoint),
        client_id: Some(client_id.to_string()),
        issuer: if effective_issuer.is_empty() {
            None
        } else {
            Some(effective_issuer.to_string())
        },
    };

    write_credentials_file(path, &updated)
        .map_err(|e| format!("Failed to persist refreshed credentials: {}", e))?;

    Ok(updated)
}

/// Fetches and caches an OAuth2 `client_credentials` token for headless workloads.
pub async fn fetch_client_credentials_token(
    auth_cfg: &ResolvedAuthConfig,
) -> Result<StoredCredentials, String> {
    let issuer = auth_cfg.issuer.trim().trim_end_matches('/');
    if issuer.is_empty() {
        return Err("HOLONOMY_ISSUER must be configured for client_credentials auth".to_string());
    }
    let client_id = auth_cfg.client_id.trim();
    if client_id.is_empty() {
        return Err(
            "HOLONOMY_CLIENT_ID must be configured for client_credentials auth".to_string(),
        );
    }
    let client_secret = auth_cfg
        .client_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "HOLONOMY_CLIENT_SECRET must be configured for client_credentials auth".to_string()
        })?;
    let scope = auth_cfg.scope.as_deref().map(str::trim).unwrap_or("");

    let cache_key = format!("{}|{}|{}", issuer, client_id, scope);
    {
        let cache = client_creds_cache().read().await;
        if let Some(cached) = cache.get(&cache_key)
            && !is_expiring_soon(cached, 60)
        {
            return Ok(cached.clone());
        }
    }

    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("Failed to build HTTP client for client_credentials: {}", e))?;

    let endpoints = resolve_oidc_endpoints(&client, issuer).await;
    validate_oidc_url(&endpoints.token_endpoint)?;

    let mut form_params: Vec<(&str, &str)> = vec![
        ("grant_type", "client_credentials"),
        ("client_id", client_id),
        ("client_secret", client_secret),
    ];
    if !scope.is_empty() {
        form_params.push(("scope", scope));
    }

    let resp = client
        .post(&endpoints.token_endpoint)
        .form(&form_params)
        .send()
        .await
        .map_err(|e| format!("Client credentials token request failed: {}", e))?;

    let status = resp.status();
    let token_json: serde_json::Value = resp.json().await.unwrap_or_else(|_| serde_json::json!({}));

    if !status.is_success() {
        let err_code = token_json
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("client_credentials_failed");
        let err_desc = token_json
            .get("error_description")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        return Err(if err_desc.is_empty() {
            format!("Client credentials grant failed ({}): {}", status, err_code)
        } else {
            format!(
                "Client credentials grant failed ({}): {} ({})",
                status, err_code, err_desc
            )
        });
    }

    let access_token = token_json
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Client credentials response missing 'access_token'".to_string())?
        .to_string();

    let expires_at = compute_expires_at(&token_json, &access_token);
    let creds = StoredCredentials {
        access_token,
        refresh_token: None,
        expires_at,
        token_endpoint: Some(endpoints.token_endpoint),
        client_id: Some(client_id.to_string()),
        issuer: Some(issuer.to_string()),
    };

    let mut cache = client_creds_cache().write().await;
    cache.insert(cache_key, creds.clone());

    Ok(creds)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_unsigned_jwt(exp: i64) -> String {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(format!(r#"{{"sub":"alice","exp":{}}}"#, exp));
        format!("{}.{}.sig", header, payload)
    }

    #[tokio::test]
    async fn test_resolve_oidc_endpoints_uses_discovery_and_falls_back() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let _m = server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                serde_json::json!({
                    "issuer": base,
                    "authorization_endpoint": format!("{}/oauth2/v1/authorize", base),
                    "device_authorization_endpoint": format!("{}/oauth2/v1/device/authorize", base),
                    "token_endpoint": format!("{}/oauth2/v1/token", base),
                    "jwks_uri": format!("{}/oauth2/v1/keys", base),
                    "revocation_endpoint": format!("{}/oauth2/v1/revoke", base),
                    "scopes_supported": ["openid", "profile", "offline_access"]
                })
                .to_string(),
            )
            .create_async()
            .await;

        let client = Client::new();
        let discovered = resolve_oidc_endpoints(&client, &base).await;
        assert_eq!(
            discovered.authorization_endpoint,
            format!("{}/oauth2/v1/authorize", base)
        );
        assert_eq!(
            discovered.device_authorization_endpoint,
            format!("{}/oauth2/v1/device/authorize", base)
        );
        assert_eq!(
            discovered.token_endpoint,
            format!("{}/oauth2/v1/token", base)
        );
        assert_eq!(
            discovered.jwks_uri.as_deref(),
            Some(format!("{}/oauth2/v1/keys", base).as_str())
        );
        assert_eq!(
            discovered.revocation_endpoint,
            format!("{}/oauth2/v1/revoke", base)
        );

        let jwks = discover_jwks_uri(&base).await.unwrap();
        assert_eq!(jwks, format!("{}/oauth2/v1/keys", base));

        // Server without discovery document should fall back to Keycloak defaults.
        let mut fallback_server = mockito::Server::new_async().await;
        let fallback_base = fallback_server.url();
        let _m404 = fallback_server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(404)
            .create_async()
            .await;

        let fallback = resolve_oidc_endpoints(&client, &fallback_base).await;
        assert_eq!(
            fallback.device_authorization_endpoint,
            format!("{}/protocol/openid-connect/auth/device", fallback_base)
        );
        assert_eq!(
            fallback.token_endpoint,
            format!("{}/protocol/openid-connect/token", fallback_base)
        );
        assert!(fallback.jwks_uri.is_none());
    }

    #[test]
    fn test_credentials_parse_and_file_permissions() {
        let future_jwt = make_unsigned_jwt(current_unix_timestamp() + 3600);
        let legacy = parse_credentials_content(&future_jwt).unwrap();
        assert_eq!(legacy.access_token, future_jwt);
        assert!(legacy.refresh_token.is_none());
        assert!(!is_expiring_soon(&legacy, 60));

        let temp_dir = tempfile::tempdir().unwrap();
        let creds_path = temp_dir.path().join(".holonomy").join("credentials");
        let structured = StoredCredentials {
            access_token: future_jwt.clone(),
            refresh_token: Some("rt-secret".to_string()),
            expires_at: Some(current_unix_timestamp() + 3600),
            token_endpoint: Some("https://sso.example.com/token".to_string()),
            client_id: Some("holonomy-cli".to_string()),
            issuer: Some("https://sso.example.com".to_string()),
        };

        let debug_str = format!("{:?}", structured);
        assert!(!debug_str.contains(&future_jwt));
        assert!(!debug_str.contains("rt-secret"));

        write_credentials_file(&creds_path, &structured).unwrap();
        let loaded = read_credentials_file(&creds_path).unwrap();
        assert_eq!(loaded.access_token, future_jwt);
        assert_eq!(loaded.refresh_token.as_deref(), Some("rt-secret"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&creds_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[tokio::test]
    async fn test_refresh_credentials_file_silent_rotation_and_fresh_noop() {
        let mut server = mockito::Server::new_async().await;
        let fresh_jwt = make_unsigned_jwt(current_unix_timestamp() + 3600);
        let expired_jwt = make_unsigned_jwt(current_unix_timestamp() - 30);
        let rotated_jwt = make_unsigned_jwt(current_unix_timestamp() + 7200);

        let token_mock = server
            .mock("POST", "/oauth/token")
            .match_body(mockito::Matcher::AllOf(vec![
                mockito::Matcher::UrlEncoded("grant_type".to_string(), "refresh_token".to_string()),
                mockito::Matcher::UrlEncoded("client_id".to_string(), "holonomy-cli".to_string()),
                mockito::Matcher::UrlEncoded("refresh_token".to_string(), "rt-old".to_string()),
            ]))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                serde_json::json!({
                    "access_token": rotated_jwt,
                    "refresh_token": "rt-new",
                    "expires_in": 7200
                })
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;

        let temp_dir = tempfile::tempdir().unwrap();
        let creds_path = temp_dir.path().join("credentials");

        // 1. Fresh token should NOT trigger a network call.
        let fresh_creds = StoredCredentials {
            access_token: fresh_jwt.clone(),
            refresh_token: Some("rt-old".to_string()),
            expires_at: Some(current_unix_timestamp() + 3600),
            token_endpoint: Some(format!("{}/oauth/token", server.url())),
            client_id: Some("holonomy-cli".to_string()),
            issuer: Some(server.url()),
        };
        write_credentials_file(&creds_path, &fresh_creds).unwrap();
        let auth_cfg = ResolvedAuthConfig::default();
        let res_fresh = refresh_credentials_file(&creds_path, &auth_cfg)
            .await
            .unwrap();
        assert_eq!(res_fresh.access_token, fresh_jwt);

        // 2. Expiring token should refresh once and persist rotated refresh_token.
        let expiring_creds = StoredCredentials {
            access_token: expired_jwt,
            refresh_token: Some("rt-old".to_string()),
            expires_at: Some(current_unix_timestamp() - 30),
            token_endpoint: Some(format!("{}/oauth/token", server.url())),
            client_id: Some("holonomy-cli".to_string()),
            issuer: Some(server.url()),
        };
        write_credentials_file(&creds_path, &expiring_creds).unwrap();
        let res_refreshed = refresh_credentials_file(&creds_path, &auth_cfg)
            .await
            .unwrap();
        assert_eq!(res_refreshed.access_token, rotated_jwt);
        assert_eq!(res_refreshed.refresh_token.as_deref(), Some("rt-new"));

        let persisted = read_credentials_file(&creds_path).unwrap();
        assert_eq!(persisted.access_token, rotated_jwt);
        assert_eq!(persisted.refresh_token.as_deref(), Some("rt-new"));
        token_mock.assert_async().await;

        // 3. Non-rotating IdP should retain prior refresh_token.
        let mut server2 = mockito::Server::new_async().await;
        let next_jwt = make_unsigned_jwt(current_unix_timestamp() + 3600);
        let mock2 = server2
            .mock("POST", "/token")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                serde_json::json!({
                    "access_token": next_jwt,
                    "expires_in": 3600
                })
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;

        let expiring_no_rotate = StoredCredentials {
            access_token: make_unsigned_jwt(current_unix_timestamp() - 10),
            refresh_token: Some("rt-keep".to_string()),
            expires_at: Some(current_unix_timestamp() - 10),
            token_endpoint: Some(format!("{}/token", server2.url())),
            client_id: Some("holonomy-cli".to_string()),
            issuer: Some(server2.url()),
        };
        write_credentials_file(&creds_path, &expiring_no_rotate).unwrap();
        let kept = refresh_credentials_file(&creds_path, &auth_cfg)
            .await
            .unwrap();
        assert_eq!(kept.access_token, next_jwt);
        assert_eq!(kept.refresh_token.as_deref(), Some("rt-keep"));
        mock2.assert_async().await;
    }

    #[tokio::test]
    async fn test_fetch_client_credentials_token_caches_and_refreshes() {
        let mut server = mockito::Server::new_async().await;
        let _disc = server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                serde_json::json!({
                    "issuer": server.url(),
                    "token_endpoint": format!("{}/oauth/token", server.url())
                })
                .to_string(),
            )
            .create_async()
            .await;

        let jwt1 = make_unsigned_jwt(current_unix_timestamp() + 3600);
        let token_mock = server
            .mock("POST", "/oauth/token")
            .match_body(mockito::Matcher::AllOf(vec![
                mockito::Matcher::UrlEncoded(
                    "grant_type".to_string(),
                    "client_credentials".to_string(),
                ),
                mockito::Matcher::UrlEncoded("client_id".to_string(), "etl-worker".to_string()),
                mockito::Matcher::UrlEncoded(
                    "client_secret".to_string(),
                    "worker-secret".to_string(),
                ),
                mockito::Matcher::UrlEncoded("scope".to_string(), "data:read".to_string()),
            ]))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                serde_json::json!({
                    "access_token": jwt1,
                    "expires_in": 3600
                })
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;

        let auth_cfg = ResolvedAuthConfig {
            issuer: server.url(),
            client_id: "etl-worker".to_string(),
            client_secret: Some("worker-secret".to_string()),
            scope: Some("data:read".to_string()),
            ..Default::default()
        };

        let first = fetch_client_credentials_token(&auth_cfg).await.unwrap();
        let second = fetch_client_credentials_token(&auth_cfg).await.unwrap();
        assert_eq!(first.access_token, jwt1);
        assert_eq!(second.access_token, jwt1);
        token_mock.assert_async().await;

        // Short-lived token (expires_in: 10s, inside 60s leeway) triggers re-fetch.
        let mut short_server = mockito::Server::new_async().await;
        let _disc2 = short_server
            .mock("GET", "/.well-known/openid-configuration")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                serde_json::json!({
                    "issuer": short_server.url(),
                    "token_endpoint": format!("{}/oauth/token", short_server.url())
                })
                .to_string(),
            )
            .create_async()
            .await;

        let short_jwt = make_unsigned_jwt(current_unix_timestamp() + 10);
        let short_mock = short_server
            .mock("POST", "/oauth/token")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                serde_json::json!({
                    "access_token": short_jwt,
                    "expires_in": 10
                })
                .to_string(),
            )
            .expect(2)
            .create_async()
            .await;

        let short_cfg = ResolvedAuthConfig {
            issuer: short_server.url(),
            client_id: "short-worker".to_string(),
            client_secret: Some("short-secret".to_string()),
            ..Default::default()
        };
        let _ = fetch_client_credentials_token(&short_cfg).await.unwrap();
        let _ = fetch_client_credentials_token(&short_cfg).await.unwrap();
        short_mock.assert_async().await;
    }
}
