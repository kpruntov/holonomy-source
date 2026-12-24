// @trace TASK-069
// @trace FR-009
// @trace TASK-097

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, errors::ErrorKind};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tokio::sync::RwLock;

/// Explicit cryptographic trust level attached to every resolved caller `UserContext` for audit attribution.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum IdentityTrustLevel {
    Declared,
    OfflineSigned,
    CloudIam,
    VerifiedIdp,
    #[default]
    Mock,
}

impl IdentityTrustLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            IdentityTrustLevel::Declared => "declared",
            IdentityTrustLevel::OfflineSigned => "offline_signed",
            IdentityTrustLevel::CloudIam => "cloud_iam",
            IdentityTrustLevel::VerifiedIdp => "verified_idp",
            IdentityTrustLevel::Mock => "mock",
        }
    }
}

// @trace TASK-093
/// Identity attributes mapped to the local user context structure
#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct UserContext {
    pub sub: Option<String>,
    pub client_id: Option<String>,
    pub email: Option<String>,
    pub principals: Vec<String>,
    pub trust_level: IdentityTrustLevel,
    pub allowed_purposes: Option<Vec<String>>,
    pub token_lifetime_secs: Option<i64>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl<'de> Deserialize<'de> for UserContext {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawContext {
            sub: Option<String>,
            client_id: Option<String>,
            email: Option<String>,
            #[serde(default)]
            principals: Vec<String>,
            #[serde(default)]
            groups: Vec<String>,
            #[serde(default)]
            roles: Vec<String>,
            #[serde(default)]
            trust_level: Option<IdentityTrustLevel>,
            #[serde(default)]
            allowed_purposes: Option<Vec<String>>,
            #[serde(default)]
            token_lifetime_secs: Option<i64>,
            #[serde(flatten)]
            extra: HashMap<String, serde_json::Value>,
        }

        let raw = RawContext::deserialize(deserializer)?;
        let mut principals = std::collections::HashSet::new();

        if let Some(ref sub) = raw.sub {
            principals.insert(sub.clone());
        }
        if let Some(ref client_id) = raw.client_id {
            principals.insert(client_id.clone());
        }
        for p in raw.principals {
            principals.insert(p);
        }

        for g in raw.groups {
            principals.insert(g);
        }
        for r in raw.roles {
            principals.insert(r);
        }

        if let Some(realm_access) = raw.extra.get("realm_access")
            && let Some(roles) = realm_access.get("roles")
            && let Some(arr) = roles.as_array()
        {
            for v in arr {
                if let Some(s) = v.as_str() {
                    principals.insert(s.to_string());
                }
            }
        }

        let mut principals_vec: Vec<String> = principals.into_iter().collect();
        principals_vec.sort();

        Ok(UserContext {
            sub: raw.sub,
            client_id: raw.client_id,
            email: raw.email,
            principals: principals_vec,
            trust_level: raw.trust_level.unwrap_or(IdentityTrustLevel::VerifiedIdp),
            allowed_purposes: raw.allowed_purposes,
            token_lifetime_secs: raw.token_lifetime_secs,
            extra: raw.extra,
        })
    }
}

impl UserContext {
    pub fn identity(&self) -> String {
        if let Some(sub) = &self.sub {
            sub.clone()
        } else if let Some(client_id) = &self.client_id {
            client_id.clone()
        } else {
            "unknown".to_string()
        }
    }
}

/// Trims surrounding whitespace and strips any leading `Bearer ` prefix.
pub fn clean_bearer_token(token: &str) -> &str {
    let trimmed = token.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
        trimmed[7..].trim()
    } else {
        trimmed
    }
}

/// Decodes the JSON payload of a 3-segment JWT without verifying its signature.
pub fn decode_unverified_claims(token: &str) -> Option<serde_json::Value> {
    let cleaned = clean_bearer_token(token);
    let mut parts = cleaned.split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let decoded = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    serde_json::from_slice(&decoded).ok()
}

#[derive(Debug, Deserialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Jwk {
    pub kid: String,
    pub kty: String,
    pub alg: Option<String>,
    pub n: Option<String>,
    pub e: Option<String>,
}

pub struct JwtValidator {
    pub jwks_url: String,
    pub client: Client,
    pub audience: String,
    pub issuer: String,
    jwks_cache: RwLock<HashMap<String, Jwk>>,
}

impl JwtValidator {
    pub fn new(jwks_url: String, audience: String, issuer: String) -> Self {
        Self {
            jwks_url,
            client: Client::new(),
            audience,
            issuer,
            jwks_cache: RwLock::new(HashMap::new()),
        }
    }

    async fn fetch_jwks(&self) -> Result<(), String> {
        let jwks: Jwks = if self.jwks_url.starts_with("file://") {
            let path = self.jwks_url.trim_start_matches("file://");
            let content = std::fs::read_to_string(path)
                .map_err(|e| format!("Failed to read JWKS file: {}", e))?;
            serde_json::from_str(&content)
                .map_err(|e| format!("Failed to parse local JWKS: {}", e))?
        } else {
            let parsed_url = reqwest::Url::parse(&self.jwks_url)
                .map_err(|e| format!("Invalid JWKS URL: {}", e))?;
            if parsed_url.scheme() == "http" {
                let is_localhost = matches!(
                    parsed_url.host_str(),
                    Some("localhost") | Some("127.0.0.1") | Some("::1") | Some("[::1]")
                );
                let allow_insecure = std::env::var("HOLONOMY_ALLOW_INSECURE_JWKS")
                    .map(|v| v.to_lowercase() == "true")
                    .unwrap_or(false);

                if !is_localhost && !allow_insecure {
                    return Err("Insecure JWKS fetching is blocked. Use HTTPS or set HOLONOMY_ALLOW_INSECURE_JWKS=true for development.".to_string());
                }
            } else if parsed_url.scheme() != "https" {
                return Err(format!(
                    "Unsupported JWKS URL scheme: {}",
                    parsed_url.scheme()
                ));
            }

            self.client
                .get(&self.jwks_url)
                .send()
                .await
                .map_err(|e| format!("Failed to fetch JWKS: {}", e))?
                .json()
                .await
                .map_err(|e| format!("Failed to parse JWKS: {}", e))?
        };

        let mut cache = self.jwks_cache.write().await;
        for key in jwks.keys {
            cache.insert(key.kid.clone(), key);
        }
        Ok(())
    }

    pub async fn validate_token(&self, token: &str) -> Result<UserContext, String> {
        let cleaned = clean_bearer_token(token);
        if cleaned.is_empty() {
            return Err(
                "Invalid JWT: received empty token. Run 'holonomy auth login', set HOLONOMY_JWT, or configure HOLONOMY_CLIENT_SECRET."
                    .to_string(),
            );
        }
        if cleaned.starts_with('{') {
            return Err(
                "Invalid JWT: received a JSON object instead of a raw JWT string. Omit user_context so Holonomy reads ~/.holonomy/credentials automatically (or upgrade holonomy to >=0.1.7)."
                    .to_string(),
            );
        }
        let segment_count = cleaned.split('.').count();
        if segment_count != 3 {
            return Err(format!(
                "Invalid JWT: expected 3 dot-separated segments (header.payload.signature), got {} segment(s). If you passed a literal role name (e.g. user_context='data-sci-role'), omit user_context to use your logged-in OIDC token (use assumed_role=... to pick a role), or set identity_provider='mock' for local dev.",
                segment_count
            ));
        }

        let header = decode_header(cleaned).map_err(|e| format!("Invalid JWT header: {}", e))?;
        let kid = header
            .kid
            .ok_or_else(|| "JWT header missing 'kid'".to_string())?;

        // Check cache first
        let mut jwk_opt = {
            let cache = self.jwks_cache.read().await;
            cache.get(&kid).cloned()
        };

        // If not found, fetch JWKS and check again
        if jwk_opt.is_none() {
            self.fetch_jwks().await?;
            let cache = self.jwks_cache.read().await;
            jwk_opt = cache.get(&kid).cloned();
        }

        let jwk = match jwk_opt {
            Some(k) => k,
            None => {
                let mut available_kids: Vec<String> = {
                    let cache = self.jwks_cache.read().await;
                    cache.keys().cloned().collect()
                };
                available_kids.sort();
                return Err(format!(
                    "Key ID '{}' not found in JWKS (jwks_url='{}', issuer='{}', available_kids={:?})",
                    kid, self.jwks_url, self.issuer, available_kids
                ));
            }
        };

        if jwk.kty != "RSA" {
            return Err("Only RSA keys are supported".to_string());
        }

        let n = jwk
            .n
            .as_ref()
            .ok_or_else(|| "JWK missing 'n'".to_string())?;
        let e = jwk
            .e
            .as_ref()
            .ok_or_else(|| "JWK missing 'e'".to_string())?;

        let decoding_key = DecodingKey::from_rsa_components(n, e)
            .map_err(|err| format!("Failed to build decoding key: {}", err))?;

        // Support both RS256 and whatever is specified in the JWK if needed. Default to RS256
        let alg = match jwk.alg.as_deref() {
            Some("RS384") => Algorithm::RS384,
            Some("RS512") => Algorithm::RS512,
            _ => Algorithm::RS256,
        };

        let mut validation = Validation::new(alg);
        if !self.audience.is_empty() {
            validation.set_audience(&[&self.audience]);
        } else {
            validation.validate_aud = false;
        }
        let issuer_trimmed = self.issuer.trim().trim_end_matches('/');
        let issuer_with_slash = format!("{}/", issuer_trimmed);
        validation.set_issuer(&[issuer_trimmed, issuer_with_slash.as_str()]);

        let token_data = decode::<UserContext>(cleaned, &decoding_key, &validation).map_err(|err| {
            let unverified = decode_unverified_claims(cleaned);
            match err.kind() {
                ErrorKind::InvalidIssuer => {
                    let actual_iss = unverified
                        .as_ref()
                        .and_then(|c| c.get("iss"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("<missing>");
                    format!(
                        "JWT validation failed: issuer mismatch (expected '{}', got '{}')",
                        issuer_trimmed, actual_iss
                    )
                }
                ErrorKind::InvalidAudience => {
                    let actual_aud = unverified
                        .as_ref()
                        .and_then(|c| c.get("aud"))
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "<missing>".to_string());
                    format!(
                        "JWT validation failed: audience mismatch (expected '{}', got {})",
                        self.audience, actual_aud
                    )
                }
                ErrorKind::ExpiredSignature => {
                    "JWT validation failed: access token has expired. Run 'holonomy auth login' or enable refresh tokens (offline_access) for silent renewal.".to_string()
                }
                _ => format!("JWT validation failed: {}", err),
            }
        })?;

        let mut ctx = token_data.claims;
        ctx.trust_level = IdentityTrustLevel::VerifiedIdp;
        if ctx.token_lifetime_secs.is_none()
            && let Some(iat) = ctx.extra.get("iat").and_then(|v| v.as_i64())
            && let Some(exp) = ctx.extra.get("exp").and_then(|v| v.as_i64())
        {
            ctx.token_lifetime_secs = Some(exp.saturating_sub(iat));
        }
        Ok(ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::jwt_validator::JwtValidator;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde_json::json;

    #[tokio::test]
    async fn test_missing_kid_error_includes_url_issuer_and_available_kids() {
        let dir = tempfile::tempdir().unwrap();
        let jwks_path = dir.path().join("jwks.json");
        std::fs::write(
            &jwks_path,
            serde_json::to_string(&json!({
                "keys": [
                    {"kid": "kid-b", "kty": "RSA", "alg": "RS256", "n": "AQAB", "e": "AQAB"},
                    {"kid": "kid-a", "kty": "RSA", "alg": "RS256", "n": "AQAB", "e": "AQAB"}
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let jwks_url = format!("file://{}", jwks_path.display());
        let validator = JwtValidator::new(
            jwks_url.clone(),
            "aud".to_string(),
            "https://issuer.example".to_string(),
        );
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some("missing-kid".to_string());
        let token = encode(
            &header,
            &json!({"sub": "alice", "exp": 4102444800i64}),
            &EncodingKey::from_secret(b"secret"),
        )
        .unwrap();
        let err = validator.validate_token(&token).await.unwrap_err();
        assert!(err.contains("missing-kid"), "err={err}");
        assert!(err.contains(&jwks_url), "err={err}");
        assert!(err.contains("https://issuer.example"), "err={err}");
        assert!(err.contains("kid-a") && err.contains("kid-b"), "err={err}");
    }
}
