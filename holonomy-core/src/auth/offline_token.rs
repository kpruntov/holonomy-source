use crate::auth::jwt_validator::{IdentityTrustLevel, UserContext, clean_bearer_token};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const OFFLINE_TOKEN_ALG: &str = "EdDSA";
pub const OFFLINE_TOKEN_TYP: &str = "holonomy-passport+jwt";
pub const DEFAULT_OFFLINE_TOKEN_TTL_SECS: i64 = 7 * 86_400;
pub const MAX_OFFLINE_TOKEN_TTL_SECS: i64 = 90 * 86_400;
pub const CLOCK_SKEW_LEEWAY_SECS: i64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OfflineTokenClaims {
    pub sub: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_purposes: Option<Vec<String>>,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PassportHeader {
    alg: String,
    typ: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    crit: Option<Vec<String>>,
}

fn validate_allowed_purposes(allowed_purposes: Option<&[String]>) -> Result<(), String> {
    if let Some(list) = allowed_purposes {
        for item in list {
            if item.trim() == "*" {
                return Err(
                    "Wildcard '*' is not permitted in offline credential allowed_purposes"
                        .to_string(),
                );
            }
        }
    }
    Ok(())
}

/// Issues a compact EdDSA JWT (`holonomy-passport+jwt`) signed with a 32-byte Ed25519 seed.
pub fn issue_offline_token(
    claims: &OfflineTokenClaims,
    signing_key_bytes: &[u8; 32],
) -> Result<String, String> {
    if claims.sub.trim().is_empty() {
        return Err("Offline credential 'sub' claim must be non-empty".to_string());
    }
    if claims.iat <= 0 {
        return Err("Offline credential 'iat' claim must be a positive Unix timestamp".to_string());
    }
    if claims.exp <= claims.iat {
        return Err(
            "Offline credential 'exp' claim must be strictly greater than 'iat'".to_string(),
        );
    }
    let lifetime = claims.exp - claims.iat;
    if !(1..=MAX_OFFLINE_TOKEN_TTL_SECS).contains(&lifetime) {
        return Err(format!(
            "Offline credential lifetime {}s exceeds allowed range (1..={}s)",
            lifetime, MAX_OFFLINE_TOKEN_TTL_SECS
        ));
    }
    validate_allowed_purposes(claims.allowed_purposes.as_deref())?;

    let header = PassportHeader {
        alg: OFFLINE_TOKEN_ALG.to_string(),
        typ: OFFLINE_TOKEN_TYP.to_string(),
        crit: None,
    };
    let header_json = serde_json::to_vec(&header)
        .map_err(|e| format!("Failed to serialize passport header: {}", e))?;
    let payload_json = serde_json::to_vec(claims)
        .map_err(|e| format!("Failed to serialize passport claims: {}", e))?;

    let header_b64 = URL_SAFE_NO_PAD.encode(header_json);
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
    let signing_input = format!("{}.{}", header_b64, payload_b64);

    let signing_key = SigningKey::from_bytes(signing_key_bytes);
    let signature: Signature = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());

    Ok(format!("{}.{}", signing_input, sig_b64))
}

/// Verifies an offline EdDSA passport token against a hex-encoded 32-byte `[auth] public_key`.
pub fn verify_offline_token(token: &str, auth_public_key_hex: &str) -> Result<UserContext, String> {
    let key_bytes = decode_ed25519_public_key_hex(auth_public_key_hex)?;
    verify_offline_token_at(token, &key_bytes, chrono::Utc::now().timestamp())
}

/// Decodes a hex-encoded 32-byte Ed25519 verifying key.
pub fn decode_ed25519_public_key_hex(hex_key: &str) -> Result<[u8; 32], String> {
    let decoded = hex::decode(hex_key.trim())
        .map_err(|e| format!("Invalid [auth] public_key hex encoding: {}", e))?;
    let key_bytes: [u8; 32] = decoded
        .try_into()
        .map_err(|_| "[auth] public_key must be exactly 32 bytes (64 hex chars)".to_string())?;
    Ok(key_bytes)
}

/// Verifies an offline EdDSA passport token at an explicit Unix timestamp (seconds).
pub fn verify_offline_token_at(
    token: &str,
    auth_public_key_bytes: &[u8; 32],
    now_ts: i64,
) -> Result<UserContext, String> {
    let cleaned = clean_bearer_token(token);
    if cleaned.is_empty() {
        return Err("Offline credential token is empty".to_string());
    }

    let mut parts = cleaned.split('.');
    let header_b64 = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Invalid offline credential: missing header segment".to_string())?;
    let payload_b64 = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Invalid offline credential: missing payload segment".to_string())?;
    let sig_b64 = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Invalid offline credential: missing signature segment".to_string())?;
    if parts.next().is_some() {
        return Err(
            "Invalid offline credential: expected exactly 3 dot-separated segments".to_string(),
        );
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|e| format!("Invalid offline credential header base64url: {}", e))?;
    let header: PassportHeader = serde_json::from_slice(&header_bytes)
        .map_err(|e| format!("Invalid offline credential header JSON: {}", e))?;

    if header.crit.is_some() {
        return Err("Offline credential header contains unsupported 'crit' extension".to_string());
    }
    if header.alg != OFFLINE_TOKEN_ALG {
        return Err(format!(
            "Unsupported offline credential algorithm '{}'; expected '{}'",
            header.alg, OFFLINE_TOKEN_ALG
        ));
    }
    if header.typ != OFFLINE_TOKEN_TYP {
        return Err(format!(
            "Unsupported offline credential type '{}'; expected '{}'",
            header.typ, OFFLINE_TOKEN_TYP
        ));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|e| format!("Invalid offline credential signature base64url: {}", e))?;
    let signature = Signature::from_slice(&sig_bytes)
        .map_err(|_| "Invalid offline credential signature length".to_string())?;
    let verifying_key = VerifyingKey::from_bytes(auth_public_key_bytes)
        .map_err(|_| "Invalid [auth] public_key bytes".to_string())?;

    let signing_input = format!("{}.{}", header_b64, payload_b64);
    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| "Offline credential signature verification failed".to_string())?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| format!("Invalid offline credential payload base64url: {}", e))?;
    let claims: OfflineTokenClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("Invalid offline credential payload JSON: {}", e))?;

    let sub = claims.sub.trim();
    if sub.is_empty() {
        return Err("Offline credential 'sub' claim must be non-empty".to_string());
    }
    if claims.iat <= 0 {
        return Err("Offline credential 'iat' claim must be a positive Unix timestamp".to_string());
    }
    let lifetime = claims
        .exp
        .checked_sub(claims.iat)
        .ok_or_else(|| "Offline credential timestamp overflow computing lifetime".to_string())?;
    if lifetime <= 0 {
        return Err(
            "Offline credential 'exp' claim must be strictly greater than 'iat'".to_string(),
        );
    }
    if lifetime > MAX_OFFLINE_TOKEN_TTL_SECS {
        return Err(format!(
            "Offline credential lifetime {}s exceeds maximum allowed {}s (90 days)",
            lifetime, MAX_OFFLINE_TOKEN_TTL_SECS
        ));
    }
    let max_iat = now_ts
        .checked_add(CLOCK_SKEW_LEEWAY_SECS)
        .ok_or_else(|| "Clock skew timestamp overflow".to_string())?;
    if claims.iat > max_iat {
        return Err("Offline credential 'iat' timestamp is in the future".to_string());
    }
    if now_ts >= claims.exp {
        return Err("Offline credential has expired".to_string());
    }
    validate_allowed_purposes(claims.allowed_purposes.as_deref())?;

    let mut principal_set = HashSet::new();
    principal_set.insert(sub.to_string());
    for role in claims.roles {
        let trimmed = role.trim();
        if !trimmed.is_empty() {
            principal_set.insert(trimmed.to_string());
        }
    }
    let mut principals: Vec<String> = principal_set.into_iter().collect();
    principals.sort();

    Ok(UserContext {
        sub: Some(sub.to_string()),
        client_id: None,
        email: None,
        principals,
        trust_level: IdentityTrustLevel::OfflineSigned,
        allowed_purposes: claims.allowed_purposes,
        token_lifetime_secs: Some(lifetime),
        extra: HashMap::new(),
    })
}

/// Checks whether the caller's credential `allowed_purposes` permits the requested business purpose.
///
/// - `None` permits any policy-valid purpose.
/// - `Some([])` denies all purposes fail-closed.
/// - Matching is trimmed, case-insensitive exact string equality with no wildcard support.
pub fn check_purpose_allowed(user_ctx: &UserContext, purpose: Option<&str>) -> Result<(), String> {
    let Some(allowed) = user_ctx.allowed_purposes.as_deref() else {
        return Ok(());
    };
    if allowed.is_empty() {
        return Err(
            "Credential has empty allowed_purposes list; all purposes are denied".to_string(),
        );
    }
    let requested = purpose
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "Credential restricts allowed_purposes, but no business purpose was provided"
                .to_string()
        })?;

    let matched = allowed.iter().any(|entry| {
        let candidate = entry.trim();
        !candidate.is_empty() && candidate != "*" && candidate.eq_ignore_ascii_case(requested)
    });

    if matched {
        Ok(())
    } else {
        Err(format!(
            "Business purpose '{}' is not permitted by credential allowed_purposes",
            requested
        ))
    }
}
