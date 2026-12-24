use crate::auth::jwt_validator::{IdentityTrustLevel, UserContext};
use crate::config::resolver::ResolvedKmsConfig;
use aws_credential_types::provider::ProvideCredentials;
use gcp_auth::TokenProvider;
use reqwest::Client;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

const CLOUD_IAM_CACHE_TTL_SECS: i64 = 300;
const DEFAULT_GCP_TOKENINFO_URL: &str = "https://oauth2.googleapis.com/tokeninfo";

static CLOUD_IAM_CACHE: OnceLock<RwLock<HashMap<String, (i64, UserContext)>>> = OnceLock::new();

fn cloud_iam_cache() -> &'static RwLock<HashMap<String, (i64, UserContext)>> {
    CLOUD_IAM_CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn current_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn is_loopback_endpoint(endpoint: Option<&str>) -> bool {
    let Some(raw) = endpoint.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let Ok(parsed) = reqwest::Url::parse(raw) else {
        return false;
    };
    matches!(
        parsed.host_str(),
        Some("localhost") | Some("127.0.0.1") | Some("::1") | Some("[::1]")
    )
}

/// Validates and normalizes `auth.provider` / `HOLONOMY_IDENTITY_PROVIDER`.
pub fn normalize_identity_provider(raw: &str) -> Result<&'static str, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("oidc") {
        return Ok("oidc");
    }
    if trimmed.eq_ignore_ascii_case("mock") {
        return Ok("mock");
    }
    if trimmed.eq_ignore_ascii_case("aws_iam") {
        return Ok("aws_iam");
    }
    if trimmed.eq_ignore_ascii_case("gcp_iam") {
        return Ok("gcp_iam");
    }
    if trimmed.eq_ignore_ascii_case("declared") {
        return Ok("declared");
    }
    if trimmed.eq_ignore_ascii_case("signed_token") {
        return Ok("signed_token");
    }
    Err(format!(
        "Unsupported identity_provider '{}'. Expected 'oidc', 'aws_iam', 'gcp_iam', 'declared', 'signed_token', or 'mock'.",
        trimmed
    ))
}

fn validate_cloud_iam_url(url_str: &str, label: &str) -> Result<reqwest::Url, String> {
    let parsed_url = reqwest::Url::parse(url_str)
        .map_err(|e| format!("Invalid {} URL '{}': {}", label, url_str, e))?;

    match parsed_url.scheme() {
        "https" => Ok(parsed_url),
        "http" => {
            let is_localhost = matches!(
                parsed_url.host_str(),
                Some("localhost") | Some("127.0.0.1") | Some("::1") | Some("[::1]")
            );
            let allow_insecure = std::env::var("HOLONOMY_ALLOW_INSECURE_ENDPOINTS")
                .or_else(|_| std::env::var("HOLONOMY_ALLOW_INSECURE_JWKS"))
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);

            if is_localhost || allow_insecure {
                Ok(parsed_url)
            } else {
                Err(format!(
                    "Insecure {} HTTP endpoint '{}' is blocked. Use HTTPS, localhost, or set HOLONOMY_ALLOW_INSECURE_ENDPOINTS=true for development.",
                    label, url_str
                ))
            }
        }
        other => Err(format!("Unsupported {} URL scheme: {}", label, other)),
    }
}

async fn cache_insert(key: String, ctx: UserContext, ttl_secs: i64) {
    if ttl_secs <= 0 {
        return;
    }
    let now = current_unix_timestamp();
    let expires_at = now.saturating_add(ttl_secs);
    let mut cache = cloud_iam_cache().write().await;
    cache.retain(|_, (exp, _)| now < *exp);
    cache.insert(key, (expires_at, ctx));
}

fn expand_tilde_path(raw_path: &str) -> PathBuf {
    if let Some(rest) = raw_path.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    if raw_path == "~"
        && let Some(home) = dirs::home_dir()
    {
        return home;
    }
    PathBuf::from(raw_path)
}

/// Normalizes an AWS STS or IAM ARN into deterministic `UserContext` principals.
pub fn parse_aws_arn_principals(arn: &str) -> Result<UserContext, String> {
    let trimmed = arn.trim();
    let parts: Vec<&str> = trimmed.splitn(6, ':').collect();
    if parts.len() != 6 || parts[0] != "arn" || parts[1].is_empty() || parts[5].is_empty() {
        return Err(format!("Invalid AWS IAM caller ARN: '{}'", trimmed));
    }

    let partition = parts[1];
    let account = parts[4];
    let resource = parts[5];

    let mut principals: HashSet<String> = HashSet::new();
    principals.insert(trimmed.to_string());
    let mut email: Option<String> = None;

    if let Some(rest) = resource.strip_prefix("assumed-role/") {
        let segments: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if let Some(role_name) = segments.first() {
            if !account.is_empty() {
                principals.insert(format!(
                    "arn:{}:iam::{}:role/{}",
                    partition, account, role_name
                ));
            }
            principals.insert((*role_name).to_string());
        }
        if segments.len() >= 2 {
            let session_name = segments[1..].join("/");
            principals.insert(session_name.clone());
            if session_name.contains('@') {
                email = Some(session_name);
            }
        }
    } else if let Some(rest) = resource.strip_prefix("role/") {
        if let Some(role_name) = rest.rsplit('/').next().filter(|s| !s.is_empty()) {
            principals.insert(role_name.to_string());
        }
    } else if let Some(rest) = resource.strip_prefix("user/") {
        if let Some(user_name) = rest.rsplit('/').next().filter(|s| !s.is_empty()) {
            principals.insert(user_name.to_string());
            if user_name.contains('@') {
                email = Some(user_name.to_string());
            }
        }
    } else if let Some(rest) = resource.strip_prefix("federated-user/")
        && !rest.trim().is_empty()
    {
        principals.insert(rest.trim().to_string());
    }

    let mut principals_vec: Vec<String> = principals.into_iter().collect();
    principals_vec.sort();

    Ok(UserContext {
        sub: Some(trimmed.to_string()),
        client_id: None,
        email,
        principals: principals_vec,
        trust_level: IdentityTrustLevel::CloudIam,
        allowed_purposes: None,
        token_lifetime_secs: None,
        extra: HashMap::new(),
    })
}

/// Resolves caller identity from an existing AWS STS client with optional short-TTL caching.
pub async fn resolve_aws_iam_identity_with_client(
    sts_client: &aws_sdk_sts::Client,
    cache_key: Option<&str>,
) -> Result<UserContext, String> {
    resolve_aws_iam_identity_with_client_ttl(sts_client, cache_key, CLOUD_IAM_CACHE_TTL_SECS).await
}

async fn resolve_aws_iam_identity_with_client_ttl(
    sts_client: &aws_sdk_sts::Client,
    cache_key: Option<&str>,
    ttl_secs: i64,
) -> Result<UserContext, String> {
    if let Some(key) = cache_key {
        let now = current_unix_timestamp();
        let cache = cloud_iam_cache().read().await;
        if let Some((expires_at, ctx)) = cache.get(key)
            && now < *expires_at
        {
            return Ok(ctx.clone());
        }
    }

    let resp = sts_client
        .get_caller_identity()
        .send()
        .await
        .map_err(|e| {
            format!(
                "AWS IAM identity resolution failed (sts:GetCallerIdentity): {}. Are you logged in? Try 'aws sso login' or check AWS credentials.",
                e
            )
        })?;

    let arn = resp
        .arn()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "AWS IAM identity resolution failed: sts:GetCallerIdentity response missing ARN"
                .to_string()
        })?;

    let mut ctx = parse_aws_arn_principals(arn)?;
    if let Some(account) = resp.account().map(str::trim).filter(|s| !s.is_empty()) {
        ctx.extra.insert(
            "aws_account".to_string(),
            serde_json::Value::String(account.to_string()),
        );
    }
    if let Some(user_id) = resp.user_id().map(str::trim).filter(|s| !s.is_empty()) {
        ctx.extra.insert(
            "aws_user_id".to_string(),
            serde_json::Value::String(user_id.to_string()),
        );
    }

    if let Some(key) = cache_key {
        cache_insert(key.to_string(), ctx.clone(), ttl_secs).await;
    }

    Ok(ctx)
}

/// Resolves AWS IAM caller identity via `sts:GetCallerIdentity` using ambient AWS SDK credentials.
pub async fn resolve_aws_iam_identity(
    sts_endpoint_override: Option<&str>,
) -> Result<UserContext, String> {
    let env_endpoint = std::env::var("HOLONOMY_STS_ENDPOINT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let effective_endpoint = sts_endpoint_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(env_endpoint);

    if let Some(ref ep) = effective_endpoint {
        validate_cloud_iam_url(ep, "AWS STS")?;
    }

    let region_provider = aws_config::meta::region::RegionProviderChain::default_provider()
        .or_else(aws_config::Region::new("us-east-1"));
    let mut loader =
        aws_config::defaults(aws_config::BehaviorVersion::latest()).region(region_provider);
    if let Some(ref ep) = effective_endpoint {
        loader = loader.endpoint_url(ep);
    }

    let aws_cfg = loader.load().await;
    let (ttl_secs, resolved_creds) = if let Some(provider) = aws_cfg.credentials_provider() {
        let creds = provider.provide_credentials().await.map_err(|e| {
            format!(
                "AWS IAM identity resolution failed (credentials): {}. Are you logged in? Try 'aws sso login' or check AWS credentials.",
                e
            )
        })?;
        let ttl = match creds.expiry() {
            Some(exp) => exp
                .duration_since(SystemTime::now())
                .map(|d| (d.as_secs() as i64).clamp(0, CLOUD_IAM_CACHE_TTL_SECS))
                .unwrap_or(0),
            None => CLOUD_IAM_CACHE_TTL_SECS,
        };
        (ttl, Some(creds))
    } else {
        (CLOUD_IAM_CACHE_TTL_SECS, None)
    };

    let sts_client = aws_sdk_sts::Client::new(&aws_cfg);

    let cache_key = if is_loopback_endpoint(effective_endpoint.as_deref()) || ttl_secs <= 0 {
        None
    } else if let Some(ref creds) = resolved_creds {
        let endpoint_part = effective_endpoint.as_deref().unwrap_or("default");
        Some(format!(
            "aws_iam:{}",
            sha256_hex(&format!(
                "{}|{}|{}",
                endpoint_part,
                creds.access_key_id(),
                creds.session_token().unwrap_or("")
            ))
        ))
    } else {
        None
    };

    resolve_aws_iam_identity_with_client_ttl(&sts_client, cache_key.as_deref(), ttl_secs).await
}

/// Normalizes a Google OAuth2 tokeninfo payload into verified `UserContext` principals.
pub fn parse_gcp_tokeninfo_principals(payload: &serde_json::Value) -> Result<UserContext, String> {
    let email = payload
        .get("email")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if email.is_some() {
        let is_verified = match payload.get("email_verified") {
            Some(serde_json::Value::Bool(b)) => *b,
            Some(serde_json::Value::String(s)) => s.trim().eq_ignore_ascii_case("true"),
            _ => false,
        };
        if !is_verified {
            return Err(
                "GCP IAM tokeninfo rejected unverified email (email_verified must be true)"
                    .to_string(),
            );
        }
    }
    let sub = payload
        .get("sub")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if email.is_none() && sub.is_none() {
        return Err("GCP IAM tokeninfo response missing verified email or sub".to_string());
    }

    let mut principals: HashSet<String> = HashSet::new();
    if let Some(ref e) = email {
        principals.insert(e.clone());
    }
    if let Some(ref s) = sub {
        principals.insert(s.clone());
    }

    let mut principals_vec: Vec<String> = principals.into_iter().collect();
    principals_vec.sort();

    Ok(UserContext {
        sub: sub.or_else(|| email.clone()),
        client_id: None,
        email,
        principals: principals_vec,
        trust_level: IdentityTrustLevel::CloudIam,
        allowed_purposes: None,
        token_lifetime_secs: None,
        extra: HashMap::new(),
    })
}

async fn resolve_gcp_access_token(
    token_override: Option<&str>,
    token_file_path: Option<&str>,
) -> Result<String, String> {
    const SCOPES: &[&str] = &["https://www.googleapis.com/auth/userinfo.email"];

    if let Some(raw) = token_override.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.starts_with('{') {
            let sa = gcp_auth::CustomServiceAccount::from_json(raw).map_err(|e| {
                format!(
                    "GCP IAM identity failed parsing service account JSON: {}",
                    e
                )
            })?;
            let tok = sa
                .token(SCOPES)
                .await
                .map_err(|e| format!("GCP IAM identity failed fetching SA token: {}", e))?;
            return Ok(tok.as_str().to_string());
        }
        let expanded = expand_tilde_path(raw);
        if expanded.is_file() {
            let content = std::fs::read_to_string(&expanded).map_err(|e| {
                format!(
                    "GCP IAM identity failed reading credential file {:?}: {}",
                    expanded, e
                )
            })?;
            return resolve_gcp_token_from_file_content(&content, SCOPES).await;
        }
        return Ok(raw.to_string());
    }

    if let Some(raw_path) = token_file_path.map(str::trim).filter(|s| !s.is_empty()) {
        let expanded = expand_tilde_path(raw_path);
        let content = std::fs::read_to_string(&expanded).map_err(|e| {
            format!(
                "GCP IAM identity failed reading token file {:?}: {}",
                expanded, e
            )
        })?;
        return resolve_gcp_token_from_file_content(&content, SCOPES).await;
    }

    let provider = gcp_auth::provider().await.map_err(|e| {
        format!(
            "GCP IAM identity resolution failed: {}. Try 'gcloud auth application-default login'.",
            e
        )
    })?;
    let tok = provider.token(SCOPES).await.map_err(|e| {
        format!(
            "GCP IAM identity resolution failed: {}. Try 'gcloud auth application-default login'.",
            e
        )
    })?;
    Ok(tok.as_str().to_string())
}

async fn resolve_gcp_token_from_file_content(
    content: &str,
    scopes: &[&str],
) -> Result<String, String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("GCP IAM credential file is empty".to_string());
    }
    if trimmed.starts_with('{') {
        let sa = gcp_auth::CustomServiceAccount::from_json(trimmed).map_err(|e| {
            format!(
                "GCP IAM identity failed parsing service account file: {}",
                e
            )
        })?;
        let tok = sa
            .token(scopes)
            .await
            .map_err(|e| format!("GCP IAM identity failed fetching SA token: {}", e))?;
        return Ok(tok.as_str().to_string());
    }
    Ok(trimmed.to_string())
}

/// Resolves GCP IAM caller identity from active ADC or explicit credentials via Google tokeninfo.
pub async fn resolve_gcp_iam_identity(
    token_override: Option<&str>,
    token_file_path: Option<&str>,
    tokeninfo_endpoint_override: Option<&str>,
) -> Result<UserContext, String> {
    let access_token = resolve_gcp_access_token(token_override, token_file_path).await?;

    let env_endpoint = std::env::var("HOLONOMY_GCP_TOKENINFO_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let endpoint = tokeninfo_endpoint_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(env_endpoint)
        .unwrap_or_else(|| DEFAULT_GCP_TOKENINFO_URL.to_string());

    validate_cloud_iam_url(&endpoint, "GCP tokeninfo")?;

    let cache_key = if is_loopback_endpoint(Some(&endpoint)) {
        None
    } else {
        Some(format!(
            "gcp_iam:{}",
            sha256_hex(&format!("{}\0{}", endpoint, access_token))
        ))
    };

    if let Some(ref key) = cache_key {
        let now = current_unix_timestamp();
        let cache = cloud_iam_cache().read().await;
        if let Some((expires_at, ctx)) = cache.get(key)
            && now < *expires_at
        {
            return Ok(ctx.clone());
        }
    }

    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("Failed to build HTTP client for GCP IAM identity: {}", e))?;

    let resp = client
        .post(&endpoint)
        .form(&[("access_token", access_token.as_str())])
        .send()
        .await
        .map_err(|e| format!("GCP IAM tokeninfo request failed: {}", e))?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format!(
            "GCP IAM tokeninfo rejected credentials ({}): {}. Try 'gcloud auth application-default login'.",
            status, body
        ));
    }

    let payload: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Failed to parse GCP IAM tokeninfo response: {}", e))?;

    let ctx = parse_gcp_tokeninfo_principals(&payload)?;

    let expires_in = payload.get("expires_in").and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
    });
    let ttl_secs = expires_in
        .map(|s| s.clamp(0, CLOUD_IAM_CACHE_TTL_SECS))
        .unwrap_or(CLOUD_IAM_CACHE_TTL_SECS);

    if let Some(key) = cache_key {
        cache_insert(key, ctx.clone(), ttl_secs).await;
    }

    Ok(ctx)
}

/// Dispatches Cloud IAM identity resolution for `aws_iam` or `gcp_iam` providers.
pub async fn resolve_cloud_iam_identity(
    provider: &str,
    kms_cfg: &ResolvedKmsConfig,
) -> Result<UserContext, String> {
    let trimmed = provider.trim();
    if trimmed.eq_ignore_ascii_case("aws_iam") {
        return resolve_aws_iam_identity(None).await;
    }
    if trimmed.eq_ignore_ascii_case("gcp_iam") {
        let token_override = Some(kms_cfg.credential.as_str()).filter(|s| !s.trim().is_empty());
        let token_file_path =
            Some(kms_cfg.token_file_path.as_str()).filter(|s| !s.trim().is_empty());
        return resolve_gcp_iam_identity(token_override, token_file_path, None).await;
    }

    Err(format!(
        "Unsupported Cloud IAM identity provider '{}'. Expected 'aws_iam' or 'gcp_iam'.",
        trimmed
    ))
}
