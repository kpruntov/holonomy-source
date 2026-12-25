// @trace TASK-028
// @trace TASK-128
// @trace TASK-130
use super::Configuration;
pub use crate::local_kms::expand_tilde as expand_tilde_path;
use std::collections::HashMap;
use std::env;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;
use zeroize::Zeroize;
use zeroize::ZeroizeOnDrop;

/// The fully resolved configuration structure (no Option fields).
#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop, Default)]
pub struct ResolvedConfiguration {
    pub kms: ResolvedKmsConfig,
    pub policy: ResolvedPolicyConfig,
    pub storage: ResolvedStorageConfig,
    pub auth: ResolvedAuthConfig,
    pub telemetry: ResolvedTelemetryConfig,
    pub license: ResolvedLicenseConfig,
}

#[derive(Debug, Clone, Zeroize, Default)]
pub struct ResolvedLicenseConfig {
    pub key: Option<String>,
}

#[derive(Clone, Zeroize, Default)]
#[zeroize(drop)]
pub struct ResolvedFallbackKmsConfig {
    pub provider: String,
    pub key_id: String,
    pub key_file: String,
    pub key_dir: String,
    pub endpoint: String,
    pub region: String,
    pub token_file_path: String,
    pub credential: String,
}

impl fmt::Debug for ResolvedFallbackKmsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedFallbackKmsConfig")
            .field("provider", &self.provider)
            .field("key_id", &"<REDACTED>")
            .field("key_file", &"<REDACTED>")
            .field("key_dir", &self.key_dir)
            .field("endpoint", &"<REDACTED>")
            .field("region", &self.region)
            .field("token_file_path", &self.token_file_path)
            .field("credential", &"<REDACTED>")
            .finish()
    }
}

#[derive(Clone, Default)]
pub struct ResolvedKmsConfig {
    pub provider: String,
    pub endpoint: String,
    pub key_id: String,
    pub region: String,
    pub token_file_path: String,
    pub credential: String,
    pub key_file: String,
    pub key_dir: String,
    pub dek_cache_ttl_secs: u64,
    pub key_aliases: HashMap<String, String>,
    pub fallback_providers: Vec<ResolvedFallbackKmsConfig>,
}

impl Zeroize for ResolvedKmsConfig {
    fn zeroize(&mut self) {
        self.provider.zeroize();
        self.endpoint.zeroize();
        self.key_id.zeroize();
        self.region.zeroize();
        self.token_file_path.zeroize();
        self.credential.zeroize();
        self.key_file.zeroize();
        self.key_dir.zeroize();
        self.key_aliases.clear();
        self.fallback_providers.zeroize();
    }
}

impl Drop for ResolvedKmsConfig {
    fn drop(&mut self) {
        self.zeroize();
    }
}

// Manually implement Debug to redact sensitive fields if any
impl fmt::Debug for ResolvedKmsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedKmsConfig")
            .field("provider", &self.provider)
            .field("endpoint", &"<REDACTED>")
            .field("key_id", &"<REDACTED>")
            .field("region", &self.region)
            .field("token_file_path", &self.token_file_path)
            .field("credential", &"<REDACTED>")
            .field("key_file", &"<REDACTED>")
            .field("key_dir", &self.key_dir)
            .field("dek_cache_ttl_secs", &self.dek_cache_ttl_secs)
            .field("key_aliases_count", &self.key_aliases.len())
            .field("fallback_providers", &self.fallback_providers)
            .finish()
    }
}

#[derive(Clone, Zeroize, Default)]
pub struct ResolvedPolicyConfig {
    pub central_bucket: String,
    pub cache_ttl_secs: u64,
    pub cache_ttl_hours: u32,
    pub hash_salt: String,
    pub public_key: String,
    pub allow_unsigned_local: bool,
}

impl fmt::Debug for ResolvedPolicyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedPolicyConfig")
            .field("central_bucket", &self.central_bucket)
            .field("cache_ttl_secs", &self.cache_ttl_secs)
            .field("cache_ttl_hours", &self.cache_ttl_hours)
            .field("hash_salt", &"<REDACTED>")
            .field("public_key", &self.public_key)
            .field("allow_unsigned_local", &self.allow_unsigned_local)
            .finish()
    }
}

#[derive(Debug, Clone, Zeroize, Default)]
pub struct ResolvedStorageConfig {
    pub endpoint: String,
    pub region: String,
}

// @trace TASK-133
#[derive(Clone, Zeroize, Default)]
pub struct ResolvedAuthConfig {
    pub provider: String,
    pub jwks_url: String,
    pub audience: String,
    pub issuer: String,
    pub client_id: String,
    pub credential_file: Option<String>,
    pub client_secret: Option<String>,
    pub scope: Option<String>,
    pub public_key: String,
}

impl fmt::Debug for ResolvedAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedAuthConfig")
            .field("provider", &self.provider)
            .field("jwks_url", &self.jwks_url)
            .field("audience", &self.audience)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("credential_file", &self.credential_file)
            .field(
                "client_secret",
                &if self.client_secret.is_some() {
                    "<REDACTED>"
                } else {
                    "None"
                },
            )
            .field("scope", &self.scope)
            .field("public_key", &self.public_key)
            .finish()
    }
}

#[derive(Clone, Zeroize, Default)]
pub struct ResolvedTelemetryConfig {
    pub endpoint: String,
    pub auth_token: Option<String>,
}

impl fmt::Debug for ResolvedTelemetryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedTelemetryConfig")
            .field("endpoint", &self.endpoint)
            .field(
                "auth_token",
                &if self.auth_token.is_some() {
                    "<REDACTED>"
                } else {
                    "None"
                },
            )
            .finish()
    }
}

/// The global Singleton for the Configuration Engine.
static CONFIG_RESOLVER: OnceLock<ResolvedConfiguration> = OnceLock::new();
/// Winning-tier source tracking for each resolved configuration field.
static CONFIG_SOURCES: OnceLock<HashMap<String, String>> = OnceLock::new();

/// Exposes O(1) thread-safe access to the resolved configuration.
pub fn get_config() -> &'static ResolvedConfiguration {
    CONFIG_RESOLVER.get_or_init(|| {
        let (resolved, sources) = resolve_configuration_with_sources(None, None, false);
        let _ = CONFIG_SOURCES.set(sources);
        resolved
    })
}

/// Returns winning-tier source attribution recorded during configuration resolution.
pub fn get_config_sources() -> &'static HashMap<String, String> {
    let _ = get_config();
    CONFIG_SOURCES.get_or_init(HashMap::new)
}

/// Error returned when the configuration singleton is initialized more than once.
#[derive(Debug)]
pub struct ConfigInitError;

impl fmt::Display for ConfigInitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Configuration has already been initialized")
    }
}

impl std::error::Error for ConfigInitError {}

/// Allows programmatic overrides to be fed into the resolver before the first read.
pub fn init_overrides(programmatic: Configuration) -> Result<(), ConfigInitError> {
    init_overrides_with_options(programmatic, false)
}

/// Validates cache TTL environment variables fail-closed so unparseable values never silently fall back.
pub fn validate_cache_ttl_env_vars() -> Result<(), super::ConfigError> {
    for var in [
        "HOLONOMY_POLICY_CACHE_TTL_SECS",
        "HOLONOMY_DEK_CACHE_TTL_SECS",
    ] {
        if let Ok(raw) = env::var(var) {
            let trimmed = raw.trim();
            if trimmed.parse::<u64>().is_err() {
                return Err(super::ConfigError::SemanticError(format!(
                    "Invalid {} value '{}': expected a non-negative integer (seconds)",
                    var, raw
                )));
            }
        }
    }
    if let Ok(raw) = env::var("HOLONOMY_CACHE_TTL_HOURS") {
        let trimmed = raw.trim();
        if trimmed.parse::<u32>().is_err() {
            return Err(super::ConfigError::SemanticError(format!(
                "Invalid HOLONOMY_CACHE_TTL_HOURS value '{}': expected a non-negative integer (hours)",
                raw
            )));
        }
    }
    Ok(())
}

/// Allows programmatic overrides and optional config-file suppression before the first read.
/// Cache TTL environment variables are validated fail-closed via `validate_cache_ttl_env_vars()`
/// during engine-state initialization (`build_engine_state*` / `build_kms_audit_state*`).
pub fn init_overrides_with_options(
    programmatic: Configuration,
    ignore_config_files: bool,
) -> Result<(), ConfigInitError> {
    let (resolved, sources) =
        resolve_configuration_with_sources(Some(programmatic), None, ignore_config_files);
    CONFIG_RESOLVER.set(resolved).map_err(|_| ConfigInitError)?;
    let _ = CONFIG_SOURCES.set(sources);
    Ok(())
}

/// Serializes non-secret resolved configuration values and their winning tier sources as JSON.
pub fn get_config_debug_json() -> String {
    let cfg = get_config();
    let sources = get_config_sources();
    let redact_str = |s: &str| -> serde_json::Value {
        if s.is_empty() {
            serde_json::Value::String(String::new())
        } else {
            serde_json::Value::String("<REDACTED>".to_string())
        }
    };
    let redact_opt = |o: &Option<String>| -> serde_json::Value {
        match o {
            Some(s) if !s.is_empty() => serde_json::Value::String("<REDACTED>".to_string()),
            _ => serde_json::Value::Null,
        }
    };
    let fallback_entries: Vec<serde_json::Value> = cfg
        .kms
        .fallback_providers
        .iter()
        .map(|f| {
            serde_json::json!({
                "provider": f.provider,
                "region": f.region,
                "key_dir": f.key_dir,
                "key_id": f.key_id,
                "key_file": redact_str(&f.key_file),
                "endpoint": f.endpoint,
                "token_file_path": f.token_file_path,
                "credential": redact_str(&f.credential),
            })
        })
        .collect();
    let source_for = |key: &str| -> String {
        sources
            .get(key)
            .cloned()
            .unwrap_or_else(|| "default".to_string())
    };
    let tracked_keys = [
        "kms.provider",
        "kms.endpoint",
        "kms.key_id",
        "kms.region",
        "kms.token_file_path",
        "kms.credential",
        "kms.key_file",
        "kms.key_dir",
        "kms.dek_cache_ttl_secs",
        "kms.key_aliases",
        "kms.fallback_providers",
        "policy.central_bucket",
        "policy.cache_ttl_secs",
        "policy.cache_ttl_hours",
        "policy.hash_salt",
        "policy.public_key",
        "policy.allow_unsigned_local",
        "storage.endpoint",
        "storage.region",
        "auth.provider",
        "auth.jwks_url",
        "auth.audience",
        "auth.issuer",
        "auth.client_id",
        "auth.credential_file",
        "auth.client_secret",
        "auth.scope",
        "auth.public_key",
        "telemetry.endpoint",
        "telemetry.auth_token",
        "license.key",
    ];
    let mut source_map = serde_json::Map::new();
    for key in tracked_keys {
        source_map.insert(key.to_string(), serde_json::Value::String(source_for(key)));
    }
    let payload = serde_json::json!({
        "kms": {
            "provider": cfg.kms.provider,
            "endpoint": cfg.kms.endpoint,
            "key_id": cfg.kms.key_id,
            "region": cfg.kms.region,
            "token_file_path": cfg.kms.token_file_path,
            "credential": redact_str(&cfg.kms.credential),
            "key_file": redact_str(&cfg.kms.key_file),
            "key_dir": cfg.kms.key_dir,
            "dek_cache_ttl_secs": cfg.kms.dek_cache_ttl_secs,
            "key_aliases_count": cfg.kms.key_aliases.len(),
            "fallback_providers": fallback_entries,
        },
        "policy": {
            "central_bucket": cfg.policy.central_bucket,
            "cache_ttl_secs": cfg.policy.cache_ttl_secs,
            "cache_ttl_hours": cfg.policy.cache_ttl_hours,
            "hash_salt": redact_str(&cfg.policy.hash_salt),
            "public_key": cfg.policy.public_key,
            "allow_unsigned_local": cfg.policy.allow_unsigned_local,
        },
        "storage": {
            "endpoint": cfg.storage.endpoint,
            "region": cfg.storage.region,
        },
        "auth": {
            "provider": cfg.auth.provider,
            "jwks_url": cfg.auth.jwks_url,
            "audience": cfg.auth.audience,
            "issuer": cfg.auth.issuer,
            "client_id": cfg.auth.client_id,
            "credential_file": cfg.auth.credential_file,
            "client_secret": redact_opt(&cfg.auth.client_secret),
            "scope": cfg.auth.scope,
            "public_key": cfg.auth.public_key,
        },
        "telemetry": {
            "endpoint": cfg.telemetry.endpoint,
            "auth_token": redact_opt(&cfg.telemetry.auth_token),
        },
        "license": {
            "key": redact_opt(&cfg.license.key),
        },
        "sources": source_map,
    });
    serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string())
}

fn merge_config(base: &mut Configuration, over: Configuration) {
    let mut ignored = HashMap::new();
    merge_config_with_source(base, over, "unknown", &mut ignored);
}

fn merge_config_with_source(
    base: &mut Configuration,
    over: Configuration,
    source: &str,
    sources: &mut HashMap<String, String>,
) {
    if let Some(k) = over.kms {
        let mut b = base.kms.take().unwrap_or_default();
        if k.provider.is_some() {
            b.provider = k.provider;
            sources.insert("kms.provider".to_string(), source.to_string());
        }
        if k.endpoint.is_some() {
            b.endpoint = k.endpoint;
            sources.insert("kms.endpoint".to_string(), source.to_string());
        }
        if k.key_id.is_some() {
            b.key_id = k.key_id;
            sources.insert("kms.key_id".to_string(), source.to_string());
        }
        if k.region.is_some() {
            b.region = k.region;
            sources.insert("kms.region".to_string(), source.to_string());
        }
        if k.token_file_path.is_some() {
            b.token_file_path = k.token_file_path;
            sources.insert("kms.token_file_path".to_string(), source.to_string());
        }
        if k.credential.is_some() {
            b.credential = k.credential;
            sources.insert("kms.credential".to_string(), source.to_string());
        }
        if k.key_file.is_some() {
            b.key_file = k.key_file;
            sources.insert("kms.key_file".to_string(), source.to_string());
        }
        if k.key_dir.is_some() {
            b.key_dir = k.key_dir;
            sources.insert("kms.key_dir".to_string(), source.to_string());
        }
        if k.dek_cache_ttl_secs.is_some() {
            b.dek_cache_ttl_secs = k.dek_cache_ttl_secs;
            sources.insert("kms.dek_cache_ttl_secs".to_string(), source.to_string());
        }
        if let Some(aliases) = k.key_aliases {
            let mut merged_aliases = b.key_aliases.take().unwrap_or_default();
            merged_aliases.extend(aliases);
            b.key_aliases = Some(merged_aliases);
            sources.insert("kms.key_aliases".to_string(), source.to_string());
        }
        if k.fallback_providers.is_some() {
            b.fallback_providers = k.fallback_providers;
            sources.insert("kms.fallback_providers".to_string(), source.to_string());
        }
        base.kms = Some(b);
    }
    if let Some(p) = over.policy {
        let mut b = base.policy.take().unwrap_or_default();
        if p.central_bucket.is_some() {
            b.central_bucket = p.central_bucket;
            sources.insert("policy.central_bucket".to_string(), source.to_string());
        }
        if p.cache_ttl_secs.is_some() {
            b.cache_ttl_secs = p.cache_ttl_secs;
            sources.insert("policy.cache_ttl_secs".to_string(), source.to_string());
        }
        if p.cache_ttl_hours.is_some() {
            let clears_secs = p.cache_ttl_secs.is_none() && b.cache_ttl_secs.is_some();
            b.cache_ttl_hours = p.cache_ttl_hours;
            sources.insert("policy.cache_ttl_hours".to_string(), source.to_string());
            if clears_secs {
                b.cache_ttl_secs = None;
                sources.insert(
                    "policy.cache_ttl_secs".to_string(),
                    format!("cleared_by:{source}"),
                );
            }
        }
        if p.hash_salt.is_some() {
            b.hash_salt = p.hash_salt;
            sources.insert("policy.hash_salt".to_string(), source.to_string());
        }
        if p.public_key.is_some() {
            b.public_key = p.public_key;
            sources.insert("policy.public_key".to_string(), source.to_string());
        }
        if p.allow_unsigned_local.is_some() {
            b.allow_unsigned_local = p.allow_unsigned_local;
            sources.insert(
                "policy.allow_unsigned_local".to_string(),
                source.to_string(),
            );
        }
        base.policy = Some(b);
    }
    if let Some(s) = over.storage {
        let mut b = base.storage.take().unwrap_or_default();
        if s.endpoint.is_some() {
            b.endpoint = s.endpoint;
            sources.insert("storage.endpoint".to_string(), source.to_string());
        }
        if s.region.is_some() {
            b.region = s.region;
            sources.insert("storage.region".to_string(), source.to_string());
        }
        base.storage = Some(b);
    }
    if let Some(a) = over.auth {
        let mut b = base.auth.take().unwrap_or_default();
        if a.provider.is_some() {
            b.provider = a.provider;
            sources.insert("auth.provider".to_string(), source.to_string());
        }
        if a.issuer.is_some() {
            let clears_jwks = a.issuer.as_deref().is_some_and(|s| !s.trim().is_empty())
                && a.jwks_url.is_none()
                && b.jwks_url.is_some();
            b.issuer = a.issuer;
            sources.insert("auth.issuer".to_string(), source.to_string());
            if clears_jwks {
                b.jwks_url = None;
                sources.insert("auth.jwks_url".to_string(), format!("cleared_by:{source}"));
            }
        }
        if a.jwks_url.is_some() {
            b.jwks_url = a.jwks_url;
            sources.insert("auth.jwks_url".to_string(), source.to_string());
        }
        if a.audience.is_some() {
            b.audience = a.audience;
            sources.insert("auth.audience".to_string(), source.to_string());
        }
        if a.client_id.is_some() {
            b.client_id = a.client_id;
            sources.insert("auth.client_id".to_string(), source.to_string());
        }
        if a.credential_file.is_some() {
            b.credential_file = a.credential_file;
            sources.insert("auth.credential_file".to_string(), source.to_string());
        }
        if a.client_secret.is_some() {
            b.client_secret = a.client_secret;
            sources.insert("auth.client_secret".to_string(), source.to_string());
        }
        if a.scope.is_some() {
            b.scope = a.scope;
            sources.insert("auth.scope".to_string(), source.to_string());
        }
        if a.public_key.is_some() {
            b.public_key = a.public_key;
            sources.insert("auth.public_key".to_string(), source.to_string());
        }
        base.auth = Some(b);
    }
    if let Some(t) = over.telemetry {
        let mut b = base.telemetry.take().unwrap_or_default();
        if t.endpoint.is_some() {
            b.endpoint = t.endpoint;
            sources.insert("telemetry.endpoint".to_string(), source.to_string());
        }
        if t.auth_token.is_some() {
            b.auth_token = t.auth_token;
            sources.insert("telemetry.auth_token".to_string(), source.to_string());
        }
        base.telemetry = Some(b);
    }
    if let Some(l) = over.license {
        let mut b = base.license.take().unwrap_or_default();
        if l.key.is_some() {
            b.key = l.key;
            sources.insert("license.key".to_string(), source.to_string());
        }
        base.license = Some(b);
    }
}

/// Normalizes an S3/R2 bucket name by stripping optional `s3://` or `r2://` scheme prefixes and slashes.
/// Preserves `file://` URIs verbatim and keeps leading `/` on absolute local paths.
pub fn normalize_bucket_name(bucket: &str) -> String {
    let trimmed = bucket.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("file://") {
        return trimmed.to_string();
    }
    if trimmed.starts_with('/') {
        return trimmed.trim_end_matches('/').to_string();
    }
    let without_scheme = trimmed
        .strip_prefix("s3://")
        .or_else(|| trimmed.strip_prefix("r2://"))
        .unwrap_or(trimmed);
    without_scheme.trim_matches('/').to_string()
}

/// Resolves the platform-standardized system configuration file path.
pub fn system_config_path_for_os(os: &str, program_data: Option<&str>) -> PathBuf {
    match os {
        "windows" => PathBuf::from(
            program_data
                .filter(|s| !s.is_empty())
                .unwrap_or(r"C:\ProgramData"),
        )
        .join("Holonomy")
        .join("config.toml"),
        "macos" => PathBuf::from("/Library/Application Support/Holonomy/config.toml"),
        _ => PathBuf::from("/etc/holonomy/config.toml"),
    }
}

/// Resolves the platform-standardized user configuration file path.
pub fn user_config_path_for_os(
    os: &str,
    xdg_config_home: Option<&str>,
    appdata: Option<&str>,
    home: Option<&str>,
) -> Option<PathBuf> {
    match os {
        "windows" => appdata
            .filter(|s| !s.is_empty())
            .map(|a| PathBuf::from(a).join("Holonomy").join("config.toml")),
        "macos" => {
            if let Some(xdg) = xdg_config_home.filter(|s| !s.is_empty()) {
                Some(PathBuf::from(xdg).join("holonomy/config.toml"))
            } else {
                home.filter(|s| !s.is_empty()).map(|h| {
                    PathBuf::from(h).join("Library/Application Support/Holonomy/config.toml")
                })
            }
        }
        _ => {
            if let Some(xdg) = xdg_config_home.filter(|s| !s.is_empty()) {
                Some(PathBuf::from(xdg).join("holonomy/config.toml"))
            } else {
                home.filter(|s| !s.is_empty())
                    .map(|h| PathBuf::from(h).join(".config/holonomy/config.toml"))
            }
        }
    }
}

pub fn default_system_config_path() -> PathBuf {
    let program_data = env::var("PROGRAMDATA").ok();
    system_config_path_for_os(std::env::consts::OS, program_data.as_deref())
}

pub fn default_user_config_path() -> Option<PathBuf> {
    let xdg = env::var("XDG_CONFIG_HOME").ok();
    let appdata = env::var("APPDATA").ok();
    let home = env::var("HOME")
        .ok()
        .or_else(|| dirs::home_dir().map(|p| p.to_string_lossy().into_owned()));
    user_config_path_for_os(
        std::env::consts::OS,
        xdg.as_deref(),
        appdata.as_deref(),
        home.as_deref(),
    )
    .or_else(|| dirs::config_dir().map(|d| d.join("holonomy/config.toml")))
}

/// Performs the hierarchical resolution loop (P1-P6).
pub fn resolve_configuration(
    programmatic: Option<Configuration>,
    toml_override: Option<&str>, // For testing
) -> ResolvedConfiguration {
    resolve_configuration_with_sources(programmatic, toml_override, false).0
}

/// Performs the hierarchical resolution loop (P1-P6), recording the winning tier per field.
pub fn resolve_configuration_with_sources(
    programmatic: Option<Configuration>,
    toml_override: Option<&str>, // For testing
    ignore_config_files: bool,
) -> (ResolvedConfiguration, HashMap<String, String>) {
    let mut merged = Configuration::default();
    let mut sources = HashMap::new();

    if !ignore_config_files {
        // Layer 5: System TOML
        let sys_path = default_system_config_path();
        if let Ok(content) = fs::read_to_string(&sys_path)
            && let Ok(cfg) = Configuration::from_toml(&content)
        {
            merge_config_with_source(
                &mut merged,
                cfg,
                &format!("system_toml:{}", sys_path.display()),
                &mut sources,
            );
        }

        // Layer 4: User TOML
        if let Some(user_toml_path) = default_user_config_path()
            && let Ok(content) = fs::read_to_string(&user_toml_path)
            && let Ok(cfg) = Configuration::from_toml(&content)
        {
            merge_config_with_source(
                &mut merged,
                cfg,
                &format!("user_toml:{}", user_toml_path.display()),
                &mut sources,
            );
        }

        // Layer 3: Project TOML (Crawl upwards from current directory)
        if let Ok(mut current_dir) = env::current_dir() {
            loop {
                let toml_path = current_dir.join(".holonomy.toml");
                if let Ok(content) = fs::read_to_string(&toml_path) {
                    if let Ok(cfg) = Configuration::from_toml(&content) {
                        merge_config_with_source(
                            &mut merged,
                            cfg,
                            &format!("project_toml:{}", toml_path.display()),
                            &mut sources,
                        );
                    }
                    break; // Found the nearest project config, stop searching
                }
                if !current_dir.pop() {
                    break; // Reached the root directory without finding the file
                }
            }
        }
    }

    // Fallback/Testing TOML Override
    if let Some(content) = toml_override
        && let Ok(cfg) = Configuration::from_toml(content)
    {
        merge_config_with_source(&mut merged, cfg, "toml_override", &mut sources);
    }

    // Layer 2: Environment Variables
    let mut env_cfg = Configuration::default();

    let mut env_kms = super::KmsConfig::default();
    if let Ok(v) = env::var("HOLONOMY_KMS_PROVIDER") {
        env_kms.provider = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_KMS_ENDPOINT") {
        env_kms.endpoint = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_KMS_KEY_ID") {
        env_kms.key_id = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_KMS_REGION") {
        env_kms.region = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_KMS_TOKEN_FILE_PATH") {
        env_kms.token_file_path = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_KMS_CREDENTIAL") {
        env_kms.credential = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_KMS_KEY_FILE") {
        env_kms.key_file = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_KMS_KEY_DIR") {
        env_kms.key_dir = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_DEK_CACHE_TTL_SECS")
        && let Ok(n) = v.trim().parse::<u64>()
    {
        env_kms.dek_cache_ttl_secs = Some(n);
    }
    env_cfg.kms = Some(env_kms);

    let mut env_pol = super::PolicyConfig::default();
    if let Ok(v) = env::var("HOLONOMY_POLICY_BUCKET") {
        env_pol.central_bucket = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_POLICY_CACHE_TTL_SECS")
        && let Ok(n) = v.trim().parse::<u64>()
    {
        env_pol.cache_ttl_secs = Some(n);
    }
    if let Ok(v) = env::var("HOLONOMY_CACHE_TTL_HOURS")
        && let Ok(n) = v.trim().parse::<u32>()
    {
        env_pol.cache_ttl_hours = Some(n);
    }
    if let Ok(v) = env::var("HOLONOMY_HASH_SALT") {
        env_pol.hash_salt = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_PUBLIC_KEY") {
        env_pol.public_key = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_ALLOW_UNSIGNED_LOCAL") {
        let trimmed = v.trim();
        if trimmed.eq_ignore_ascii_case("true") || trimmed == "1" {
            env_pol.allow_unsigned_local = Some(true);
        } else if trimmed.eq_ignore_ascii_case("false") || trimmed == "0" {
            env_pol.allow_unsigned_local = Some(false);
        }
    }
    env_cfg.policy = Some(env_pol);

    let mut env_storage = super::StorageConfig::default();
    if let Ok(v) = env::var("HOLONOMY_STORAGE_ENDPOINT") {
        env_storage.endpoint = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_STORAGE_REGION") {
        env_storage.region = Some(v);
    }
    env_cfg.storage = Some(env_storage);

    let mut env_auth = super::AuthConfig::default();
    if let Ok(v) =
        env::var("HOLONOMY_IDENTITY_PROVIDER").or_else(|_| env::var("HOLONOMY_AUTH_PROVIDER"))
    {
        env_auth.provider = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_JWKS_URL") {
        env_auth.jwks_url = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_AUDIENCE") {
        env_auth.audience = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_ISSUER") {
        env_auth.issuer = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_CLIENT_ID") {
        env_auth.client_id = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_CREDENTIAL_FILE") {
        env_auth.credential_file = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_CLIENT_SECRET") {
        env_auth.client_secret = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_AUTH_SCOPE") {
        env_auth.scope = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_AUTH_PUBLIC_KEY") {
        env_auth.public_key = Some(v);
    }
    env_cfg.auth = Some(env_auth);

    let mut env_tel = super::TelemetryConfig::default();
    if let Ok(v) = env::var("HOLONOMY_TELEMETRY_ENDPOINT") {
        env_tel.endpoint = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_TELEMETRY_TOKEN") {
        env_tel.auth_token = Some(v);
    }
    env_cfg.telemetry = Some(env_tel);

    let mut env_lic = super::LicenseConfig::default();
    if let Ok(v) = env::var("HOLONOMY_LICENSE_KEY") {
        env_lic.key = Some(v);
    }
    env_cfg.license = Some(env_lic);

    merge_config_with_source(&mut merged, env_cfg, "env", &mut sources);

    // Layer 1: Programmatic overrides
    if let Some(prog) = programmatic {
        merge_config_with_source(&mut merged, prog, "init()", &mut sources);
    }

    // Layer 6: Finalize with Defaults
    let mut central_bucket = merged
        .policy
        .as_ref()
        .and_then(|p| p.central_bucket.clone())
        .unwrap_or_default();
    if let Some(stripped) = central_bucket.strip_prefix("s3://") {
        central_bucket = stripped.to_string();
    } else if let Some(stripped) = central_bucket.strip_prefix("r2://") {
        central_bucket = stripped.to_string();
    }

    let fallback_providers = merged
        .kms
        .as_ref()
        .and_then(|k| k.fallback_providers.clone())
        .unwrap_or_default()
        .into_iter()
        .map(|f| ResolvedFallbackKmsConfig {
            provider: f.provider,
            key_id: f.key_id.unwrap_or_default(),
            key_file: f.key_file.unwrap_or_default(),
            key_dir: f.key_dir.unwrap_or_default(),
            endpoint: f.endpoint.unwrap_or_default(),
            region: f.region.unwrap_or_default(),
            token_file_path: f.token_file_path.unwrap_or_default(),
            credential: f.credential.unwrap_or_default(),
        })
        .collect();

    (
        ResolvedConfiguration {
            kms: ResolvedKmsConfig {
                provider: merged
                    .kms
                    .as_ref()
                    .and_then(|k| k.provider.clone())
                    .unwrap_or_default(),
                endpoint: merged
                    .kms
                    .as_ref()
                    .and_then(|k| k.endpoint.clone())
                    .unwrap_or_default(),
                key_id: merged
                    .kms
                    .as_ref()
                    .and_then(|k| k.key_id.clone())
                    .unwrap_or_default(),
                region: merged
                    .kms
                    .as_ref()
                    .and_then(|k| k.region.clone())
                    .unwrap_or_default(),
                token_file_path: merged
                    .kms
                    .as_ref()
                    .and_then(|k| k.token_file_path.clone())
                    .unwrap_or_default(),
                credential: merged
                    .kms
                    .as_ref()
                    .and_then(|k| k.credential.clone())
                    .unwrap_or_default(),
                key_file: merged
                    .kms
                    .as_ref()
                    .and_then(|k| k.key_file.clone())
                    .unwrap_or_default(),
                key_dir: merged
                    .kms
                    .as_ref()
                    .and_then(|k| k.key_dir.clone())
                    .unwrap_or_default(),
                dek_cache_ttl_secs: merged
                    .kms
                    .as_ref()
                    .and_then(|k| k.dek_cache_ttl_secs)
                    .unwrap_or(900),
                key_aliases: merged
                    .kms
                    .as_ref()
                    .and_then(|k| k.key_aliases.clone())
                    .unwrap_or_default(),
                fallback_providers,
            },
            policy: ResolvedPolicyConfig {
                central_bucket,
                cache_ttl_secs: match merged.policy.as_ref() {
                    Some(p) if p.cache_ttl_secs.is_some() => p.cache_ttl_secs.unwrap(),
                    Some(p) if p.cache_ttl_hours.is_some() => {
                        u64::from(p.cache_ttl_hours.unwrap()).saturating_mul(3600)
                    }
                    _ => 900,
                },
                cache_ttl_hours: merged
                    .policy
                    .as_ref()
                    .and_then(|p| p.cache_ttl_hours)
                    .unwrap_or(24),
                hash_salt: merged
                    .policy
                    .as_ref()
                    .and_then(|p| p.hash_salt.clone())
                    .unwrap_or_else(|| "default-insecure-salt".to_string()),
                public_key: merged
                    .policy
                    .as_ref()
                    .and_then(|p| p.public_key.clone())
                    .unwrap_or_default(),
                allow_unsigned_local: merged
                    .policy
                    .as_ref()
                    .and_then(|p| p.allow_unsigned_local)
                    .unwrap_or(false),
            },
            storage: ResolvedStorageConfig {
                endpoint: merged
                    .storage
                    .as_ref()
                    .and_then(|s| s.endpoint.clone())
                    .unwrap_or_default(),
                region: merged
                    .storage
                    .as_ref()
                    .and_then(|s| s.region.clone())
                    .unwrap_or_default(),
            },
            auth: ResolvedAuthConfig {
                provider: merged
                    .auth
                    .as_ref()
                    .and_then(|a| a.provider.clone())
                    .unwrap_or_default(),
                jwks_url: merged
                    .auth
                    .as_ref()
                    .and_then(|a| a.jwks_url.clone())
                    .unwrap_or_default(),
                audience: merged
                    .auth
                    .as_ref()
                    .and_then(|a| a.audience.clone())
                    .unwrap_or_default(),
                issuer: merged
                    .auth
                    .as_ref()
                    .and_then(|a| a.issuer.clone())
                    .unwrap_or_default(),
                client_id: merged
                    .auth
                    .as_ref()
                    .and_then(|a| a.client_id.clone())
                    .unwrap_or_default(),
                credential_file: merged.auth.as_ref().and_then(|a| a.credential_file.clone()),
                client_secret: merged.auth.as_ref().and_then(|a| a.client_secret.clone()),
                scope: merged.auth.as_ref().and_then(|a| a.scope.clone()),
                public_key: merged
                    .auth
                    .as_ref()
                    .and_then(|a| a.public_key.clone())
                    .unwrap_or_default(),
            },
            telemetry: ResolvedTelemetryConfig {
                endpoint: merged
                    .telemetry
                    .as_ref()
                    .and_then(|t| t.endpoint.clone())
                    .unwrap_or_default(),
                auth_token: merged.telemetry.as_ref().and_then(|t| t.auth_token.clone()),
            },
            license: ResolvedLicenseConfig {
                key: merged.license.as_ref().and_then(|l| l.key.clone()),
            },
        },
        sources,
    )
}

/// Persists non-secret `[auth]` configuration updates into a user TOML file while
/// preserving existing sections (`[kms]`, `[policy]`, `[storage]`, etc.).
pub fn save_user_auth_config(
    config_path: &std::path::Path,
    mut auth_update: super::AuthConfig,
) -> Result<(), String> {
    auth_update.client_secret = None;

    let mut existing = if config_path.exists() {
        let raw = fs::read_to_string(config_path)
            .map_err(|e| format!("Failed to read config file {:?}: {}", config_path, e))?;
        if raw.trim().is_empty() {
            Configuration::default()
        } else {
            Configuration::from_toml(&raw).map_err(|e| {
                format!(
                    "Failed to parse existing config file {:?}: {}",
                    config_path, e
                )
            })?
        }
    } else {
        Configuration::default()
    };

    merge_config(
        &mut existing,
        Configuration {
            auth: Some(auth_update),
            ..Default::default()
        },
    );

    if let Some(auth) = existing.auth.as_mut() {
        auth.client_secret = None;
    }

    if let Some(parent) = config_path.parent()
        && !parent.exists()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create config directory {:?}: {}", parent, e))?;
    }

    let serialized = toml::to_string_pretty(&existing)
        .map_err(|e| format!("Failed to serialize configuration: {}", e))?;
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(config_path)
            .map_err(|e| format!("Failed to open config file {:?}: {}", config_path, e))?;
        file.write_all(serialized.as_bytes())
            .map_err(|e| format!("Failed to write config file {:?}: {}", config_path, e))?;
        fs::set_permissions(config_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to set 0600 permissions on {:?}: {}", config_path, e))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(config_path, serialized)
            .map_err(|e| format!("Failed to write config file {:?}: {}", config_path, e))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cross_platform_system_and_user_config_paths() {
        // Linux
        assert_eq!(
            system_config_path_for_os("linux", None),
            PathBuf::from("/etc/holonomy/config.toml")
        );
        assert_eq!(
            user_config_path_for_os("linux", None, None, Some("/home/alice")),
            Some(PathBuf::from("/home/alice/.config/holonomy/config.toml"))
        );
        assert_eq!(
            user_config_path_for_os("linux", Some("/custom/xdg"), None, Some("/home/alice")),
            Some(PathBuf::from("/custom/xdg/holonomy/config.toml"))
        );

        // macOS
        assert_eq!(
            system_config_path_for_os("macos", None),
            PathBuf::from("/Library/Application Support/Holonomy/config.toml")
        );
        assert_eq!(
            user_config_path_for_os("macos", None, None, Some("/Users/alice")),
            Some(PathBuf::from(
                "/Users/alice/Library/Application Support/Holonomy/config.toml"
            ))
        );
        assert_eq!(
            user_config_path_for_os("macos", Some("/tmp/xdg"), None, Some("/Users/alice")),
            Some(PathBuf::from("/tmp/xdg/holonomy/config.toml"))
        );

        // Windows
        assert_eq!(
            system_config_path_for_os("windows", Some(r"D:\ProgramData")),
            PathBuf::from(r"D:\ProgramData")
                .join("Holonomy")
                .join("config.toml")
        );
        assert_eq!(
            system_config_path_for_os("windows", None),
            PathBuf::from(r"C:\ProgramData")
                .join("Holonomy")
                .join("config.toml")
        );
        assert_eq!(
            user_config_path_for_os(
                "windows",
                None,
                Some(r"C:\Users\Alice\AppData\Roaming"),
                None
            ),
            Some(
                PathBuf::from(r"C:\Users\Alice\AppData\Roaming")
                    .join("Holonomy")
                    .join("config.toml")
            )
        );
    }

    #[test]
    fn test_normalize_bucket_name() {
        assert_eq!(
            normalize_bucket_name("r2://holonomy-test-policy-bucket"),
            "holonomy-test-policy-bucket"
        );
        assert_eq!(normalize_bucket_name("s3://my-bucket/"), "my-bucket");
        assert_eq!(normalize_bucket_name("  plain-bucket  "), "plain-bucket");
    }

    #[test]
    fn test_resolved_auth_config_redacts_client_secret() {
        let auth = ResolvedAuthConfig {
            issuer: "https://sso.example.com".to_string(),
            client_id: "holonomy-cli".to_string(),
            client_secret: Some("super-secret-value".to_string()),
            scope: Some("openid profile".to_string()),
            ..Default::default()
        };
        let debug_str = format!("{:?}", auth);
        assert!(debug_str.contains("<REDACTED>"));
        assert!(!debug_str.contains("super-secret-value"));
    }

    #[test]
    #[serial_test::serial]
    fn test_env_client_secret_and_auth_scope_resolution() {
        unsafe {
            env::set_var("HOLONOMY_CLIENT_SECRET", "env-secret-123");
            env::set_var("HOLONOMY_AUTH_SCOPE", "openid data:read");
        }
        let resolved = resolve_configuration(None, None);
        assert_eq!(
            resolved.auth.client_secret.as_deref(),
            Some("env-secret-123")
        );
        assert_eq!(resolved.auth.scope.as_deref(), Some("openid data:read"));
        unsafe {
            env::remove_var("HOLONOMY_CLIENT_SECRET");
            env::remove_var("HOLONOMY_AUTH_SCOPE");
        }
    }

    #[test]
    fn test_save_user_auth_config_preserves_other_sections_and_strips_secret() {
        let temp_dir = tempfile::tempdir().unwrap();
        let config_path = temp_dir.path().join("holonomy").join("config.toml");
        fs::create_dir_all(config_path.parent().unwrap()).unwrap();
        fs::write(
            &config_path,
            r#"[kms]
provider = "aws"
key_id = "arn:aws:kms:us-east-1:123:key/abc"

[policy]
central_bucket = "company-policies"

[auth]
audience = "api://existing"
"#,
        )
        .unwrap();

        save_user_auth_config(
            &config_path,
            crate::config::AuthConfig {
                issuer: Some("https://sso.example.com/realms/data".to_string()),
                client_id: Some("holonomy-cli".to_string()),
                jwks_url: Some(
                    "https://sso.example.com/realms/data/protocol/openid-connect/certs".to_string(),
                ),
                client_secret: Some("must-not-be-persisted".to_string()),
                ..Default::default()
            },
        )
        .unwrap();

        let saved_raw = fs::read_to_string(&config_path).unwrap();
        assert!(!saved_raw.contains("must-not-be-persisted"));
        let parsed = Configuration::from_toml(&saved_raw).unwrap();
        assert_eq!(parsed.kms.unwrap().provider.as_deref(), Some("aws"));
        assert_eq!(
            parsed.policy.unwrap().central_bucket.as_deref(),
            Some("company-policies")
        );
        let auth = parsed.auth.unwrap();
        assert_eq!(
            auth.issuer.as_deref(),
            Some("https://sso.example.com/realms/data")
        );
        assert_eq!(auth.client_id.as_deref(), Some("holonomy-cli"));
        assert_eq!(auth.audience.as_deref(), Some("api://existing"));
        assert!(auth.client_secret.is_none());
    }

    #[test]
    fn test_normalize_bucket_name_preserves_file_uri_and_abs_path() {
        assert_eq!(
            normalize_bucket_name("file:///opt/holonomy/policies"),
            "file:///opt/holonomy/policies"
        );
        assert_eq!(
            normalize_bucket_name("file://./policies"),
            "file://./policies"
        );
        assert_eq!(
            normalize_bucket_name("/opt/holonomy/policies/"),
            "/opt/holonomy/policies"
        );
    }

    #[test]
    #[serial_test::serial]
    fn test_zero_infra_env_and_toml_resolution() {
        unsafe {
            env::set_var("HOLONOMY_KMS_REGION", "eu-central-1");
            env::set_var("HOLONOMY_KMS_KEY_FILE", "/tmp/env.key");
            env::set_var("HOLONOMY_KMS_KEY_DIR", "/tmp/keys");
            env::set_var("HOLONOMY_ALLOW_UNSIGNED_LOCAL", "true");
            env::set_var(
                "HOLONOMY_AUTH_PUBLIC_KEY",
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            );
        }
        let resolved = resolve_configuration(None, None);
        assert_eq!(resolved.kms.region, "eu-central-1");
        assert_eq!(resolved.kms.key_file, "/tmp/env.key");
        assert_eq!(resolved.kms.key_dir, "/tmp/keys");
        assert!(resolved.policy.allow_unsigned_local);
        assert_eq!(
            resolved.auth.public_key,
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
        );
        let debug_kms = format!("{:?}", resolved.kms);
        assert!(!debug_kms.contains("/tmp/env.key"));
        assert!(debug_kms.contains("<REDACTED>"));
        unsafe {
            env::remove_var("HOLONOMY_KMS_REGION");
            env::remove_var("HOLONOMY_KMS_KEY_FILE");
            env::remove_var("HOLONOMY_KMS_KEY_DIR");
            env::remove_var("HOLONOMY_ALLOW_UNSIGNED_LOCAL");
            env::remove_var("HOLONOMY_AUTH_PUBLIC_KEY");
        }
    }

    #[test]
    fn test_higher_tier_issuer_clears_lower_tier_jwks_url() {
        let mut base = Configuration {
            auth: Some(crate::config::AuthConfig {
                issuer: Some("http://localhost:8080/realms/master".to_string()),
                jwks_url: Some(
                    "http://localhost:8080/realms/master/protocol/openid-connect/certs".to_string(),
                ),
                ..Default::default()
            }),
            telemetry: Some(crate::config::TelemetryConfig {
                endpoint: Some("http://localhost:9090".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut sources = HashMap::new();
        merge_config_with_source(
            &mut base,
            Configuration {
                auth: Some(crate::config::AuthConfig {
                    issuer: Some("http://localhost:8080/realms/holonomy".to_string()),
                    ..Default::default()
                }),
                telemetry: Some(crate::config::TelemetryConfig {
                    endpoint: Some(String::new()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            "init()",
            &mut sources,
        );
        let auth = base.auth.unwrap();
        assert_eq!(
            auth.issuer.as_deref(),
            Some("http://localhost:8080/realms/holonomy")
        );
        assert!(auth.jwks_url.is_none());
        assert_eq!(
            sources.get("auth.jwks_url").map(String::as_str),
            Some("cleared_by:init()")
        );
        assert_eq!(base.telemetry.unwrap().endpoint.as_deref(), Some(""));
        assert_eq!(
            sources.get("telemetry.endpoint").map(String::as_str),
            Some("init()")
        );
    }

    #[test]
    fn test_higher_tier_issuer_with_explicit_jwks_url_preserves_new_url() {
        let mut base = Configuration {
            auth: Some(crate::config::AuthConfig {
                issuer: Some("http://old".to_string()),
                jwks_url: Some("http://old/certs".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut sources = HashMap::new();
        merge_config_with_source(
            &mut base,
            Configuration {
                auth: Some(crate::config::AuthConfig {
                    issuer: Some("http://new".to_string()),
                    jwks_url: Some("http://new/certs".to_string()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            "init()",
            &mut sources,
        );
        assert_eq!(
            base.auth.unwrap().jwks_url.as_deref(),
            Some("http://new/certs")
        );
        assert_eq!(
            sources.get("auth.jwks_url").map(String::as_str),
            Some("init()")
        );
    }

    #[test]
    #[serial_test::serial]
    fn test_ignore_config_files_skips_toml_override_check_and_records_sources() {
        let (resolved, sources) = resolve_configuration_with_sources(
            Some(Configuration {
                kms: Some(crate::config::KmsConfig {
                    provider: Some("none".to_string()),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            None,
            true,
        );
        assert_eq!(resolved.kms.provider, "none");
        assert_eq!(
            sources.get("kms.provider").map(String::as_str),
            Some("init()")
        );
        assert!(!sources.values().any(|v| v.starts_with("user_toml:")
            || v.starts_with("system_toml:")
            || v.starts_with("project_toml:")));
    }
}
