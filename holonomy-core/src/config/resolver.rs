// @trace TASK-028
// @trace TASK-128
// @trace TASK-130
use super::Configuration;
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
pub struct ResolvedKmsConfig {
    pub provider: String,
    pub endpoint: String,
    pub key_id: String,
    pub region: String,
    pub token_file_path: String,
    pub credential: String,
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
            .finish()
    }
}

#[derive(Debug, Clone, Zeroize, Default)]
pub struct ResolvedPolicyConfig {
    pub central_bucket: String,
    pub cache_ttl_hours: u32,
    pub hash_salt: String,
    pub public_key: String,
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

/// Exposes O(1) thread-safe access to the resolved configuration.
pub fn get_config() -> &'static ResolvedConfiguration {
    CONFIG_RESOLVER.get_or_init(|| resolve_configuration(None, None))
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
    let resolved = resolve_configuration(Some(programmatic), None);
    CONFIG_RESOLVER.set(resolved).map_err(|_| ConfigInitError)
}

fn merge_config(base: &mut Configuration, over: Configuration) {
    if let Some(k) = over.kms {
        let mut b = base.kms.take().unwrap_or_default();
        if k.provider.is_some() {
            b.provider = k.provider;
        }
        if k.endpoint.is_some() {
            b.endpoint = k.endpoint;
        }
        if k.key_id.is_some() {
            b.key_id = k.key_id;
        }
        if k.region.is_some() {
            b.region = k.region;
        }
        if k.token_file_path.is_some() {
            b.token_file_path = k.token_file_path;
        }
        if k.credential.is_some() {
            b.credential = k.credential;
        }
        base.kms = Some(b);
    }
    if let Some(p) = over.policy {
        let mut b = base.policy.take().unwrap_or_default();
        if p.central_bucket.is_some() {
            b.central_bucket = p.central_bucket;
        }
        if p.cache_ttl_hours.is_some() {
            b.cache_ttl_hours = p.cache_ttl_hours;
        }
        if p.hash_salt.is_some() {
            b.hash_salt = p.hash_salt;
        }
        if p.public_key.is_some() {
            b.public_key = p.public_key;
        }
        base.policy = Some(b);
    }
    if let Some(s) = over.storage {
        let mut b = base.storage.take().unwrap_or_default();
        if s.endpoint.is_some() {
            b.endpoint = s.endpoint;
        }
        if s.region.is_some() {
            b.region = s.region;
        }
        base.storage = Some(b);
    }
    if let Some(a) = over.auth {
        let mut b = base.auth.take().unwrap_or_default();
        if a.provider.is_some() {
            b.provider = a.provider;
        }
        if a.jwks_url.is_some() {
            b.jwks_url = a.jwks_url;
        }
        if a.audience.is_some() {
            b.audience = a.audience;
        }
        if a.issuer.is_some() {
            b.issuer = a.issuer;
        }
        if a.client_id.is_some() {
            b.client_id = a.client_id;
        }
        if a.credential_file.is_some() {
            b.credential_file = a.credential_file;
        }
        if a.client_secret.is_some() {
            b.client_secret = a.client_secret;
        }
        if a.scope.is_some() {
            b.scope = a.scope;
        }
        base.auth = Some(b);
    }
    if let Some(t) = over.telemetry {
        let mut b = base.telemetry.take().unwrap_or_default();
        if t.endpoint.is_some() {
            b.endpoint = t.endpoint;
        }
        if t.auth_token.is_some() {
            b.auth_token = t.auth_token;
        }
        base.telemetry = Some(b);
    }
    if let Some(l) = over.license {
        let mut b = base.license.take().unwrap_or_default();
        if l.key.is_some() {
            b.key = l.key;
        }
        base.license = Some(b);
    }
}

/// Normalizes an S3/R2 bucket name by stripping optional `s3://` or `r2://` scheme prefixes and slashes.
pub fn normalize_bucket_name(bucket: &str) -> String {
    let trimmed = bucket.trim();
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
    let mut merged = Configuration::default();

    // Layer 5: System TOML
    if let Ok(content) = fs::read_to_string(default_system_config_path())
        && let Ok(cfg) = Configuration::from_toml(&content)
    {
        merge_config(&mut merged, cfg);
    }

    // Layer 4: User TOML
    if let Some(user_toml_path) = default_user_config_path()
        && let Ok(content) = fs::read_to_string(user_toml_path)
        && let Ok(cfg) = Configuration::from_toml(&content)
    {
        merge_config(&mut merged, cfg);
    }

    // Layer 3: Project TOML (Crawl upwards from current directory)
    if let Ok(mut current_dir) = env::current_dir() {
        loop {
            let toml_path = current_dir.join(".holonomy.toml");
            if let Ok(content) = fs::read_to_string(&toml_path) {
                if let Ok(cfg) = Configuration::from_toml(&content) {
                    merge_config(&mut merged, cfg);
                }
                break; // Found the nearest project config, stop searching
            }
            if !current_dir.pop() {
                break; // Reached the root directory without finding the file
            }
        }
    }

    // Fallback/Testing TOML Override
    if let Some(content) = toml_override
        && let Ok(cfg) = Configuration::from_toml(content)
    {
        merge_config(&mut merged, cfg);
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
    if let Ok(v) = env::var("HOLONOMY_KMS_TOKEN_FILE_PATH") {
        env_kms.token_file_path = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_KMS_CREDENTIAL") {
        env_kms.credential = Some(v);
    }
    env_cfg.kms = Some(env_kms);

    let mut env_pol = super::PolicyConfig::default();
    if let Ok(v) = env::var("HOLONOMY_POLICY_BUCKET") {
        env_pol.central_bucket = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_CACHE_TTL_HOURS")
        && let Ok(n) = v.parse()
    {
        env_pol.cache_ttl_hours = Some(n);
    }
    if let Ok(v) = env::var("HOLONOMY_HASH_SALT") {
        env_pol.hash_salt = Some(v);
    }
    if let Ok(v) = env::var("HOLONOMY_PUBLIC_KEY") {
        env_pol.public_key = Some(v);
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

    merge_config(&mut merged, env_cfg);

    // Layer 1: Programmatic overrides
    if let Some(prog) = programmatic {
        merge_config(&mut merged, prog);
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
        },
        policy: ResolvedPolicyConfig {
            central_bucket,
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
    }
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
    fs::write(config_path, serialized)
        .map_err(|e| format!("Failed to write config file {:?}: {}", config_path, e))?;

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
}
