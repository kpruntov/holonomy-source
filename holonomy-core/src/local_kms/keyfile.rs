use crate::local_kms::{canonical_aad_bytes, expand_tilde, read_keyfile_checked};
use crate::manager::crypto_manager::{CryptoError, KmsProvider, check_not_mock_kms_ciphertext};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use rand::Rng;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

const WIRE_MAGIC: &[u8; 4] = b"HLK1";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// Parses a 32-byte symmetric key encoded as 64-character hex or Base64 (standard or URL-safe).
pub fn parse_symmetric_key_material(raw: &str) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CryptoError::KmsFailed(
            "Symmetric key material is empty".to_string(),
        ));
    }

    let mut decoded = if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(trimmed)
            .map_err(|e| CryptoError::KmsFailed(format!("Invalid hex key material: {}", e)))?
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(trimmed)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
            .map_err(|e| {
                CryptoError::KmsFailed(format!(
                    "Invalid symmetric key encoding (expected 64-char hex or base64 32-byte key): {}",
                    e
                ))
            })?
    };

    if decoded.len() != 32 {
        let len = decoded.len();
        decoded.zeroize();
        return Err(CryptoError::KmsFailed(format!(
            "Symmetric key must be exactly 32 bytes, got {}",
            len
        )));
    }

    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&decoded);
    decoded.zeroize();
    Ok(key)
}

fn read_env_key_var(var_name: &str) -> Result<Zeroizing<String>, CryptoError> {
    let trimmed = var_name.trim();
    std::env::var(trimmed)
        .map(Zeroizing::new)
        .map_err(|e| match e {
            std::env::VarError::NotPresent => CryptoError::KeyUnavailable(format!(
                "Environment variable '{}' for local KMS key is not set",
                trimmed
            )),
            std::env::VarError::NotUnicode(_) => CryptoError::KmsFailed(format!(
                "Environment variable '{}' contains non-UTF-8 data",
                trimmed
            )),
        })
}

fn validate_key_stem(stem: &str) -> Result<&str, CryptoError> {
    if stem.is_empty()
        || stem == "."
        || stem.contains('/')
        || stem.contains('\\')
        || stem.contains(':')
        || stem.contains("..")
        || stem.contains('\0')
    {
        return Err(CryptoError::KmsFailed(format!(
            "Invalid local key identifier '{}': path traversal characters are forbidden",
            stem
        )));
    }
    Ok(stem)
}

fn normalize_local_stem(key_id: &str) -> &str {
    key_id
        .trim()
        .strip_prefix("local://")
        .unwrap_or_else(|| key_id.trim())
}

/// Local symmetric KMS adapter backed by owner-only key files, key directories, or environment variables.
pub struct KeyfileKmsAdapter {
    default_key_id: String,
    keys: HashMap<String, Zeroizing<[u8; 32]>>,
    key_dir: Option<PathBuf>,
    allow_env_lookup: bool,
    allowed_env_vars: HashSet<String>,
}

impl KeyfileKmsAdapter {
    /// Creates an adapter preloaded with a single key read from an owner-only file.
    pub fn from_key_file(key_id: String, path: &Path) -> Result<Self, CryptoError> {
        let key_id = key_id.trim().to_string();
        let expanded = expand_tilde(&path.to_string_lossy());
        let raw = read_keyfile_checked(&expanded)?;
        let key = parse_symmetric_key_material(&raw)?;
        let mut adapter = Self {
            default_key_id: key_id.clone(),
            keys: HashMap::new(),
            key_dir: None,
            allow_env_lookup: false,
            allowed_env_vars: HashSet::new(),
        };
        adapter = adapter.with_key(key_id, key);
        Ok(adapter)
    }

    /// Creates an adapter loading all `*.key` files from `dir` with permission checks.
    pub fn from_key_dir(default_key_id: String, dir: &Path) -> Result<Self, CryptoError> {
        let default_key_id = default_key_id.trim().to_string();
        let expanded = expand_tilde(&dir.to_string_lossy());
        if !expanded.is_dir() {
            return Err(CryptoError::KmsFailed(format!(
                "Key directory {:?} does not exist or is not a directory",
                expanded
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(&expanded).map_err(|e| {
                CryptoError::KmsFailed(format!(
                    "Failed to stat key directory {:?}: {}",
                    expanded, e
                ))
            })?;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o002 != 0 {
                return Err(CryptoError::KmsFailed(format!(
                    "Key directory {:?} is world-writable (mode {:o})",
                    expanded, mode
                )));
            }
        }

        let mut adapter = Self {
            default_key_id,
            keys: HashMap::new(),
            key_dir: Some(expanded.clone()),
            allow_env_lookup: false,
            allowed_env_vars: HashSet::new(),
        };

        let entries = std::fs::read_dir(&expanded).map_err(|e| {
            CryptoError::KmsFailed(format!(
                "Failed to read key directory {:?}: {}",
                expanded, e
            ))
        })?;

        for entry in entries {
            let entry = entry.map_err(|e| {
                CryptoError::KmsFailed(format!("Failed to inspect key directory entry: {}", e))
            })?;
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("key"))
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            {
                let raw = read_keyfile_checked(&path)?;
                let key = parse_symmetric_key_material(&raw)?;
                adapter = adapter.with_key(format!("local://{}", stem), key);
            }
        }

        Ok(adapter)
    }

    /// Creates an adapter resolving keys from `env://<VAR>` or optional inline key material.
    pub fn from_env(
        default_key_id: String,
        raw_value_or_var: Option<&str>,
    ) -> Result<Self, CryptoError> {
        let default_key_id = default_key_id.trim().to_string();
        let mut allowed_env_vars = HashSet::new();
        if let Some(var) = default_key_id.strip_prefix("env://") {
            let trimmed = var.trim();
            if !trimmed.is_empty() {
                allowed_env_vars.insert(trimmed.to_string());
            }
        }
        if let Some(raw) = raw_value_or_var.map(str::trim)
            && let Some(var) = raw.strip_prefix("env://")
        {
            let trimmed = var.trim();
            if !trimmed.is_empty() {
                allowed_env_vars.insert(trimmed.to_string());
            }
        }
        let mut adapter = Self {
            default_key_id: default_key_id.clone(),
            keys: HashMap::new(),
            key_dir: None,
            allow_env_lookup: !allowed_env_vars.is_empty(),
            allowed_env_vars,
        };

        if let Some(raw) = raw_value_or_var.map(str::trim).filter(|s| !s.is_empty()) {
            let key = if let Some(var_name) = raw.strip_prefix("env://") {
                if default_key_id.starts_with("env://") && default_key_id != raw {
                    return Err(CryptoError::KmsFailed(format!(
                        "Conflicting env:// key IDs: default '{}' vs source '{}'",
                        default_key_id, raw
                    )));
                }
                let env_val = read_env_key_var(var_name)?;
                parse_symmetric_key_material(&env_val)?
            } else {
                parse_symmetric_key_material(raw)?
            };
            adapter = adapter.with_key(default_key_id, key);
        } else if let Some(var_name) = adapter.default_key_id.strip_prefix("env://") {
            let env_val = read_env_key_var(var_name)?;
            let key = parse_symmetric_key_material(&env_val)?;
            adapter = adapter.with_key(default_key_id, key);
        }

        Ok(adapter)
    }

    /// Registers a symmetric key under both its exact `key_id` and stripped `local://` stem.
    pub fn with_key(mut self, key_id: impl Into<String>, key: Zeroizing<[u8; 32]>) -> Self {
        let id = key_id.into();
        let trimmed = id.trim().to_string();
        let stem = normalize_local_stem(&trimmed).to_string();
        self.keys.insert(stem, key.clone());
        self.keys.insert(trimmed, key);
        self
    }

    /// Restricts `env://<VAR>` key lookup strictly to the explicitly allowlisted variable names.
    pub fn with_allowed_env_vars<I, S>(mut self, vars: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for raw in vars {
            let trimmed = raw.as_ref().trim();
            let var_name = trimmed.strip_prefix("env://").unwrap_or(trimmed).trim();
            if !var_name.is_empty() {
                self.allowed_env_vars.insert(var_name.to_string());
            }
        }
        self.allow_env_lookup = !self.allowed_env_vars.is_empty();
        self
    }

    /// Enables or disables `env://<VAR>` key lookup on this adapter.
    pub fn with_env_lookup(mut self, allow: bool) -> Self {
        self.allow_env_lookup = allow;
        if !allow {
            self.allowed_env_vars.clear();
        }
        self
    }

    fn resolve_key(
        &self,
        master_key_id: Option<&str>,
    ) -> Result<(String, Zeroizing<[u8; 32]>), CryptoError> {
        let effective_id = master_key_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.default_key_id);

        if effective_id.is_empty() {
            return Err(CryptoError::KmsFailed(
                "Local KMS requires a non-empty key identifier".to_string(),
            ));
        }

        if let Some(var_name) = effective_id.strip_prefix("env://") {
            if let Some(key) = self.keys.get(effective_id) {
                return Ok((effective_id.to_string(), key.clone()));
            }
            let var_name = var_name.trim();
            if var_name.is_empty() {
                return Err(CryptoError::KmsFailed(
                    "Empty environment variable name in env:// key identifier".to_string(),
                ));
            }
            if !self.allow_env_lookup || !self.allowed_env_vars.contains(var_name) {
                return Err(CryptoError::KmsFailed(format!(
                    "Environment key lookup is not allowlisted for '{}'",
                    effective_id
                )));
            }
            let env_val = read_env_key_var(var_name)?;
            let key = parse_symmetric_key_material(&env_val)?;
            return Ok((effective_id.to_string(), key));
        }

        if let Some(key) = self.keys.get(effective_id) {
            return Ok((effective_id.to_string(), key.clone()));
        }

        let stem = validate_key_stem(normalize_local_stem(effective_id))?;
        if let Some(key) = self.keys.get(stem) {
            return Ok((effective_id.to_string(), key.clone()));
        }

        if let Some(ref dir) = self.key_dir {
            let candidate = dir.join(format!("{}.key", stem));
            match std::fs::symlink_metadata(&candidate) {
                Ok(_) => {
                    let raw = read_keyfile_checked(&candidate)?;
                    let key = parse_symmetric_key_material(&raw)?;
                    return Ok((effective_id.to_string(), key));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(CryptoError::KmsFailed(format!(
                        "Failed to inspect local key file {:?}: {}",
                        candidate, e
                    )));
                }
            }
        }

        Err(CryptoError::KeyUnavailable(format!(
            "Local KMS key '{}' not found",
            effective_id
        )))
    }
}

#[async_trait::async_trait]
impl KmsProvider for KeyfileKmsAdapter {
    async fn decrypt_dek(
        &self,
        wrapped_dek_ciphertext: &[u8],
        context: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        self.decrypt_dek_with_key_id(wrapped_dek_ciphertext, context, None)
            .await
    }

    async fn wrap_key(
        &self,
        key: &[u8],
        context: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        self.wrap_key_with_key_id(key, context, None).await
    }

    async fn decrypt_dek_with_key_id(
        &self,
        wrapped_dek_ciphertext: &[u8],
        context: Option<&BTreeMap<String, String>>,
        master_key_id: Option<&str>,
    ) -> Result<Vec<u8>, CryptoError> {
        check_not_mock_kms_ciphertext(wrapped_dek_ciphertext, "Local Keyfile KMS")?;

        if wrapped_dek_ciphertext.len() < WIRE_MAGIC.len() + NONCE_LEN + TAG_LEN
            || &wrapped_dek_ciphertext[..WIRE_MAGIC.len()] != WIRE_MAGIC
        {
            return Err(CryptoError::DecryptionFailed);
        }

        let (resolved_id, key_bytes) = self.resolve_key(master_key_id)?;
        let cipher = Aes256Gcm::new_from_slice(key_bytes.as_slice())
            .map_err(|_| CryptoError::DecryptionFailed)?;

        let nonce_start = WIRE_MAGIC.len();
        let ct_start = nonce_start + NONCE_LEN;
        let nonce = Nonce::from_slice(&wrapped_dek_ciphertext[nonce_start..ct_start]);
        let aad = canonical_aad_bytes(Some(&resolved_id), context);

        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &wrapped_dek_ciphertext[ct_start..],
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)
    }

    async fn wrap_key_with_key_id(
        &self,
        key: &[u8],
        context: Option<&BTreeMap<String, String>>,
        master_key_id: Option<&str>,
    ) -> Result<Vec<u8>, CryptoError> {
        let (resolved_id, key_bytes) = self.resolve_key(master_key_id)?;
        let cipher = Aes256Gcm::new_from_slice(key_bytes.as_slice()).map_err(|e| {
            CryptoError::KmsFailed(format!("Failed to initialize AES-256-GCM: {}", e))
        })?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = canonical_aad_bytes(Some(&resolved_id), context);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: key,
                    aad: &aad,
                },
            )
            .map_err(|e| CryptoError::KmsFailed(format!("Local AES-256-GCM wrap failed: {}", e)))?;

        let mut out = Vec::with_capacity(WIRE_MAGIC.len() + NONCE_LEN + ciphertext.len());
        out.extend_from_slice(WIRE_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_key_classifies_unavailable_vs_policy_error() {
        let adapter = KeyfileKmsAdapter {
            default_key_id: "local://default".to_string(),
            keys: HashMap::new(),
            key_dir: None,
            allow_env_lookup: true,
            allowed_env_vars: HashSet::from(["HOLONOMY_TEST_MISSING_KEY_XYZ_12345".to_string()]),
        };

        assert!(matches!(
            adapter.resolve_key(Some("local://missing_key")),
            Err(CryptoError::KeyUnavailable(_))
        ));
        assert!(matches!(
            adapter.resolve_key(Some("env://HOLONOMY_TEST_MISSING_KEY_XYZ_12345")),
            Err(CryptoError::KeyUnavailable(_))
        ));
        assert!(matches!(
            adapter.resolve_key(Some("env://NOT_ALLOWLISTED_VAR")),
            Err(CryptoError::KmsFailed(_))
        ));
        assert!(matches!(
            adapter.resolve_key(Some("local://../escape")),
            Err(CryptoError::KmsFailed(_))
        ));
        assert!(matches!(
            KeyfileKmsAdapter::from_env(
                "env://HOLONOMY_TEST_MISSING_KEY_XYZ_12345".to_string(),
                Some("env://HOLONOMY_TEST_MISSING_KEY_XYZ_12345"),
            ),
            Err(CryptoError::KeyUnavailable(_))
        ));
    }
}
