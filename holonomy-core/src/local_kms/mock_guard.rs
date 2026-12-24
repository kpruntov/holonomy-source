use crate::manager::crypto_manager::{CryptoError, KmsProvider};
use std::collections::BTreeMap;

/// Context key populated by orchestrators so `GuardedMockKmsProvider` verifies the real write target URI.
pub const TARGET_URI_CONTEXT_KEY: &str = "holonomy_target_uri";

/// Returns `true` when `url` is an `http`/`https` URL targeting a loopback host (`localhost`, `127.0.0.1`, or `[::1]`).
pub fn is_loopback_host(url: &str) -> bool {
    let trimmed = url.trim();
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    matches!(
        parsed.host_str(),
        Some("localhost") | Some("127.0.0.1") | Some("::1") | Some("[::1]")
    )
}

/// Returns `true` when `target_uri` is a local `file://` path (no remote host), bare local path,
/// loopback HTTP/HTTPS URL, or S3/R2 URI paired with a loopback `resolved_endpoint`.
pub fn is_loopback_or_local_target(target_uri: &str, resolved_endpoint: Option<&str>) -> bool {
    let trimmed = target_uri.trim();
    if trimmed.is_empty() || trimmed.starts_with("//") {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("file://") {
        let Ok(parsed) = reqwest::Url::parse(trimmed) else {
            return false;
        };
        return matches!(parsed.host_str(), None | Some("") | Some("localhost"));
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return is_loopback_host(trimmed);
    }
    if lower.starts_with("s3://") || lower.starts_with("s3a://") || lower.starts_with("r2://") {
        return resolved_endpoint.is_some_and(is_loopback_host);
    }
    if trimmed.contains("://") {
        return false;
    }
    // Reject bare URI/host:port forms such as `s3:bucket/key` or `10.0.0.1:9000/bucket`.
    // Permit Windows drive paths (`C:\...` or `C:/...`).
    if let Some(colon_idx) = trimmed.find(':') {
        let before_slash = trimmed
            .find(['/', '\\'])
            .map(|slash_idx| colon_idx < slash_idx)
            .unwrap_or(true);
        if before_slash {
            let bytes = trimmed.as_bytes();
            let is_windows_drive = colon_idx == 1
                && bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && (bytes[2] == b'/' || bytes[2] == b'\\');
            if !is_windows_drive {
                return false;
            }
        }
    }
    true
}

/// Emits a prominent warning and fails closed if a mock component targets a non-localhost or missing URI.
pub fn guard_mock_target(
    target_uri: Option<&str>,
    resolved_endpoint: Option<&str>,
    component: &str,
) -> Result<(), CryptoError> {
    eprintln!(
        "WARNING: Holonomy {} is running in insecure 'mock' test mode. Never use mock mode for real data.",
        component
    );
    let uri = target_uri
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CryptoError::KmsFailed(format!(
                "Refusing mock {} operation without an explicit target URI (fail-closed guard).",
                component
            ))
        })?;
    if !is_loopback_or_local_target(uri, resolved_endpoint) {
        return Err(CryptoError::KmsFailed(format!(
            "Refusing mock {} operation against non-localhost target '{}' (endpoint={:?}). Use real KMS/auth or a local/loopback target.",
            component, uri, resolved_endpoint
        )));
    }
    Ok(())
}

/// Guarded test-only `KmsProvider` that refuses wrapping for non-localhost or unverified targets.
pub struct GuardedMockKmsProvider {
    resolved_endpoint: Option<String>,
    allow_missing_target_for_unit_tests: bool,
}

impl GuardedMockKmsProvider {
    /// Creates a fail-closed guarded mock provider requiring local or loopback targets.
    pub fn new(resolved_endpoint: Option<String>) -> Self {
        Self {
            resolved_endpoint,
            allow_missing_target_for_unit_tests: false,
        }
    }

    /// Creates an unchecked mock provider strictly for low-level unit tests without a target URI.
    pub fn new_unchecked_for_tests() -> Self {
        Self {
            resolved_endpoint: None,
            allow_missing_target_for_unit_tests: true,
        }
    }
}

#[async_trait::async_trait]
impl KmsProvider for GuardedMockKmsProvider {
    async fn decrypt_dek(
        &self,
        wrapped_dek_ciphertext: &[u8],
        context: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        if let Some(uri) = context
            .and_then(|c| c.get(TARGET_URI_CONTEXT_KEY))
            .map(String::as_str)
        {
            guard_mock_target(Some(uri), self.resolved_endpoint.as_deref(), "KMS")?;
        } else {
            eprintln!(
                "WARNING: Holonomy KMS is running in insecure 'mock' test mode. Never use mock mode for real data."
            );
        }
        if let Some(stripped) = wrapped_dek_ciphertext.strip_prefix(b"kms_wrapped:") {
            Ok(stripped.to_vec())
        } else {
            Err(CryptoError::DecryptionFailed)
        }
    }

    async fn wrap_key(
        &self,
        key: &[u8],
        context: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        let target_uri = context
            .and_then(|c| c.get(TARGET_URI_CONTEXT_KEY))
            .map(String::as_str);

        if let Some(uri) = target_uri {
            guard_mock_target(Some(uri), self.resolved_endpoint.as_deref(), "KMS")?;
        } else if self.allow_missing_target_for_unit_tests {
            eprintln!(
                "WARNING: Holonomy KMS is running in insecure 'mock' test mode. Never use mock mode for real data."
            );
        } else {
            return Err(CryptoError::KmsFailed(
                "Refusing mock KMS wrap without an explicit local/loopback target URI (fail-closed guard)."
                    .to_string(),
            ));
        }

        let mut wrapped = b"kms_wrapped:".to_vec();
        wrapped.extend_from_slice(key);
        Ok(wrapped)
    }

    fn requires_target_uri_guard(&self) -> bool {
        !self.allow_missing_target_for_unit_tests
    }

    fn mock_guard_endpoint(&self) -> Option<&str> {
        self.resolved_endpoint.as_deref()
    }
}
