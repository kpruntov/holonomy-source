// @trace TASK-024
// @trace TASK-095
use base64::{Engine as _, engine::general_purpose::STANDARD as base64_standard};
use reqwest::Client;
use serde::{Deserialize, Serialize};

pub struct VaultAdapter {
    client: Client,
    endpoint: String,
    token: String,
    key_name: String,
}

#[derive(Serialize)]
struct EncryptRequest {
    plaintext: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    context: Option<String>,
}

#[derive(Deserialize)]
struct VaultResponse {
    data: VaultData,
}

#[derive(Deserialize)]
struct VaultData {
    ciphertext: Option<String>,
    plaintext: Option<String>,
}

#[derive(Serialize)]
struct DecryptRequest {
    ciphertext: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    context: Option<String>,
}

fn classify_vault_decrypt_http_error(
    status: reqwest::StatusCode,
    body: &str,
) -> crate::manager::crypto_manager::CryptoError {
    use crate::manager::crypto_manager::CryptoError;

    // Parse Vault's structured {"errors": [...]} envelope; bare HTTP 404 can mean wrong mount/proxy path.
    let errors: Vec<String> = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("errors").and_then(|e| e.as_array()).cloned())
        .map(|arr| {
            arr.into_iter()
                .filter_map(|item| item.as_str().map(|s| s.to_ascii_lowercase()))
                .collect()
        })
        .unwrap_or_default();

    let is_key_retired = status == reqwest::StatusCode::BAD_REQUEST
        && errors.iter().any(|msg| {
            msg.contains("encryption key not found")
                || msg.contains("key not found")
                || msg.contains("key is disabled")
                || msg.contains("ciphertext or signature version is disallowed by policy")
        });

    if is_key_retired {
        CryptoError::KeyUnavailable(format!("Vault decrypt error: {} - {}", status, body))
    } else if status == reqwest::StatusCode::BAD_REQUEST {
        CryptoError::DecryptionFailed
    } else {
        CryptoError::KmsFailed(format!("Vault decrypt error: {} - {}", status, body))
    }
}

impl VaultAdapter {
    pub fn new(endpoint: String, token: String, key_name: String) -> Self {
        Self {
            client: Client::new(),
            endpoint,
            token,
            key_name,
        }
    }
}

#[async_trait::async_trait]
impl crate::manager::crypto_manager::KmsProvider for VaultAdapter {
    async fn wrap_key(
        &self,
        key: &[u8],
        context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, crate::manager::crypto_manager::CryptoError> {
        self.wrap_key_with_key_id(key, context, None).await
    }

    async fn decrypt_dek_with_key_id(
        &self,
        wrapped_dek_ciphertext: &[u8],
        context: Option<&std::collections::BTreeMap<String, String>>,
        master_key_id: Option<&str>,
    ) -> Result<Vec<u8>, crate::manager::crypto_manager::CryptoError> {
        crate::manager::crypto_manager::check_not_mock_kms_ciphertext(
            wrapped_dek_ciphertext,
            "Vault KMS",
        )?;
        let target_key = master_key_id.unwrap_or(&self.key_name);
        let url = format!("{}/v1/transit/decrypt/{}", self.endpoint, target_key);

        let context_str = context.map(|ctx| {
            let json = serde_json::to_string(ctx).unwrap_or_default();
            base64_standard.encode(json.as_bytes())
        });

        let ciphertext_str = std::str::from_utf8(wrapped_dek_ciphertext)
            .map_err(|_| crate::manager::crypto_manager::CryptoError::DecryptionFailed)?;

        let req_body = DecryptRequest {
            ciphertext: ciphertext_str.to_string(),
            context: context_str,
        };

        let res = self
            .client
            .post(&url)
            .header("X-Vault-Token", &self.token)
            .json(&req_body)
            .send()
            .await
            .map_err(|e| crate::manager::crypto_manager::CryptoError::KmsFailed(e.to_string()))?;

        if !res.status().is_success() {
            let status = res.status();
            let body = res.text().await.unwrap_or_default();
            return Err(classify_vault_decrypt_http_error(status, &body));
        }

        let resp_json: VaultResponse = res
            .json()
            .await
            .map_err(|e| crate::manager::crypto_manager::CryptoError::KmsFailed(e.to_string()))?;
        let b64_plaintext = resp_json
            .data
            .plaintext
            .ok_or(crate::manager::crypto_manager::CryptoError::DecryptionFailed)?;

        let decoded = base64_standard
            .decode(&b64_plaintext)
            .map_err(|_| crate::manager::crypto_manager::CryptoError::DecryptionFailed)?;
        Ok(decoded)
    }

    async fn wrap_key_with_key_id(
        &self,
        key: &[u8],
        context: Option<&std::collections::BTreeMap<String, String>>,
        master_key_id: Option<&str>,
    ) -> Result<Vec<u8>, crate::manager::crypto_manager::CryptoError> {
        let target_key = master_key_id.unwrap_or(&self.key_name);
        let b64_plaintext = base64_standard.encode(key);
        let url = format!("{}/v1/transit/encrypt/{}", self.endpoint, target_key);

        let context_str = context.map(|ctx| {
            let json = serde_json::to_string(ctx).unwrap_or_default();
            base64_standard.encode(json.as_bytes())
        });

        let req_body = EncryptRequest {
            plaintext: b64_plaintext,
            context: context_str,
        };

        let res = self
            .client
            .post(&url)
            .header("X-Vault-Token", &self.token)
            .json(&req_body)
            .send()
            .await
            .map_err(|e| crate::manager::crypto_manager::CryptoError::KmsFailed(e.to_string()))?;

        if !res.status().is_success() {
            let status = res.status();
            let body = res.text().await.unwrap_or_default();
            return Err(crate::manager::crypto_manager::CryptoError::KmsFailed(
                format!("Vault encrypt error: {} - {}", status, body),
            ));
        }

        let resp_json: VaultResponse = res
            .json()
            .await
            .map_err(|e| crate::manager::crypto_manager::CryptoError::KmsFailed(e.to_string()))?;
        let ciphertext = resp_json.data.ciphertext.ok_or_else(|| {
            crate::manager::crypto_manager::CryptoError::KmsFailed(
                "Missing ciphertext in response".to_string(),
            )
        })?;

        Ok(ciphertext.into_bytes())
    }

    async fn decrypt_dek(
        &self,
        wrapped_dek_ciphertext: &[u8],
        context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, crate::manager::crypto_manager::CryptoError> {
        self.decrypt_dek_with_key_id(wrapped_dek_ciphertext, context, None)
            .await
    }

    fn wrapped_dek_is_utf8_wire_string(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manager::crypto_manager::{CryptoError, KmsProvider};

    #[tokio::test]
    async fn test_vault_adapter_rejects_mock_kms_ciphertext_with_clear_error() {
        let adapter = VaultAdapter::new(
            "http://127.0.0.1:1".to_string(),
            "vault-token".to_string(),
            "my-key".to_string(),
        );
        let err = adapter
            .decrypt_dek(b"kms_wrapped:123456", None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, CryptoError::KmsFailed(ref msg) if msg.contains("encrypted with Mock KMS") && msg.contains("Vault KMS"))
        );
    }

    #[test]
    fn test_classify_vault_decrypt_http_error() {
        // Bare 404 (e.g. unmounted transit path or wrong endpoint) must NOT look like key retirement.
        assert!(matches!(
            classify_vault_decrypt_http_error(reqwest::StatusCode::NOT_FOUND, r#"{"errors":[]}"#),
            CryptoError::KmsFailed(_)
        ));
        assert!(matches!(
            classify_vault_decrypt_http_error(
                reqwest::StatusCode::BAD_REQUEST,
                r#"{"errors":["encryption key not found"]}"#
            ),
            CryptoError::KeyUnavailable(_)
        ));
        assert!(matches!(
            classify_vault_decrypt_http_error(
                reqwest::StatusCode::BAD_REQUEST,
                r#"{"errors":["ciphertext or signature version is disallowed by policy"]}"#
            ),
            CryptoError::KeyUnavailable(_)
        ));
        assert!(matches!(
            classify_vault_decrypt_http_error(
                reqwest::StatusCode::FORBIDDEN,
                r#"{"errors":["permission denied"]}"#
            ),
            CryptoError::KmsFailed(_)
        ));
        assert!(matches!(
            classify_vault_decrypt_http_error(
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                r#"{"errors":["Vault is sealed"]}"#
            ),
            CryptoError::KmsFailed(_)
        ));
        assert!(matches!(
            classify_vault_decrypt_http_error(
                reqwest::StatusCode::BAD_REQUEST,
                r#"{"errors":["invalid ciphertext"]}"#
            ),
            CryptoError::DecryptionFailed
        ));
    }
}
