// @trace TASK-064
// @trace FR-002
use base64::{Engine as _, engine::general_purpose::STANDARD as base64_standard};
use gcp_auth::{Token, TokenProvider, provider};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::error::Error;
use std::sync::Arc;

pub struct GcpAdapter {
    client: Client,
    auth_provider: Arc<dyn TokenProvider>,
    key_id: String, // e.g., projects/*/locations/*/keyRings/*/cryptoKeys/*
    endpoint_url: String,
}

#[derive(Serialize)]
struct EncryptRequest {
    plaintext: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    additional_authenticated_data: Option<String>,
}

#[derive(Deserialize)]
struct EncryptResponse {
    ciphertext: Option<String>,
}

#[derive(Serialize)]
struct DecryptRequest {
    ciphertext: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    additional_authenticated_data: Option<String>,
}

#[derive(Deserialize)]
struct DecryptResponse {
    plaintext: Option<String>,
}

struct StaticBearerTokenProvider {
    token: Arc<Token>,
}

impl StaticBearerTokenProvider {
    fn from_raw_token(raw_token: &str) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let payload = serde_json::json!({
            "access_token": raw_token.trim(),
            "expires_in": 3600
        })
        .to_string();
        let token: Token = serde_json::from_str(&payload)?;
        Ok(Self {
            token: Arc::new(token),
        })
    }
}

#[async_trait::async_trait]
impl TokenProvider for StaticBearerTokenProvider {
    async fn token(&self, _scopes: &[&str]) -> Result<Arc<Token>, gcp_auth::Error> {
        Ok(self.token.clone())
    }

    async fn project_id(&self) -> Result<Arc<str>, gcp_auth::Error> {
        Ok(Arc::from(""))
    }
}

fn expand_tilde_path(raw_path: &str) -> std::path::PathBuf {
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
    std::path::PathBuf::from(raw_path)
}

fn load_provider_from_file(
    raw_path: &str,
) -> Result<Arc<dyn TokenProvider>, Box<dyn Error + Send + Sync>> {
    let expanded = expand_tilde_path(raw_path);
    let content = std::fs::read_to_string(&expanded)?;
    if content.trim_start().starts_with('{') {
        let sa = gcp_auth::CustomServiceAccount::from_file(&expanded)?;
        Ok(Arc::new(sa))
    } else {
        Ok(Arc::new(StaticBearerTokenProvider::from_raw_token(
            &content,
        )?))
    }
}

fn classify_gcp_decrypt_http_error(
    status: reqwest::StatusCode,
    body: &str,
) -> crate::manager::crypto_manager::CryptoError {
    use crate::manager::crypto_manager::CryptoError;

    let parsed = serde_json::from_str::<serde_json::Value>(body).ok();
    let err_status = parsed
        .as_ref()
        .and_then(|v| v.get("error"))
        .and_then(|e| e.get("status"))
        .and_then(|s| s.as_str())
        .unwrap_or("");
    let err_msg = parsed
        .as_ref()
        .and_then(|v| v.get("error"))
        .and_then(|e| e.get("message"))
        .and_then(|m| m.as_str())
        .unwrap_or(body);
    let lower_msg = err_msg.to_ascii_lowercase();

    // Require a parsed Google API error envelope so bare proxy/endpoint 404s never look like retirement.
    let is_not_found = err_status == "NOT_FOUND";
    let is_retired_precondition = status == reqwest::StatusCode::BAD_REQUEST
        && err_status == "FAILED_PRECONDITION"
        && (lower_msg.contains("disabled")
            || lower_msg.contains("destroyed")
            || lower_msg.contains("scheduled for destruction")
            || lower_msg.contains("destroy_scheduled")
            || lower_msg.contains("destroy scheduled")
            || lower_msg.contains("not enabled"));

    if is_not_found || is_retired_precondition {
        CryptoError::KeyUnavailable(format!("GCP KMS decrypt error: {} - {}", status, body))
    } else {
        CryptoError::KmsFailed(format!(
            "GCP KMS decrypt failed. Are you logged in? Try 'gcloud auth application-default login'. Underlying error: {} - {}",
            status, body
        ))
    }
}

impl GcpAdapter {
    pub async fn new(
        key_id: String,
        endpoint_url: Option<String>,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        Self::new_with_credentials(key_id, endpoint_url, None, None).await
    }

    /// Initializes GCP KMS with explicit fallback: inline credential -> token/SA key file -> standard ADC.
    pub async fn new_with_credentials(
        key_id: String,
        endpoint_url: Option<String>,
        credential: Option<&str>,
        token_file_path: Option<&str>,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let auth_provider: Arc<dyn TokenProvider> = if let Some(raw_cred) =
            credential.map(str::trim).filter(|s| !s.is_empty())
        {
            if raw_cred.starts_with('{') {
                Arc::new(gcp_auth::CustomServiceAccount::from_json(raw_cred)?)
            } else if expand_tilde_path(raw_cred).is_file() {
                load_provider_from_file(raw_cred)?
            } else {
                Arc::new(StaticBearerTokenProvider::from_raw_token(raw_cred)?)
            }
        } else if let Some(raw_path) = token_file_path.map(str::trim).filter(|s| !s.is_empty()) {
            load_provider_from_file(raw_path)?
        } else {
            provider().await?
        };

        let endpoint =
            endpoint_url.unwrap_or_else(|| "https://cloudkms.googleapis.com".to_string());
        Ok(Self {
            client: Client::new(),
            auth_provider,
            key_id,
            endpoint_url: endpoint,
        })
    }

    pub fn new_with_provider(
        key_id: String,
        endpoint_url: String,
        auth_provider: Arc<dyn TokenProvider>,
    ) -> Self {
        Self {
            client: Client::new(),
            auth_provider,
            key_id,
            endpoint_url,
        }
    }

    pub fn set_client(&mut self, client: Client) {
        self.client = client;
    }

    async fn get_token(&self) -> Result<Arc<Token>, Box<dyn Error + Send + Sync>> {
        let scopes = &["https://www.googleapis.com/auth/cloud-platform"];
        let token = self.auth_provider.token(scopes).await?;
        Ok(token)
    }

    pub async fn encrypt(
        &self,
        key_name: &str,
        plaintext: &[u8],
        encryption_context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<String, Box<dyn Error + Send + Sync>> {
        let b64_plaintext = base64_standard.encode(plaintext);

        let url = format!("{}/v1/{}:encrypt", self.endpoint_url, key_name);

        let context_str = encryption_context.map(|ctx| {
            let json = serde_json::to_string(ctx).unwrap_or_default();
            base64_standard.encode(json.as_bytes())
        });

        let req_body = EncryptRequest {
            plaintext: b64_plaintext,
            additional_authenticated_data: context_str,
        };

        let token = self.get_token().await?;

        let res = self
            .client
            .post(&url)
            .bearer_auth(token.as_str())
            .json(&req_body)
            .send()
            .await?;

        if !res.status().is_success() {
            let status = res.status();
            let body = res.text().await.unwrap_or_default();
            return Err(format!("GCP KMS encrypt error: {} - {}", status, body).into());
        }

        let resp_json: EncryptResponse = res.json().await?;
        let ciphertext = resp_json
            .ciphertext
            .ok_or("Missing ciphertext in GCP response")?;

        Ok(ciphertext)
    }

    async fn decrypt_crypto(
        &self,
        key_name: &str,
        ciphertext: &str,
        encryption_context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, crate::manager::crypto_manager::CryptoError> {
        use crate::manager::crypto_manager::CryptoError;

        let url = format!("{}/v1/{}:decrypt", self.endpoint_url, key_name);

        let context_str = encryption_context.map(|ctx| {
            let json = serde_json::to_string(ctx).unwrap_or_default();
            base64_standard.encode(json.as_bytes())
        });

        let req_body = DecryptRequest {
            ciphertext: ciphertext.to_string(),
            additional_authenticated_data: context_str,
        };

        let token = self.get_token().await.map_err(|e| {
            CryptoError::KmsFailed(format!(
                "GCP KMS decrypt failed. Are you logged in? Try 'gcloud auth application-default login'. Underlying error: {}",
                e
            ))
        })?;

        let res = self
            .client
            .post(&url)
            .bearer_auth(token.as_str())
            .json(&req_body)
            .send()
            .await
            .map_err(|e| {
                CryptoError::KmsFailed(format!("GCP KMS decrypt transport error: {}", e))
            })?;

        if !res.status().is_success() {
            let status = res.status();
            let body = res.text().await.unwrap_or_default();
            return Err(classify_gcp_decrypt_http_error(status, &body));
        }

        let resp_json: DecryptResponse = res.json().await.map_err(|e| {
            CryptoError::KmsFailed(format!("GCP KMS invalid decrypt response: {}", e))
        })?;
        let b64_plaintext = resp_json.plaintext.ok_or_else(|| {
            CryptoError::KmsFailed("Missing plaintext in GCP response".to_string())
        })?;

        base64_standard
            .decode(&b64_plaintext)
            .map_err(|e| CryptoError::KmsFailed(format!("Invalid base64 plaintext: {}", e)))
    }

    pub async fn decrypt(
        &self,
        key_name: &str,
        ciphertext: &str,
        encryption_context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        self.decrypt_crypto(key_name, ciphertext, encryption_context)
            .await
            .map_err(|e| Box::new(e) as Box<dyn Error + Send + Sync>)
    }
}

#[async_trait::async_trait]
impl crate::manager::crypto_manager::KmsProvider for GcpAdapter {
    async fn decrypt_dek(
        &self,
        wrapped_dek_ciphertext: &[u8],
        context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, crate::manager::crypto_manager::CryptoError> {
        self.decrypt_dek_with_key_id(wrapped_dek_ciphertext, context, None)
            .await
    }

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
            "GCP KMS",
        )?;
        let ciphertext_str = String::from_utf8(wrapped_dek_ciphertext.to_vec()).map_err(|_| {
            crate::manager::crypto_manager::CryptoError::KmsFailed("Invalid ciphertext".to_string())
        })?;
        let target_key_id = master_key_id.unwrap_or(&self.key_id);
        self.decrypt_crypto(target_key_id, &ciphertext_str, context)
            .await
    }

    async fn wrap_key_with_key_id(
        &self,
        key: &[u8],
        context: Option<&std::collections::BTreeMap<String, String>>,
        master_key_id: Option<&str>,
    ) -> Result<Vec<u8>, crate::manager::crypto_manager::CryptoError> {
        let target_key_id = master_key_id.unwrap_or(&self.key_id);
        let encrypted = self
            .encrypt(target_key_id, key, context)
            .await
            .map_err(|e| crate::manager::crypto_manager::CryptoError::KmsFailed(format!("GCP KMS encrypt failed. Are you logged in? Try 'gcloud auth application-default login'. Underlying error: {}", e)))?;
        Ok(encrypted.into_bytes())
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
    async fn test_gcp_adapter_rejects_mock_kms_ciphertext_with_clear_error() {
        let provider = StaticBearerTokenProvider::from_raw_token("dummy-token").unwrap();
        let adapter = GcpAdapter {
            client: Client::new(),
            auth_provider: Arc::new(provider),
            key_id: "projects/p/locations/l/keyRings/r/cryptoKeys/k".to_string(),
            endpoint_url: "http://127.0.0.1:1".to_string(),
        };

        let err = adapter
            .decrypt_dek(b"kms_wrapped:123456", None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, CryptoError::KmsFailed(ref msg) if msg.contains("encrypted with Mock KMS") && msg.contains("GCP KMS"))
        );

        let err_with_kid = adapter
            .decrypt_dek_with_key_id(b"kms_wrapped:123456", None, Some("other-key"))
            .await
            .unwrap_err();
        assert!(
            matches!(err_with_kid, CryptoError::KmsFailed(ref msg) if msg.contains("encrypted with Mock KMS"))
        );
    }

    #[test]
    fn test_classify_gcp_decrypt_http_error() {
        assert!(matches!(
            classify_gcp_decrypt_http_error(
                reqwest::StatusCode::NOT_FOUND,
                r#"{"error":{"status":"NOT_FOUND","message":"CryptoKey not found"}}"#
            ),
            CryptoError::KeyUnavailable(_)
        ));
        assert!(matches!(
            classify_gcp_decrypt_http_error(
                reqwest::StatusCode::BAD_REQUEST,
                r#"{"error":{"status":"FAILED_PRECONDITION","message":"CryptoKeyVersion is DISABLED"}}"#
            ),
            CryptoError::KeyUnavailable(_)
        ));
        assert!(matches!(
            classify_gcp_decrypt_http_error(
                reqwest::StatusCode::BAD_REQUEST,
                r#"{"error":{"status":"FAILED_PRECONDITION","message":"CryptoKeyVersion is destroyed"}}"#
            ),
            CryptoError::KeyUnavailable(_)
        ));
        assert!(matches!(
            classify_gcp_decrypt_http_error(
                reqwest::StatusCode::BAD_REQUEST,
                r#"{"error":{"status":"FAILED_PRECONDITION","message":"CryptoKeyVersion is scheduled for destruction"}}"#
            ),
            CryptoError::KeyUnavailable(_)
        ));
        assert!(matches!(
            classify_gcp_decrypt_http_error(
                reqwest::StatusCode::NOT_FOUND,
                "<html>404 Not Found</html>"
            ),
            CryptoError::KmsFailed(_)
        ));
        assert!(matches!(
            classify_gcp_decrypt_http_error(
                reqwest::StatusCode::FORBIDDEN,
                r#"{"error":{"status":"PERMISSION_DENIED","message":"denied"}}"#
            ),
            CryptoError::KmsFailed(_)
        ));
        assert!(matches!(
            classify_gcp_decrypt_http_error(
                reqwest::StatusCode::INTERNAL_SERVER_ERROR,
                r#"{"error":{"status":"INTERNAL","message":"boom"}}"#
            ),
            CryptoError::KmsFailed(_)
        ));
        assert!(matches!(
            classify_gcp_decrypt_http_error(
                reqwest::StatusCode::BAD_REQUEST,
                r#"{"error":{"status":"INVALID_ARGUMENT","message":"Decryption failed"}}"#
            ),
            CryptoError::KmsFailed(_)
        ));
    }
}
