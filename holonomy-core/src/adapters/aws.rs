// @trace TASK-023
use aws_config::SdkConfig;
use aws_sdk_kms::Client as KmsClient;
use aws_sdk_s3::Client as S3Client;
use aws_sdk_s3::primitives::ByteStream;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AwsError {
    #[error("KMS error: {0}")]
    KmsError(String),
    #[error("KMS key unavailable: {0}")]
    KeyUnavailable(String),
    #[error("S3 error: {0}")]
    S3Error(String),
}

fn classify_aws_decrypt_error(
    e: aws_sdk_kms::error::SdkError<aws_sdk_kms::operation::decrypt::DecryptError>,
) -> AwsError {
    use aws_sdk_kms::error::SdkError;
    use aws_sdk_kms::operation::decrypt::DecryptError;

    if let SdkError::ServiceError(ctx) = &e {
        let err = ctx.err();
        let code = err.meta().code();
        let msg = match err {
            DecryptError::KmsInvalidStateException(inner) => inner
                .message()
                .or_else(|| err.meta().message())
                .unwrap_or(""),
            _ => err.meta().message().unwrap_or(""),
        }
        .to_ascii_lowercase();
        let is_retired_invalid_state = (matches!(err, DecryptError::KmsInvalidStateException(_))
            || code == Some("KMSInvalidStateException"))
            && (msg.contains("pending deletion")
                || msg.contains("pendingdeletion")
                || msg.contains("disabled")
                || msg.contains("deleted"));
        let is_unavailable = matches!(
            err,
            DecryptError::DisabledException(_) | DecryptError::NotFoundException(_)
        ) || matches!(code, Some("DisabledException" | "NotFoundException"))
            || is_retired_invalid_state;
        if is_unavailable {
            return AwsError::KeyUnavailable(format!("{:?}", err));
        }
    }
    AwsError::KmsError(format!("{:?}", e))
}

pub struct AwsAdapter {
    kms_client: KmsClient,
    s3_client: S3Client,
    key_id: String,
}

impl AwsAdapter {
    pub fn new(config: &SdkConfig, key_id: String) -> Self {
        Self {
            kms_client: KmsClient::new(config),
            s3_client: S3Client::new(config),
            key_id,
        }
    }

    pub async fn decrypt(
        &self,
        ciphertext: &[u8],
        encryption_context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, AwsError> {
        self.decrypt_with_key_id(ciphertext, encryption_context, None)
            .await
    }

    pub async fn decrypt_with_key_id(
        &self,
        ciphertext: &[u8],
        encryption_context: Option<&std::collections::BTreeMap<String, String>>,
        master_key_id: Option<&str>,
    ) -> Result<Vec<u8>, AwsError> {
        let mut builder = self
            .kms_client
            .decrypt()
            .ciphertext_blob(aws_smithy_types::Blob::new(ciphertext));

        if let Some(kid) = master_key_id {
            builder = builder.key_id(kid);
        }

        if let Some(ctx) = encryption_context {
            for (k, v) in ctx {
                builder = builder.encryption_context(k.clone(), v.clone());
            }
        }

        let response = builder.send().await.map_err(classify_aws_decrypt_error)?;

        response
            .plaintext()
            .map(|blob| blob.clone().into_inner())
            .ok_or_else(|| AwsError::KmsError("No plaintext returned".to_string()))
    }

    pub async fn encrypt(
        &self,
        key_id: &str,
        plaintext: &[u8],
        encryption_context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, AwsError> {
        let mut builder = self
            .kms_client
            .encrypt()
            .key_id(key_id)
            .plaintext(aws_smithy_types::Blob::new(plaintext));

        if let Some(ctx) = encryption_context {
            for (k, v) in ctx {
                builder = builder.encryption_context(k.clone(), v.clone());
            }
        }

        let response = builder
            .send()
            .await
            .map_err(|e| AwsError::KmsError(e.to_string()))?;

        response
            .ciphertext_blob()
            .map(|blob| blob.clone().into_inner())
            .ok_or_else(|| AwsError::KmsError("No ciphertext returned".to_string()))
    }

    pub async fn upload(&self, bucket: &str, key: &str, data: Vec<u8>) -> Result<(), AwsError> {
        self.s3_client
            .put_object()
            .bucket(bucket)
            .key(key)
            .body(ByteStream::from(data))
            .send()
            .await
            .map_err(|e| AwsError::S3Error(e.to_string()))?;
        Ok(())
    }

    pub async fn download(&self, bucket: &str, key: &str) -> Result<Vec<u8>, AwsError> {
        let resp = self
            .s3_client
            .get_object()
            .bucket(bucket)
            .key(key)
            .send()
            .await
            .map_err(|e| AwsError::S3Error(e.to_string()))?;

        let data = resp
            .body
            .collect()
            .await
            .map_err(|e| AwsError::S3Error(e.to_string()))?;
        Ok(data.into_bytes().to_vec())
    }
}

// @trace TASK-063
// @trace FR-002
#[async_trait::async_trait]
impl crate::manager::crypto_manager::KmsProvider for AwsAdapter {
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
            "AWS KMS",
        )?;
        self.decrypt_with_key_id(wrapped_dek_ciphertext, context, master_key_id)
            .await
            .map_err(|e| match e {
                AwsError::KeyUnavailable(msg) => {
                    crate::manager::crypto_manager::CryptoError::KeyUnavailable(msg)
                }
                other => crate::manager::crypto_manager::CryptoError::KmsFailed(format!(
                    "AWS KMS decrypt failed. Are you logged in? Try 'aws sso login'. Underlying error: {}",
                    other
                )),
            })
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
            .map_err(|e| crate::manager::crypto_manager::CryptoError::KmsFailed(format!("AWS KMS encrypt failed. Are you logged in? Try 'aws sso login'. Underlying error: {}", e)))?;
        Ok(encrypted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_kms::error::{ErrorMetadata, SdkError};
    use aws_sdk_kms::operation::decrypt::DecryptError;
    use aws_sdk_kms::types::error::{
        DisabledException, InvalidCiphertextException, KeyUnavailableException,
        KmsInvalidStateException, NotFoundException,
    };

    fn make_service_err(err: DecryptError) -> SdkError<DecryptError> {
        SdkError::service_error(
            err,
            aws_smithy_runtime_api::http::Response::new(
                aws_smithy_runtime_api::http::StatusCode::try_from(400).unwrap(),
                aws_smithy_types::body::SdkBody::empty(),
            ),
        )
    }

    #[test]
    fn test_classify_aws_decrypt_error_maps_authoritative_retirement() {
        let disabled = DecryptError::DisabledException(DisabledException::builder().build());
        assert!(matches!(
            classify_aws_decrypt_error(make_service_err(disabled)),
            AwsError::KeyUnavailable(_)
        ));

        let invalid_state = DecryptError::KmsInvalidStateException(
            KmsInvalidStateException::builder()
                .message("arn:aws:kms:... is pending deletion.")
                .build(),
        );
        assert!(matches!(
            classify_aws_decrypt_error(make_service_err(invalid_state)),
            AwsError::KeyUnavailable(_)
        ));

        let not_found = DecryptError::NotFoundException(NotFoundException::builder().build());
        assert!(matches!(
            classify_aws_decrypt_error(make_service_err(not_found)),
            AwsError::KeyUnavailable(_)
        ));
    }

    #[test]
    fn test_classify_aws_decrypt_error_keeps_auth_and_ciphertext_as_kms_error() {
        let access_denied = DecryptError::generic(
            ErrorMetadata::builder()
                .code("AccessDeniedException")
                .message("not authorized")
                .build(),
        );
        assert!(matches!(
            classify_aws_decrypt_error(make_service_err(access_denied)),
            AwsError::KmsError(_)
        ));

        let bad_ct =
            DecryptError::InvalidCiphertextException(InvalidCiphertextException::builder().build());
        assert!(matches!(
            classify_aws_decrypt_error(make_service_err(bad_ct)),
            AwsError::KmsError(_)
        ));

        let pending_import = DecryptError::KmsInvalidStateException(
            KmsInvalidStateException::builder()
                .message("arn:aws:kms:... is pending import.")
                .build(),
        );
        assert!(matches!(
            classify_aws_decrypt_error(make_service_err(pending_import)),
            AwsError::KmsError(_)
        ));

        let transient_unavailable =
            DecryptError::KeyUnavailableException(KeyUnavailableException::builder().build());
        assert!(matches!(
            classify_aws_decrypt_error(make_service_err(transient_unavailable)),
            AwsError::KmsError(_)
        ));
    }
}
