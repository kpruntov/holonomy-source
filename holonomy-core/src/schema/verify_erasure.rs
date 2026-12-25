use crate::audit::ring_buffer::{Action, AuditEvent, AuditRingBuffer};
use crate::auth::jwt_validator::UserContext;
use crate::crypto::pkmt1::KeyMaterialFormat;
use crate::manager::crypto_manager::{CryptoError, CryptoManager};
use crate::schema::footer::list_parquet_uris;
use crate::schema::key_boundaries::inspect_file_key_boundaries;
use aws_sdk_s3::Client as S3Client;
use chrono::Utc;
use reqwest::Client as ReqwestClient;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Outcome for one encrypted column or encrypted footer key probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnErasureStatus {
    VerifiedUnavailable,
    StillDecryptable,
    InconclusiveError,
}

/// Per-column post-erasure probe result (never contains plaintext DEKs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnErasureResult {
    pub file_uri: String,
    pub column_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub master_key_id: Option<String>,
    pub status: ColumnErasureStatus,
    pub detail: String,
}

/// Summary report returned by `verify_post_erasure_unavailability`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureVerificationReport {
    pub target_uri: String,
    pub passed: bool,
    pub files_checked: usize,
    pub columns_checked: usize,
    pub verified_unavailable: usize,
    pub still_decryptable: usize,
    pub inconclusive_errors: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id_filter: Option<String>,
    pub results: Vec<ColumnErasureResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

struct OwnedProbeTarget {
    column_name: String,
    format: KeyMaterialFormat,
    master_key_id: Option<String>,
    wrapped_dek_b64: Option<String>,
    aad: Option<BTreeMap<String, String>>,
}

/// Verifies cryptographic erasure over a single file or **every** Parquet file in a directory prefix.
///
/// Fails closed on zero encrypted columns, still-decryptable keys, or inconclusive transport/IAM/auth/
/// `kms=none`/write-only-`age` errors. Emits `Action::Shred` **strictly** on verified PASS.
#[allow(clippy::too_many_arguments)]
pub async fn verify_post_erasure_unavailability(
    s3_client: Option<&S3Client>,
    reqwest_client: Option<&ReqwestClient>,
    crypto_manager: &CryptoManager,
    audit_buffer: &AuditRingBuffer,
    user_ctx: &UserContext,
    target_uri: &str,
    purpose: &str,
    key_id_filter: Option<&str>,
) -> Result<ErasureVerificationReport, String> {
    let valid_purpose = purpose.trim();
    if valid_purpose.is_empty() {
        return Err("Missing mandatory --purpose for verify-erasure".to_string());
    }
    let filter_trimmed = key_id_filter.map(str::trim).filter(|s| !s.is_empty());

    let uris = list_parquet_uris(s3_client, target_uri, None)
        .await
        .map_err(|e| format!("Failed to list Parquet files at '{}': {}", target_uri, e))?;
    if uris.is_empty() {
        return Err(format!("No parquet files found at '{}'", target_uri));
    }

    let mut results = Vec::new();
    let mut verified_unavailable = 0usize;
    let mut still_decryptable = 0usize;
    let mut inconclusive_errors = 0usize;
    let mut audited_columns = Vec::new();

    for file_uri in &uris {
        let report = inspect_file_key_boundaries(s3_client, reqwest_client, file_uri)
            .await
            .map_err(|e| format!("Failed to inspect '{}': {}", file_uri, e))?;

        let mut probes: Vec<OwnedProbeTarget> = Vec::new();

        if report.encrypted_footer {
            let matches_filter = match filter_trimmed {
                None => true,
                Some(f) => report.footer_master_key_id.as_deref() == Some(f),
            };
            if matches_filter {
                probes.push(OwnedProbeTarget {
                    column_name: "__footer__".to_string(),
                    format: report
                        .footer_key_format
                        .map(|f| f.to_pkmt1_format())
                        .unwrap_or(KeyMaterialFormat::Holonomy),
                    master_key_id: report.footer_master_key_id.clone(),
                    wrapped_dek_b64: report.footer_wrapped_dek_b64.clone(),
                    aad: report.footer_aad.clone(),
                });
            }
        } else {
            for col in &report.columns {
                if !col.encrypted {
                    continue;
                }
                let matches_filter = match filter_trimmed {
                    None => true,
                    Some(f) => col.master_key_id.as_deref() == Some(f),
                };
                if !matches_filter {
                    continue;
                }
                probes.push(OwnedProbeTarget {
                    column_name: col.column_name.clone(),
                    format: col.key_format.to_pkmt1_format(),
                    master_key_id: col.master_key_id.clone(),
                    wrapped_dek_b64: col.wrapped_dek_b64.clone(),
                    aad: col.aad.clone(),
                });
            }
        }

        for p in &probes {
            let outcome = run_single_probe(crypto_manager, file_uri, p).await;
            match outcome.status {
                ColumnErasureStatus::VerifiedUnavailable => verified_unavailable += 1,
                ColumnErasureStatus::StillDecryptable => still_decryptable += 1,
                ColumnErasureStatus::InconclusiveError => inconclusive_errors += 1,
            }
            if !audited_columns.contains(&p.column_name) {
                audited_columns.push(p.column_name.clone());
            }
            results.push(outcome);
        }
    }

    let columns_checked = results.len();
    let (passed, failure_reason) = if columns_checked == 0 {
        (
            false,
            Some(match filter_trimmed {
                Some(f) => format!(
                    "No encrypted columns matched --key-id '{}' at '{}'",
                    f, target_uri
                ),
                None => format!(
                    "Target '{}' contains zero encrypted columns; cannot attest cryptographic erasure on plaintext data",
                    target_uri
                ),
            }),
        )
    } else if still_decryptable > 0 {
        (
            false,
            Some(format!(
                "{} encrypted column(s) remain decryptable",
                still_decryptable
            )),
        )
    } else if inconclusive_errors > 0 {
        (
            false,
            Some(format!(
                "{} probe(s) returned inconclusive errors (network, IAM, auth, kms=none, or write-only age)",
                inconclusive_errors
            )),
        )
    } else {
        (true, None)
    };

    if passed {
        audit_buffer.push(AuditEvent {
            timestamp: Utc::now(),
            user_hash: user_ctx.identity(),
            trust_level: user_ctx.trust_level,
            file_signature: target_uri.to_string(),
            accessed_columns: Some(audited_columns),
            business_purpose: valid_purpose.to_string(),
            action: Action::Shred,
        });
    }

    Ok(ErasureVerificationReport {
        target_uri: target_uri.to_string(),
        passed,
        files_checked: uris.len(),
        columns_checked,
        verified_unavailable,
        still_decryptable,
        inconclusive_errors,
        key_id_filter: filter_trimmed.map(str::to_string),
        results,
        failure_reason,
    })
}

async fn run_single_probe(
    crypto_manager: &CryptoManager,
    file_uri: &str,
    target: &OwnedProbeTarget,
) -> ColumnErasureResult {
    let Some(ref wrapped) = target.wrapped_dek_b64 else {
        return ColumnErasureResult {
            file_uri: file_uri.to_string(),
            column_name: target.column_name.clone(),
            master_key_id: target.master_key_id.clone(),
            status: ColumnErasureStatus::InconclusiveError,
            detail: "Missing wrapped DEK metadata for probe".to_string(),
        };
    };

    match crypto_manager
        .probe_key_unavailability(
            target.format,
            wrapped,
            target.aad.as_ref(),
            target.master_key_id.as_deref(),
        )
        .await
    {
        Err(CryptoError::KeyUnavailable(msg)) => ColumnErasureResult {
            file_uri: file_uri.to_string(),
            column_name: target.column_name.clone(),
            master_key_id: target.master_key_id.clone(),
            status: ColumnErasureStatus::VerifiedUnavailable,
            detail: msg,
        },
        Ok(()) => ColumnErasureResult {
            file_uri: file_uri.to_string(),
            column_name: target.column_name.clone(),
            master_key_id: target.master_key_id.clone(),
            status: ColumnErasureStatus::StillDecryptable,
            detail: "Key is still active and successfully unwrapped".to_string(),
        },
        Err(other) => ColumnErasureResult {
            file_uri: file_uri.to_string(),
            column_name: target.column_name.clone(),
            master_key_id: target.master_key_id.clone(),
            status: ColumnErasureStatus::InconclusiveError,
            detail: other.to_string(),
        },
    }
}
