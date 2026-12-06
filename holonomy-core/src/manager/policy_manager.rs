// @trace TASK-035, TASK-065
// @trace TASK-079
use crate::linter::validator::DataContract;
use crate::policy::manifest::{PolicyEnvelope, PolicyLevel, PolicyManifest};
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableEncryptionMode {
    /// Policy requires encryption on at least one tag or column (fail-closed).
    Required,
    /// Verified signed policy explicitly omits or leaves encryption requirements empty.
    ExplicitSoftMigration,
}

#[derive(Error, Debug, PartialEq)]
pub enum PolicyError {
    #[error("Policy discovery failed for target: {0}")]
    DiscoveryFailed(String),
    #[error("Invalid signature on manifest")]
    InvalidSignature,
    #[error("Failed to merge policy layers")]
    MergeFailed,
    #[error("Failed to parse policy JSON: {0}")]
    ParseError(String),
    #[error("Policy manifest expired at: {0}")]
    ExpiredPolicy(String),
}

pub trait PolicyProvider: Send + Sync {
    fn discover_policies(&self, target: &str) -> Result<Vec<(PolicyLevel, String)>, PolicyError>;
}

pub struct PolicyManager {
    provider: Arc<dyn PolicyProvider>,
    public_key: Option<[u8; 32]>,
}

impl PolicyManager {
    pub fn new_dangerously_allow_unsigned(provider: Arc<dyn PolicyProvider>) -> Self {
        eprintln!(
            "WARNING: PolicyManager initialized with new_dangerously_allow_unsigned(). Cryptographic signatures will NOT be verified!"
        );
        Self {
            provider,
            public_key: None,
        }
    }

    pub fn with_public_key(provider: Arc<dyn PolicyProvider>, public_key: [u8; 32]) -> Self {
        Self {
            provider,
            public_key: Some(public_key),
        }
    }

    pub fn discover_policies(
        &self,
        target: &str,
    ) -> Result<Vec<(PolicyLevel, String)>, PolicyError> {
        self.provider.discover_policies(target)
    }

    pub fn verify_signatures(
        &self,
        policies: &[(PolicyLevel, String)],
    ) -> Result<Vec<(PolicyLevel, PolicyManifest)>, PolicyError> {
        // LF-030: Verify Signatures
        // "The system fails safe if any manifest in the composition stack fails signature verification."
        // @trace TASK-068
        let mut parsed_policies = Vec::new();

        for (level, content) in policies {
            let envelope: PolicyEnvelope = serde_json::from_str(content)
                .map_err(|e| PolicyError::ParseError(e.to_string()))?;

            if let Some(pub_key_bytes) = &self.public_key {
                use ed25519_dalek::{Signature, Verifier, VerifyingKey};
                let verifying_key = VerifyingKey::from_bytes(pub_key_bytes)
                    .map_err(|_| PolicyError::InvalidSignature)?;

                let sig_bytes =
                    hex::decode(&envelope.signature).map_err(|_| PolicyError::InvalidSignature)?;
                let signature =
                    Signature::from_slice(&sig_bytes).map_err(|_| PolicyError::InvalidSignature)?;

                verifying_key
                    .verify(envelope.payload.as_bytes(), &signature)
                    .map_err(|_| PolicyError::InvalidSignature)?;
            } else {
                // Fails open ONLY if initialized via new_dangerously_allow_unsigned
            }

            let manifest: PolicyManifest = serde_json::from_str(&envelope.payload)
                .map_err(|e| PolicyError::ParseError(e.to_string()))?;

            if let Some(ref exp_str) = manifest.expires_at {
                let parsed = chrono::DateTime::parse_from_rfc3339(exp_str).map_err(|_| {
                    PolicyError::ParseError(format!("Invalid expires_at timestamp: {}", exp_str))
                })?;
                if parsed.with_timezone(&chrono::Utc) <= chrono::Utc::now() {
                    return Err(PolicyError::ExpiredPolicy(exp_str.clone()));
                }
            }

            parsed_policies.push((level.clone(), manifest));
        }
        Ok(parsed_policies)
    }

    pub fn merge_layers(
        &self,
        policies: &[(PolicyLevel, String)],
    ) -> Result<PolicyManifest, PolicyError> {
        // LF-028 & LF-029: Merge Layers and Conflict Resolution
        let mut parsed_policies = self.verify_signatures(policies)?;

        // Sort policies by level (Local = 0, Domain = 1, Global = 2)
        // We fold starting from Local, so Domain overwrites Local, and Global overwrites Domain.
        parsed_policies.sort_by(|a, b| a.0.cmp(&b.0));

        let mut iter = parsed_policies.into_iter();

        let first = match iter.next() {
            Some((_, m)) => m,
            None => {
                // Return an empty policy if no manifests discovered
                PolicyManifest {
                    version: "1.0".to_string(),
                    expires_at: None,
                    principals: std::collections::HashMap::new(),
                    encryption: None,
                    purpose_bindings: None,
                }
            }
        };

        let merged = iter.fold(first, |acc, (_, m)| acc.merge(m));

        Ok(merged)
    }

    /// Normalizes a table location or identifier into a synthetic child target so
    /// directory-based policy discovery resolves `<table_dir>/holonomy_policy.json`.
    pub fn table_policy_target(table_target: &str) -> String {
        let trimmed = table_target.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            "__table__".to_string()
        } else {
            format!("{}/__table__", trimmed)
        }
    }

    /// Determines whether a verified `PolicyManifest` requires encryption or acts
    /// as an explicit soft-migration opt-in.
    pub fn classify_encryption_mode(policy: &PolicyManifest) -> TableEncryptionMode {
        let has_encryption_rule = policy
            .encryption
            .as_ref()
            .is_some_and(|enc| !enc.required_tags.is_empty() || !enc.required_columns.is_empty());
        if has_encryption_rule {
            TableEncryptionMode::Required
        } else {
            TableEncryptionMode::ExplicitSoftMigration
        }
    }

    /// Discovers, cryptographically verifies, merges, and classifies a table-scoped policy.
    /// Falls back to `table_identifier` only when `table_location` is empty or fails discovery;
    /// signature/expiration/parse errors always fail closed immediately.
    pub fn resolve_table_scoped_policy(
        &self,
        table_location: &str,
        table_identifier: Option<&str>,
    ) -> Result<(PolicyManifest, TableEncryptionMode), PolicyError> {
        let loc_trimmed = table_location.trim();
        let raw_policies = if loc_trimmed.is_empty() {
            let tid = table_identifier
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| PolicyError::DiscoveryFailed("Empty table target".to_string()))?;
            self.discover_policies(&Self::table_policy_target(tid))?
        } else {
            match self.discover_policies(&Self::table_policy_target(loc_trimmed)) {
                Ok(policies) => policies,
                Err(PolicyError::DiscoveryFailed(err)) => {
                    if let Some(tid) = table_identifier.map(str::trim).filter(|s| !s.is_empty()) {
                        self.discover_policies(&Self::table_policy_target(tid))?
                    } else {
                        return Err(PolicyError::DiscoveryFailed(err));
                    }
                }
                Err(err) => return Err(err),
            }
        };

        let merged = self.merge_layers(&raw_policies)?;
        let mode = Self::classify_encryption_mode(&merged);
        Ok((merged, mode))
    }

    // @trace TASK-071
    pub fn resolve_columns_to_encrypt(
        &self,
        contract: &DataContract,
        policy: &PolicyManifest,
    ) -> Vec<String> {
        let mut columns_to_encrypt = Vec::new();

        let (req_tags, req_cols, excluded_cols) = if let Some(enc) = &policy.encryption {
            (
                enc.required_tags.clone(),
                enc.required_columns.clone(),
                enc.excluded_columns.clone(),
            )
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };

        for col in &contract.columns {
            if excluded_cols
                .iter()
                .any(|ex| ex.eq_ignore_ascii_case(&col.name))
            {
                continue;
            }

            let mut is_sensitive = false;

            // 1. Explicit Semantic Tags matching policy.encryption.required_tags
            if let Some(tags) = &col.tags {
                for tag in tags {
                    if req_tags.contains(&tag.to_lowercase()) {
                        is_sensitive = true;
                        break;
                    }
                }
            }

            // 2. Column Name matching policy.encryption.required_columns
            if !is_sensitive
                && req_cols
                    .iter()
                    .any(|c| col.name.to_lowercase().contains(&c.to_lowercase()))
            {
                is_sensitive = true;
            }

            if is_sensitive {
                columns_to_encrypt.push(col.name.clone());
            }
        }

        columns_to_encrypt
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub struct MockPolicyProvider;

    impl PolicyProvider for MockPolicyProvider {
        fn discover_policies(
            &self,
            _target: &str,
        ) -> Result<Vec<(PolicyLevel, String)>, PolicyError> {
            let dummy = r#"{"signature": "dummy", "payload": "{\"version\": \"1.0\", \"geofencing\": null, \"principals\": {}, \"encryption\": {\"required_tags\": [\"pii\", \"phi\", \"pci\", \"sensitive\"], \"required_columns\": [\"ssn\", \"password\", \"secret\", \"salary\", \"credit_card\", \"dob\", \"email\", \"phone\"]}}"}"#.to_string();
            Ok(vec![(PolicyLevel::Local, dummy)])
        }
    }
}
