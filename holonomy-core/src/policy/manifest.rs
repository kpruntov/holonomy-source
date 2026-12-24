// @trace TASK-114
// @trace TASK-035
// @trace TASK-041
// @trace TASK-079
// @trace TASK-097
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum PolicyLevel {
    Local = 0,
    Domain = 1,
    Global = 2,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PolicyEnvelope {
    pub signature: String,
    pub payload: String, // raw JSON string of the PolicyManifest
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionMode {
    #[default]
    Required,
    GuardrailOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PolicyManifest {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_credential_ttl_secs: Option<u64>,
    #[serde(default, alias = "roles")]
    pub principals: HashMap<String, PrincipalPolicy>,
    #[serde(default)]
    pub encryption: Option<EncryptionBlock>,
    #[serde(default)]
    pub purpose_bindings: Option<HashMap<String, String>>,
}

impl Default for PolicyManifest {
    fn default() -> Self {
        Self {
            version: "1.0".to_string(),
            expires_at: None,
            max_credential_ttl_secs: None,
            principals: HashMap::new(),
            encryption: None,
            purpose_bindings: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct EncryptionBlock {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<EncryptionMode>,
    #[serde(default)]
    pub required_tags: Vec<String>,
    #[serde(default)]
    pub required_columns: Vec<String>,
    #[serde(default)]
    pub excluded_columns: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footer_key_alias: Option<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub tag_keys: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub column_keys: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct PrincipalPolicy {
    #[serde(default)]
    pub global_row_filters: Vec<String>,
    #[serde(default)]
    pub selective_row_filters: Vec<String>,
    #[serde(default)]
    pub column_masks: HashMap<String, String>,
    #[serde(default)]
    pub tag_masks: HashMap<String, String>,
    pub sampling_cap: Option<u64>,
}

impl PolicyManifest {
    pub fn merge(mut self, other: Self) -> Self {
        // Merge Principals
        for (principal, other_principal_policy) in other.principals {
            let self_principal_policy = self.principals.entry(principal).or_default();

            // For row filters, we concatenate them so all restrictions apply
            self_principal_policy
                .global_row_filters
                .extend(other_principal_policy.global_row_filters);
            self_principal_policy
                .selective_row_filters
                .extend(other_principal_policy.selective_row_filters);

            // For column masks, higher precedence overrides (case-insensitive)
            for (col, mask) in other_principal_policy.column_masks {
                self_principal_policy
                    .column_masks
                    .retain(|k, _| !k.eq_ignore_ascii_case(&col));
                self_principal_policy.column_masks.insert(col, mask);
            }

            // For tag masks, higher precedence overrides (case-insensitive)
            for (tag, mask) in other_principal_policy.tag_masks {
                self_principal_policy
                    .tag_masks
                    .retain(|k, _| !k.eq_ignore_ascii_case(&tag));
                self_principal_policy.tag_masks.insert(tag, mask);
            }

            // For sampling cap, take the most restrictive (minimum) value
            self_principal_policy.sampling_cap = match (
                self_principal_policy.sampling_cap,
                other_principal_policy.sampling_cap,
            ) {
                (Some(a), Some(b)) => Some(std::cmp::min(a, b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
        }

        // Merge EncryptionBlock (higher precedence `other` overrides lower `self`)
        if let Some(other_enc) = other.encryption {
            if let Some(ref mut self_enc) = self.encryption {
                // Higher-precedence required_tags clear lower-layer excluded_columns so a local
                // exclusion cannot suppress a global/domain tag encryption requirement.
                if !other_enc.required_tags.is_empty() {
                    self_enc.excluded_columns.clear();
                }

                for tag in other_enc.required_tags {
                    if !self_enc
                        .required_tags
                        .iter()
                        .any(|t| t.eq_ignore_ascii_case(&tag))
                    {
                        self_enc.required_tags.push(tag);
                    }
                }
                for col in &other_enc.required_columns {
                    if !self_enc
                        .required_columns
                        .iter()
                        .any(|c| c.eq_ignore_ascii_case(col))
                    {
                        self_enc.required_columns.push(col.clone());
                    }
                    let col_lower = col.to_lowercase();
                    self_enc.excluded_columns.retain(|ex| {
                        !ex.eq_ignore_ascii_case(col) && !ex.to_lowercase().contains(&col_lower)
                    });
                }
                for ex in other_enc.excluded_columns {
                    if !self_enc
                        .excluded_columns
                        .iter()
                        .any(|cur| cur.eq_ignore_ascii_case(&ex))
                    {
                        self_enc.excluded_columns.push(ex);
                    }
                }

                // Most restrictive encryption mode wins: Required always beats GuardrailOnly.
                self_enc.mode = match (self_enc.mode, other_enc.mode) {
                    (Some(EncryptionMode::Required), _) | (_, Some(EncryptionMode::Required)) => {
                        Some(EncryptionMode::Required)
                    }
                    (Some(EncryptionMode::GuardrailOnly), Some(EncryptionMode::GuardrailOnly)) => {
                        Some(EncryptionMode::GuardrailOnly)
                    }
                    (Some(EncryptionMode::GuardrailOnly), None)
                    | (None, Some(EncryptionMode::GuardrailOnly)) => Some(EncryptionMode::Required),
                    (None, None) => None,
                };
                if !self_enc.required_tags.is_empty() || !self_enc.required_columns.is_empty() {
                    self_enc.mode = Some(EncryptionMode::Required);
                }

                if other_enc.footer_key_alias.is_some() {
                    self_enc.footer_key_alias = other_enc.footer_key_alias;
                }
                for (tag, alias) in other_enc.tag_keys {
                    self_enc.tag_keys.insert(tag, alias);
                }
                for (col, alias) in other_enc.column_keys {
                    self_enc.column_keys.insert(col, alias);
                }
            } else {
                self.encryption = Some(other_enc);
            }
        } else if let Some(ref mut self_enc) = self.encryption
            && self_enc.mode == Some(EncryptionMode::GuardrailOnly)
        {
            // A higher-precedence layer omitting `encryption` fails closed as Required;
            // a lower-precedence GuardrailOnly layer must never downgrade it.
            self_enc.mode = Some(EncryptionMode::Required);
        }

        // Merge max_credential_ttl_secs: take the most restrictive (minimum) value
        self.max_credential_ttl_secs =
            match (self.max_credential_ttl_secs, other.max_credential_ttl_secs) {
                (Some(a), Some(b)) => Some(std::cmp::min(a, b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };

        // Merge purpose_bindings
        if let Some(other_pb) = other.purpose_bindings {
            if let Some(ref mut self_pb) = self.purpose_bindings {
                for (k, v) in other_pb {
                    self_pb.insert(k, v);
                }
            } else {
                self.purpose_bindings = Some(other_pb);
            }
        }

        // Merge expires_at: preserve the earliest (most restrictive) valid expiration
        self.expires_at = match (self.expires_at.take(), other.expires_at) {
            (Some(a), Some(b)) => {
                match (
                    chrono::DateTime::parse_from_rfc3339(&a),
                    chrono::DateTime::parse_from_rfc3339(&b),
                ) {
                    (Ok(dt_a), Ok(dt_b)) => {
                        if dt_a <= dt_b {
                            Some(a)
                        } else {
                            Some(b)
                        }
                    }
                    _ => Some(b),
                }
            }
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        self
    }
}
