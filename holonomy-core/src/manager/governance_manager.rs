// @trace TASK-078
// @trace TASK-013
// @trace TASK-066
// @trace FR-031
// @trace ADR-010
// @trace LCOMP-004
// @trace TASK-101
use crate::auth::jwt_validator::UserContext;
use crate::policy::manifest::PolicyManifest;
use arrow::array::Array;
use std::sync::Arc;
use thiserror::Error;

#[derive(Error, Debug, PartialEq)]
pub enum GovernanceError {
    #[error("Access Denied: {0}")]
    AccessDenied(String),
    #[error("Data Leak Prevented: {0}")]
    DataLeakPrevented(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FailClosedMode {
    StrictError,
    #[default]
    GracefulMasking,
}

pub trait SchemaRegistryProvider: Send + Sync {
    fn resolve_contract(&self, target: &str) -> Option<String>;
}

/// Builds deduplicated lookup keys in deterministic priority order for Iceberg table contracts.
pub fn table_contract_candidates(
    table_identifier: &str,
    table_location: Option<&str>,
) -> Vec<String> {
    let mut candidates = Vec::new();
    let mut push_unique = |candidate: String| {
        if !candidate.is_empty() && !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    };

    if let Some(loc) = table_location {
        let normalized = loc.trim().trim_end_matches('/');
        if !normalized.is_empty() {
            push_unique(normalized.to_string());
            push_unique(format!("{}/", normalized));
        }
    }

    let tid = table_identifier.trim();
    if !tid.is_empty() {
        push_unique(tid.to_string());
        if !tid.contains("://") {
            push_unique(format!("iceberg://{}", tid));
        }
    }

    candidates
}

#[derive(Clone)]
pub struct GovernanceManager {
    schema_provider: Arc<dyn SchemaRegistryProvider>,
}

impl GovernanceManager {
    pub fn new(schema_provider: Arc<dyn SchemaRegistryProvider>) -> Self {
        Self { schema_provider }
    }

    // @trace TASK-057
    pub fn resolve_contract(&self, target: &str) -> Option<String> {
        self.schema_provider.resolve_contract(target)
    }

    /// Resolves a table-level data contract across canonical location and identifier keys.
    pub fn resolve_table_contract(
        &self,
        table_identifier: &str,
        table_location: Option<&str>,
    ) -> Option<String> {
        for candidate in table_contract_candidates(table_identifier, table_location) {
            if let Some(contract) = self.schema_provider.resolve_contract(&candidate) {
                return Some(contract);
            }
        }
        None
    }

    /// Enforces credential-level constraints (`max_credential_ttl_secs` and `allowed_purposes`)
    /// uniformly across encrypted, unencrypted, and guardrail-only paths.
    pub fn check_credential_constraints(
        user_ctx: &UserContext,
        policy: &PolicyManifest,
        purpose: Option<&str>,
    ) -> Result<(), GovernanceError> {
        if let Some(max_ttl) = policy.max_credential_ttl_secs {
            match user_ctx.trust_level {
                crate::auth::jwt_validator::IdentityTrustLevel::OfflineSigned => {
                    match user_ctx.token_lifetime_secs {
                        Some(lifetime) if lifetime >= 0 && (lifetime as u64) <= max_ttl => {}
                        Some(lifetime) => {
                            return Err(GovernanceError::AccessDenied(format!(
                                "Credential lifetime {}s exceeds policy max_credential_ttl_secs ({}s)",
                                lifetime, max_ttl
                            )));
                        }
                        None => {
                            return Err(GovernanceError::AccessDenied(format!(
                                "Policy enforces max_credential_ttl_secs ({}s), requiring an offline signed credential with verifiable lifetime (iat/exp)",
                                max_ttl
                            )));
                        }
                    }
                }
                crate::auth::jwt_validator::IdentityTrustLevel::VerifiedIdp => {
                    if let Some(lifetime) = user_ctx.token_lifetime_secs
                        && (lifetime < 0 || (lifetime as u64) > max_ttl)
                    {
                        return Err(GovernanceError::AccessDenied(format!(
                            "Credential lifetime {}s exceeds policy max_credential_ttl_secs ({}s)",
                            lifetime, max_ttl
                        )));
                    }
                }
                crate::auth::jwt_validator::IdentityTrustLevel::CloudIam
                | crate::auth::jwt_validator::IdentityTrustLevel::Declared
                | crate::auth::jwt_validator::IdentityTrustLevel::Mock => {}
            }
        }

        crate::auth::offline_token::check_purpose_allowed(user_ctx, purpose)
            .map_err(GovernanceError::AccessDenied)?;
        Ok(())
    }

    pub fn resolve_active_role<'a>(
        user_ctx: &'a UserContext,
        policy: &'a PolicyManifest,
        assumed_role: Option<&'a str>,
        purpose: Option<&'a str>,
    ) -> Result<&'a str, GovernanceError> {
        Self::check_credential_constraints(user_ctx, policy, purpose)?;

        let purpose_bound_role = if let Some(p) = purpose.map(str::trim).filter(|s| !s.is_empty()) {
            policy.purpose_bindings.as_ref().and_then(|pb| {
                pb.iter()
                    .find(|(k, _)| k.trim().eq_ignore_ascii_case(p))
                    .map(|(_, v)| v.as_str())
            })
        } else {
            None
        };

        if let (Some(bound), Some(assumed)) = (purpose_bound_role, assumed_role)
            && bound != assumed
        {
            return Err(GovernanceError::AccessDenied(format!(
                "Conflict: Purpose is bound to role '{}' but user assumed role '{}'",
                bound, assumed
            )));
        }

        let target_role = purpose_bound_role.or(assumed_role);

        if let Some(role) = target_role {
            if user_ctx.principals.contains(&role.to_string()) {
                return Ok(role);
            } else {
                return Err(GovernanceError::AccessDenied(format!(
                    "User does not possess the required/assumed role '{}'",
                    role
                )));
            }
        }

        let matching_roles: Vec<&String> = user_ctx
            .principals
            .iter()
            .filter(|p| policy.principals.contains_key(*p))
            .collect();

        if matching_roles.len() == 1 {
            Ok(matching_roles[0].as_str())
        } else if matching_roles.is_empty() {
            Err(GovernanceError::AccessDenied(
                "User has no roles that match any roles defined in the policy".to_string(),
            ))
        } else {
            Err(GovernanceError::AccessDenied(
                "User has multiple roles matching the policy. Must explicitly provide an assumed_role, or provide a purpose that is mapped to a specific role in the policy's purpose_bindings.".to_string(),
            ))
        }
    }

    /// Enforces `DataLeakPrevented` if a physically plaintext column requires encryption by policy.
    pub fn check_plaintext_leak(
        policy: &PolicyManifest,
        column_name: &str,
        is_physically_encrypted: bool,
        tags: &[String],
    ) -> Result<(), GovernanceError> {
        let is_policy_encrypted =
            crate::manager::policy_manager::PolicyManager::is_column_policy_encrypted(
                policy,
                column_name,
                tags,
            );
        if !is_physically_encrypted && is_policy_encrypted {
            return Err(GovernanceError::DataLeakPrevented(format!(
                "Column {} requires encryption by policy but was found in plaintext in the file",
                column_name
            )));
        }
        Ok(())
    }

    fn resolve_column_masks(
        user_ctx: &UserContext,
        policy: &PolicyManifest,
        column_name: &str,
        assumed_role: Option<&str>,
        purpose: Option<&str>,
        tags: &[String],
    ) -> Result<(String, std::collections::HashSet<String>), GovernanceError> {
        let active_role = Self::resolve_active_role(user_ctx, policy, assumed_role, purpose)?;

        if !policy.principals.contains_key(active_role) {
            return Err(GovernanceError::AccessDenied(format!(
                "Role '{}' not found in policy",
                active_role
            )));
        }

        let padded_col = format!("_{}_", column_name.to_lowercase());
        let mut masks = std::collections::HashSet::new();

        if let Some(role_policy) = policy.principals.get(active_role) {
            let mut mask_found = false;
            for (key, mask) in &role_policy.column_masks {
                let padded_key = format!("_{}_", key.to_lowercase());
                if padded_col.contains(&padded_key) {
                    let normalized = Self::normalize_mask_strategy(mask, column_name)?;
                    masks.insert(normalized);
                    mask_found = true;
                }
            }
            for tag in tags {
                if let Some((_, mask)) = role_policy
                    .tag_masks
                    .iter()
                    .find(|(tag_key, _)| tag_key.eq_ignore_ascii_case(tag))
                {
                    let normalized = Self::normalize_mask_strategy(mask, column_name)?;
                    masks.insert(normalized);
                    mask_found = true;
                }
            }
            if !mask_found {
                masks.insert("UNLISTED".to_string());
            }
        }

        Ok((active_role.to_string(), masks))
    }

    fn normalize_mask_strategy(mask: &str, column_name: &str) -> Result<String, GovernanceError> {
        let normalized = mask.trim().to_ascii_uppercase();
        match normalized.as_str() {
            "PLAINTEXT" | "HASH" | "REDACT" | "UNLISTED" => Ok(normalized),
            _ => Err(GovernanceError::AccessDenied(format!(
                "Unknown masking strategy '{}' on column '{}'",
                mask, column_name
            ))),
        }
    }

    /// Fails closed if an untrusted caller filter targets a protected column without `PLAINTEXT` access.
    #[allow(clippy::too_many_arguments)]
    pub fn ensure_column_filter_allowed(
        user_ctx: &UserContext,
        policy: &PolicyManifest,
        column_name: &str,
        assumed_role: Option<&str>,
        purpose: Option<&str>,
        is_protected_column: bool,
        tags: &[String],
    ) -> Result<(), GovernanceError> {
        Self::check_credential_constraints(user_ctx, policy, purpose)?;
        if !is_protected_column {
            return Ok(());
        }
        let (active_role, masks) =
            Self::resolve_column_masks(user_ctx, policy, column_name, assumed_role, purpose, tags)?;
        if masks.contains("PLAINTEXT") && !masks.contains("REDACT") && !masks.contains("HASH") {
            Ok(())
        } else {
            Err(GovernanceError::AccessDenied(format!(
                "Caller filter on protected column '{}' is forbidden for role '{}' without PLAINTEXT access",
                column_name, active_role
            )))
        }
    }

    /// Returns `true` when the caller's resolved role applies a non-`PLAINTEXT` mask (`HASH` or `REDACT`)
    /// to `column_name` (used to block caller filter oracles under `GuardrailOnly`).
    pub fn is_column_masked_non_plaintext(
        user_ctx: &UserContext,
        policy: &PolicyManifest,
        column_name: &str,
        assumed_role: Option<&str>,
        purpose: Option<&str>,
        tags: &[String],
    ) -> Result<bool, GovernanceError> {
        let (_active_role, masks) =
            Self::resolve_column_masks(user_ctx, policy, column_name, assumed_role, purpose, tags)?;
        Ok(masks.contains("REDACT") || masks.contains("HASH"))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_rls(
        &self,
        array: std::sync::Arc<dyn arrow::array::Array>,
        user_ctx: &UserContext,
        policy: &PolicyManifest,
        column_name: &str,
        assumed_role: Option<&str>,
        purpose: Option<&str>,
        fail_closed_mode: Option<FailClosedMode>,
        is_physically_encrypted: bool,
        tags: &[String],
    ) -> Result<std::sync::Arc<dyn arrow::array::Array>, GovernanceError> {
        let mode = fail_closed_mode.unwrap_or_default();
        // LF-007: SIMD RLS & Masking
        // @trace TASK-104
        // @trace TASK-097
        // @trace TASK-012
        Self::check_credential_constraints(user_ctx, policy, purpose)?;
        Self::check_plaintext_leak(policy, column_name, is_physically_encrypted, tags)?;

        let is_guardrail_only =
            crate::manager::policy_manager::PolicyManager::is_guardrail_only(policy);
        if !is_physically_encrypted && !is_guardrail_only {
            return Ok(array); // Permissive read for public columns
        }

        let (_active_role, masks) =
            Self::resolve_column_masks(user_ctx, policy, column_name, assumed_role, purpose, tags)?;

        let mut target_mask = if masks.contains("REDACT") {
            "REDACT".to_string()
        } else if masks.contains("HASH") {
            "HASH".to_string()
        } else if masks.contains("PLAINTEXT") {
            return Ok(array);
        } else if masks.contains("UNLISTED") {
            "UNLISTED".to_string()
        } else {
            return Err(GovernanceError::AccessDenied(format!(
                "No supported masking strategy resolved for column '{}'",
                column_name
            )));
        };

        if target_mask == "UNLISTED" {
            if !is_physically_encrypted && is_guardrail_only {
                return match mode {
                    FailClosedMode::StrictError => Err(GovernanceError::AccessDenied(format!(
                        "Column '{}' is unlisted under guardrail_only and strict fail-closed mode is active",
                        column_name
                    ))),
                    FailClosedMode::GracefulMasking => Ok(array),
                };
            }
            match mode {
                FailClosedMode::StrictError => {
                    return Err(GovernanceError::AccessDenied(format!(
                        "Column '{}' is unlisted and strict fail-closed mode is active",
                        column_name
                    )));
                }
                FailClosedMode::GracefulMasking => {
                    target_mask = "REDACT".to_string();
                }
            }
        }

        if target_mask == "REDACT" {
            if let Some(sa) = array.as_any().downcast_ref::<arrow::array::StringArray>() {
                let mut builder = arrow::array::StringBuilder::new();
                for i in 0..sa.len() {
                    if sa.is_null(i) {
                        builder.append_null();
                    } else {
                        builder.append_value("***");
                    }
                }
                Ok(std::sync::Arc::new(builder.finish()))
            } else if let Some(sa) = array
                .as_any()
                .downcast_ref::<arrow::array::LargeStringArray>()
            {
                let mut builder = arrow::array::LargeStringBuilder::new();
                for i in 0..sa.len() {
                    if sa.is_null(i) {
                        builder.append_null();
                    } else {
                        builder.append_value("***");
                    }
                }
                Ok(std::sync::Arc::new(builder.finish()))
            } else {
                Ok(Arc::new(arrow::array::new_null_array(
                    array.data_type(),
                    array.len(),
                )))
            }
        } else if target_mask == "HASH" {
            // @trace TASK-145
            if let Some(sa) = array.as_any().downcast_ref::<arrow::array::StringArray>() {
                let mut builder = arrow::array::StringBuilder::new();
                let mut hex_buffer = [0u8; 64];
                for i in 0..sa.len() {
                    if sa.is_null(i) {
                        builder.append_null();
                    } else {
                        let val = sa.value(i);
                        let hash = crate::governance::simd_ops::compute_salted_hash_into(
                            val,
                            &mut hex_buffer,
                        );
                        builder.append_value(hash);
                    }
                }
                Ok(std::sync::Arc::new(builder.finish()))
            } else if let Some(sa) = array
                .as_any()
                .downcast_ref::<arrow::array::LargeStringArray>()
            {
                let mut builder = arrow::array::LargeStringBuilder::new();
                let mut hex_buffer = [0u8; 64];
                for i in 0..sa.len() {
                    if sa.is_null(i) {
                        builder.append_null();
                    } else {
                        let val = sa.value(i);
                        let hash = crate::governance::simd_ops::compute_salted_hash_into(
                            val,
                            &mut hex_buffer,
                        );
                        builder.append_value(hash);
                    }
                }
                Ok(std::sync::Arc::new(builder.finish()))
            } else {
                Ok(Arc::new(arrow::array::new_null_array(
                    array.data_type(),
                    array.len(),
                )))
            }
        } else {
            Err(GovernanceError::AccessDenied(format!(
                "Unsupported masking strategy '{}' on column '{}'",
                target_mask, column_name
            )))
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub struct MockSchemaRegistryProvider;
    impl SchemaRegistryProvider for MockSchemaRegistryProvider {
        fn resolve_contract(&self, _target: &str) -> Option<String> {
            None
        }
    }

    #[test]
    fn test_apply_rls_masking() {
        let manager = GovernanceManager::new(Arc::new(MockSchemaRegistryProvider));

        let mut policy = crate::policy::manifest::PolicyManifest {
            version: "1.0".to_string(),
            expires_at: None,
            principals: std::collections::HashMap::new(),
            encryption: Some(crate::policy::manifest::EncryptionBlock {
                required_tags: vec!["phi".to_string()],
                required_columns: vec!["email".to_string(), "ssn".to_string()],
                excluded_columns: vec![],
                ..Default::default()
            }),
            purpose_bindings: None,
            ..Default::default()
        };

        // Role A requires HASH for email
        let mut role_a = crate::policy::manifest::PrincipalPolicy::default();
        role_a
            .column_masks
            .insert("email".to_string(), "HASH".to_string());
        role_a
            .tag_masks
            .insert("pii".to_string(), "REDACT".to_string());
        policy.principals.insert("RoleA".to_string(), role_a);

        // Role B allows cleartext (PLAINTEXT)
        let mut role_b = crate::policy::manifest::PrincipalPolicy::default();
        role_b
            .column_masks
            .insert("email".to_string(), "PLAINTEXT".to_string());
        policy.principals.insert("RoleB".to_string(), role_b);

        // Role C requires REDACT for email
        let mut role_c = crate::policy::manifest::PrincipalPolicy::default();
        role_c
            .column_masks
            .insert("email".to_string(), "REDACT".to_string());
        policy.principals.insert("RoleC".to_string(), role_c);

        let email_array =
            std::sync::Arc::new(arrow::array::StringArray::from(vec!["test@test.com"]))
                as std::sync::Arc<dyn arrow::array::Array>;

        // Case 1: User has only RoleA -> Should be masked (HASH)
        let ctx1 = UserContext {
            sub: Some("user1".to_string()),
            client_id: None,
            email: None,
            principals: vec!["RoleA".to_string()],
            extra: std::collections::HashMap::new(),
            ..Default::default()
        };
        let res1 = manager
            .apply_rls(
                email_array.clone(),
                &ctx1,
                &policy,
                "email",
                None,
                None,
                None,
                true,
                &[],
            )
            .unwrap();
        let str_res1 = res1
            .as_any()
            .downcast_ref::<arrow::array::StringArray>()
            .unwrap();
        let mut hex_buf = [0u8; 64];
        let expected_hash =
            crate::governance::simd_ops::compute_salted_hash_into("test@test.com", &mut hex_buf);
        assert_eq!(str_res1.value(0), expected_hash);

        // Case 2: User has RoleA and RoleB -> Should be error without assumed_role
        let ctx2 = UserContext {
            sub: Some("user2".to_string()),
            client_id: None,
            email: None,
            principals: vec!["RoleA".to_string(), "RoleB".to_string()],
            extra: std::collections::HashMap::new(),
            ..Default::default()
        };
        let res2_err = manager.apply_rls(
            email_array.clone(),
            &ctx2,
            &policy,
            "email",
            None,
            None,
            None,
            true,
            &[],
        );
        assert!(res2_err.is_err());

        let res2 = manager
            .apply_rls(
                email_array.clone(),
                &ctx2,
                &policy,
                "email",
                Some("RoleB"),
                None,
                None,
                true,
                &[],
            )
            .unwrap();
        let str_res2 = res2
            .as_any()
            .downcast_ref::<arrow::array::StringArray>()
            .unwrap();
        assert_eq!(str_res2.value(0), "test@test.com");

        // Case 3: User has RoleA and RoleC -> Resolve to RoleC
        let ctx3 = UserContext {
            sub: Some("user3".to_string()),
            client_id: None,
            email: None,
            principals: vec!["RoleA".to_string(), "RoleC".to_string()],
            extra: std::collections::HashMap::new(),
            ..Default::default()
        };
        let res3 = manager
            .apply_rls(
                email_array.clone(),
                &ctx3,
                &policy,
                "email",
                Some("RoleC"),
                None,
                None,
                true,
                &[],
            )
            .unwrap();
        let str_res3 = res3
            .as_any()
            .downcast_ref::<arrow::array::StringArray>()
            .unwrap();
        assert_eq!(str_res3.value(0), "***"); // REDACT

        // Case 4: Unrecognized group -> Access Denied (Fail-Open vulnerability fixed)
        let ctx4 = UserContext {
            sub: Some("user4".to_string()),
            client_id: None,
            email: None,
            principals: vec!["RoleUnknown".to_string()],
            extra: std::collections::HashMap::new(),
            ..Default::default()
        };
        let res4 = manager.apply_rls(
            email_array.clone(),
            &ctx4,
            &policy,
            "email",
            None,
            None,
            None,
            true,
            &[],
        );
        assert!(matches!(res4, Err(GovernanceError::AccessDenied(_))));

        // Case 5: Unlisted encrypted column with StrictError -> Access Denied
        let res5 = manager.apply_rls(
            email_array.clone(),
            &ctx1,
            &policy,
            "ssn",
            None,
            None,
            Some(FailClosedMode::StrictError),
            true,
            &[],
        );
        assert!(matches!(res5, Err(GovernanceError::AccessDenied(_))));

        // Case 6: Unlisted encrypted column with GracefulMasking -> REDACT
        let res6 = manager
            .apply_rls(
                email_array.clone(),
                &ctx1,
                &policy,
                "ssn",
                None,
                None,
                Some(FailClosedMode::GracefulMasking),
                true,
                &[],
            )
            .unwrap();
        let str_res6 = res6
            .as_any()
            .downcast_ref::<arrow::array::StringArray>()
            .unwrap();
        assert_eq!(str_res6.value(0), "***");

        // Case 7: Hybrid Data Leak Prevention
        // Policy says "ssn" must be encrypted, but we pass is_physically_encrypted = false
        let res7 = manager.apply_rls(
            email_array.clone(),
            &ctx1,
            &policy,
            "ssn",
            None,
            None,
            None,
            false,
            &[],
        );
        assert!(matches!(res7, Err(GovernanceError::DataLeakPrevented(_))));

        // Case 8: Semantic Tag Masking
        // Column is "username", which has no column_mask, but has tag "pii".
        // RoleA has a tag_mask for "pii" -> "REDACT".
        let username_array = std::sync::Arc::new(arrow::array::StringArray::from(vec!["test_user"]))
            as std::sync::Arc<dyn arrow::array::Array>;
        let res8 = manager
            .apply_rls(
                username_array.clone(),
                &ctx1,
                &policy,
                "username",
                None,
                None,
                None,
                true,
                &["pii".to_string()],
            )
            .unwrap();
        let str_res8 = res8
            .as_any()
            .downcast_ref::<arrow::array::StringArray>()
            .unwrap();
        assert_eq!(str_res8.value(0), "***");

        // Case 9: Tag-Based Data Leak Prevention (DLP)
        // Column is "health_status", not in required_columns, but has tag "phi".
        // "phi" is in required_tags, so it must be encrypted. We pass is_physically_encrypted = false.
        let health_array = std::sync::Arc::new(arrow::array::StringArray::from(vec!["healthy"]))
            as std::sync::Arc<dyn arrow::array::Array>;
        let res9 = manager.apply_rls(
            health_array.clone(),
            &ctx1,
            &policy,
            "health_status",
            None,
            None,
            None,
            false,
            &["phi".to_string()],
        );
        assert!(matches!(res9, Err(GovernanceError::DataLeakPrevented(_))));
    }

    #[test]
    fn test_guardrail_only_masks_unencrypted_and_enforces_passport_claims() {
        let manager = GovernanceManager::new(Arc::new(MockSchemaRegistryProvider));

        let mut role_a = crate::policy::manifest::PrincipalPolicy::default();
        role_a
            .column_masks
            .insert("email".to_string(), "HASH".to_string());
        role_a
            .tag_masks
            .insert("pii".to_string(), "REDACT".to_string());
        let mut principals = std::collections::HashMap::new();
        principals.insert("RoleA".to_string(), role_a);

        let policy = crate::policy::manifest::PolicyManifest {
            max_credential_ttl_secs: Some(3600),
            principals,
            encryption: Some(crate::policy::manifest::EncryptionBlock {
                mode: Some(crate::policy::manifest::EncryptionMode::GuardrailOnly),
                ..Default::default()
            }),
            ..Default::default()
        };

        let ctx = UserContext {
            sub: Some("alice".to_string()),
            principals: vec!["RoleA".to_string()],
            allowed_purposes: Some(vec!["analytics".to_string()]),
            token_lifetime_secs: Some(1800),
            ..Default::default()
        };

        // Unencrypted email still gets HASH-masked under GuardrailOnly
        let email_array =
            std::sync::Arc::new(arrow::array::StringArray::from(vec!["test@test.com"]))
                as std::sync::Arc<dyn arrow::array::Array>;
        let res = manager
            .apply_rls(
                email_array.clone(),
                &ctx,
                &policy,
                "email",
                None,
                Some("analytics"),
                None,
                false,
                &[],
            )
            .unwrap();
        let str_res = res
            .as_any()
            .downcast_ref::<arrow::array::StringArray>()
            .unwrap();
        let mut expected_buf = [0u8; 64];
        let expected_hash = crate::governance::simd_ops::compute_salted_hash_into(
            "test@test.com",
            &mut expected_buf,
        );
        assert_eq!(str_res.value(0), expected_hash);

        // Unlisted public column stays readable under GuardrailOnly with GracefulMasking
        let id_array = std::sync::Arc::new(arrow::array::StringArray::from(vec!["row-1"]))
            as std::sync::Arc<dyn arrow::array::Array>;
        let res_id = manager
            .apply_rls(
                id_array.clone(),
                &ctx,
                &policy,
                "id",
                None,
                Some("analytics"),
                None,
                false,
                &[],
            )
            .unwrap();
        assert_eq!(
            res_id
                .as_any()
                .downcast_ref::<arrow::array::StringArray>()
                .unwrap()
                .value(0),
            "row-1"
        );

        // Under StrictError, unlisted column under GuardrailOnly fails closed
        let strict_unlisted = manager.apply_rls(
            id_array.clone(),
            &ctx,
            &policy,
            "id",
            None,
            Some("analytics"),
            Some(FailClosedMode::StrictError),
            false,
            &[],
        );
        assert!(matches!(
            strict_unlisted,
            Err(GovernanceError::AccessDenied(_))
        ));

        // Case/whitespace mismatch MUST NOT bypass purpose_bindings conflict check
        let mut pb = std::collections::HashMap::new();
        pb.insert("analytics".to_string(), "RoleA".to_string());
        let mut pb_principals = policy.principals.clone();
        pb_principals.insert(
            "admin".to_string(),
            crate::policy::manifest::PrincipalPolicy::default(),
        );
        let pb_policy = crate::policy::manifest::PolicyManifest {
            purpose_bindings: Some(pb),
            principals: pb_principals,
            ..policy.clone()
        };
        let multi_role_ctx = UserContext {
            principals: vec!["RoleA".to_string(), "admin".to_string()],
            ..ctx.clone()
        };
        let bypass_attempt = GovernanceManager::resolve_active_role(
            &multi_role_ctx,
            &pb_policy,
            Some("admin"),
            Some(" ANALYTICS "),
        );
        assert!(matches!(
            bypass_attempt,
            Err(GovernanceError::AccessDenied(_))
        ));

        // Unknown masking strategy fails closed (never leaks raw plaintext)
        let mut bad_role = crate::policy::manifest::PrincipalPolicy::default();
        bad_role
            .column_masks
            .insert("email".to_string(), "MASK".to_string());
        let mut bad_principals = std::collections::HashMap::new();
        bad_principals.insert("RoleA".to_string(), bad_role);
        let bad_policy = crate::policy::manifest::PolicyManifest {
            principals: bad_principals,
            ..policy.clone()
        };
        assert!(matches!(
            manager.apply_rls(
                email_array.clone(),
                &ctx,
                &bad_policy,
                "email",
                None,
                Some("analytics"),
                None,
                false,
                &[],
            ),
            Err(GovernanceError::AccessDenied(_))
        ));

        // Empty allowed_purposes denies even unencrypted non-guardrail columns
        let deny_all_ctx = UserContext {
            allowed_purposes: Some(vec![]),
            ..ctx.clone()
        };
        let normal_policy = crate::policy::manifest::PolicyManifest::default();
        assert!(matches!(
            manager.apply_rls(
                id_array,
                &deny_all_ctx,
                &normal_policy,
                "id",
                None,
                Some("analytics"),
                None,
                false,
                &[],
            ),
            Err(GovernanceError::AccessDenied(_))
        ));

        // Disallowed purpose fails closed
        let bad_purpose = manager.apply_rls(
            email_array.clone(),
            &ctx,
            &policy,
            "email",
            None,
            Some("billing"),
            None,
            false,
            &[],
        );
        assert!(matches!(bad_purpose, Err(GovernanceError::AccessDenied(_))));

        // Token lifetime exceeding max_credential_ttl_secs fails closed for OfflineSigned and VerifiedIdp
        let over_ttl_ctx = UserContext {
            trust_level: crate::auth::jwt_validator::IdentityTrustLevel::OfflineSigned,
            token_lifetime_secs: Some(7200),
            ..ctx.clone()
        };
        let over_ttl_res = manager.apply_rls(
            email_array.clone(),
            &over_ttl_ctx,
            &policy,
            "email",
            None,
            Some("analytics"),
            None,
            false,
            &[],
        );
        assert!(matches!(
            over_ttl_res,
            Err(GovernanceError::AccessDenied(_))
        ));

        // C11: Policy max_credential_ttl_secs rejects OfflineSigned credentials without verifiable lifetime (None)
        let missing_lifetime_ctx = UserContext {
            trust_level: crate::auth::jwt_validator::IdentityTrustLevel::OfflineSigned,
            token_lifetime_secs: None,
            ..ctx.clone()
        };
        let missing_lifetime_res = manager.apply_rls(
            email_array.clone(),
            &missing_lifetime_ctx,
            &policy,
            "email",
            None,
            Some("analytics"),
            None,
            false,
            &[],
        );
        assert!(matches!(
            missing_lifetime_res,
            Err(GovernanceError::AccessDenied(_))
        ));

        // B2: VerifiedIdp enforces max_credential_ttl_secs when lifetime is present, allows None
        let idp_over_ttl = UserContext {
            trust_level: crate::auth::jwt_validator::IdentityTrustLevel::VerifiedIdp,
            token_lifetime_secs: Some(7200),
            ..ctx.clone()
        };
        assert!(matches!(
            GovernanceManager::check_credential_constraints(
                &idp_over_ttl,
                &policy,
                Some("analytics")
            ),
            Err(GovernanceError::AccessDenied(_))
        ));
        let idp_valid_ttl = UserContext {
            trust_level: crate::auth::jwt_validator::IdentityTrustLevel::VerifiedIdp,
            token_lifetime_secs: Some(1800),
            ..ctx.clone()
        };
        assert!(
            GovernanceManager::check_credential_constraints(
                &idp_valid_ttl,
                &policy,
                Some("analytics")
            )
            .is_ok()
        );
        let idp_no_ttl = UserContext {
            trust_level: crate::auth::jwt_validator::IdentityTrustLevel::VerifiedIdp,
            token_lifetime_secs: None,
            ..ctx.clone()
        };
        assert!(
            GovernanceManager::check_credential_constraints(
                &idp_no_ttl,
                &policy,
                Some("analytics")
            )
            .is_ok()
        );

        // B2: CloudIam, Declared, and Mock are exempt from max_credential_ttl_secs
        for exempt_level in [
            crate::auth::jwt_validator::IdentityTrustLevel::CloudIam,
            crate::auth::jwt_validator::IdentityTrustLevel::Declared,
            crate::auth::jwt_validator::IdentityTrustLevel::Mock,
        ] {
            let exempt_ctx = UserContext {
                trust_level: exempt_level,
                token_lifetime_secs: None,
                ..ctx.clone()
            };
            assert!(
                GovernanceManager::check_credential_constraints(
                    &exempt_ctx,
                    &policy,
                    Some("analytics")
                )
                .is_ok(),
                "{:?} should be exempt from max_credential_ttl_secs",
                exempt_level
            );
        }

        // C5: Case-insensitive mask merge — Global("email": "REDACT") overrides Local("EMAIL": "PLAINTEXT")
        let mut local_role = crate::policy::manifest::PrincipalPolicy::default();
        local_role
            .column_masks
            .insert("EMAIL".to_string(), "PLAINTEXT".to_string());
        let mut local_principals = std::collections::HashMap::new();
        local_principals.insert("RoleA".to_string(), local_role);
        let local_policy = crate::policy::manifest::PolicyManifest {
            principals: local_principals,
            encryption: policy.encryption.clone(),
            ..Default::default()
        };
        let mut global_role = crate::policy::manifest::PrincipalPolicy::default();
        global_role
            .column_masks
            .insert("email".to_string(), "REDACT".to_string());
        let mut global_principals = std::collections::HashMap::new();
        global_principals.insert("RoleA".to_string(), global_role);
        let global_policy = crate::policy::manifest::PolicyManifest {
            principals: global_principals,
            encryption: policy.encryption.clone(),
            ..Default::default()
        };
        let merged = local_policy.merge(global_policy);
        assert_eq!(
            merged.principals["RoleA"].column_masks.len(),
            1,
            "case-insensitive merge must replace lower-layer key instead of keeping both"
        );
        let merged_res = manager
            .apply_rls(
                email_array.clone(),
                &ctx,
                &merged,
                "email",
                None,
                Some("analytics"),
                None,
                false,
                &[],
            )
            .unwrap();
        assert_eq!(
            merged_res
                .as_any()
                .downcast_ref::<arrow::array::StringArray>()
                .unwrap()
                .value(0),
            "***"
        );

        // C5: Overlapping column_masks ("email": "PLAINTEXT") + tag_masks ("pii": "REDACT")
        // resolves strictly most-restrictive-wins (REDACT) and blocks caller filter.
        let mut overlap_role = crate::policy::manifest::PrincipalPolicy::default();
        overlap_role
            .column_masks
            .insert("email".to_string(), "PLAINTEXT".to_string());
        overlap_role
            .tag_masks
            .insert("pii".to_string(), "REDACT".to_string());
        let mut overlap_principals = std::collections::HashMap::new();
        overlap_principals.insert("RoleA".to_string(), overlap_role);
        let overlap_policy = crate::policy::manifest::PolicyManifest {
            principals: overlap_principals,
            encryption: policy.encryption.clone(),
            ..Default::default()
        };
        let overlap_res = manager
            .apply_rls(
                email_array,
                &ctx,
                &overlap_policy,
                "email",
                None,
                Some("analytics"),
                None,
                false,
                &["pii".to_string()],
            )
            .unwrap();
        assert_eq!(
            overlap_res
                .as_any()
                .downcast_ref::<arrow::array::StringArray>()
                .unwrap()
                .value(0),
            "***"
        );
        assert!(
            GovernanceManager::is_column_masked_non_plaintext(
                &ctx,
                &overlap_policy,
                "email",
                None,
                Some("analytics"),
                &["pii".to_string()],
            )
            .unwrap()
        );
        assert!(
            GovernanceManager::ensure_column_filter_allowed(
                &ctx,
                &overlap_policy,
                "email",
                None,
                Some("analytics"),
                true,
                &["pii".to_string()],
            )
            .is_err()
        );
    }
}
