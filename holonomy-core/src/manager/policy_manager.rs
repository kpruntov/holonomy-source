// @trace TASK-035, TASK-065
// @trace TASK-079
use crate::linter::validator::DataContract;
use crate::policy::manifest::{EncryptionMode, PolicyEnvelope, PolicyLevel, PolicyManifest};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableEncryptionMode {
    /// Policy requires encryption (or omits/empties encryption rules, failing closed).
    Required,
    /// Verified policy explicitly sets `encryption.mode = "guardrail_only"` with no encryption requirements.
    GuardrailOnly,
}

#[derive(Error, Debug, Clone, PartialEq)]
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
    #[error("Key alias routing failed: {0}")]
    KeyRoutingError(String),
}

pub(crate) fn format_policy_cache_suffix(keys: &[(PolicyLevel, String)]) -> String {
    keys.iter()
        .map(|(lvl, k)| format!("{:?}\0{}", lvl, k))
        .collect::<Vec<_>>()
        .join("\0|\0")
}

pub trait PolicyProvider: Send + Sync {
    fn discover_policies(&self, target: &str) -> Result<Vec<(PolicyLevel, String)>, PolicyError>;

    /// Returns a provider-instance-scoped cache key for the candidate policy layer paths of `target`.
    /// Callers must not share cache entries across distinct provider instances (endpoints/regions).
    fn cache_key_for_target(&self, target: &str) -> String {
        target.to_string()
    }
}

const DEFAULT_POLICY_CACHE_TTL_SECS: u64 = 900;
const POLICY_CACHE_MAX_CAPACITY: u64 = 1024;

#[derive(Clone)]
struct CachedPolicyStack {
    manifest: PolicyManifest,
    earliest_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    is_empty: bool,
}

impl CachedPolicyStack {
    fn is_expired(&self) -> bool {
        self.earliest_expires_at
            .is_some_and(|exp| exp <= chrono::Utc::now())
    }
}

fn fold_verified_layers(mut parsed: Vec<(PolicyLevel, PolicyManifest)>) -> PolicyManifest {
    // Sort policies by level (Local = 0, Domain = 1, Global = 2)
    // We fold starting from Local, so Domain overwrites Local, and Global overwrites Domain.
    parsed.sort_by(|a, b| a.0.cmp(&b.0));
    let mut iter = parsed.into_iter();
    let first = match iter.next() {
        Some((_, m)) => m,
        None => PolicyManifest::default(),
    };
    iter.fold(first, |acc, (_, m)| acc.merge(m))
}

fn build_policy_cache(ttl_secs: u64) -> Option<moka::sync::Cache<String, CachedPolicyStack>> {
    if ttl_secs == 0 {
        None
    } else {
        Some(
            moka::sync::Cache::builder()
                .max_capacity(POLICY_CACHE_MAX_CAPACITY)
                .time_to_live(std::time::Duration::from_secs(ttl_secs))
                .build(),
        )
    }
}

pub struct PolicyManager {
    provider: Arc<dyn PolicyProvider>,
    public_key: Option<[u8; 32]>,
    allow_unsigned_guardrail_only: bool,
    cache_ttl_secs: u64,
    cache: Option<moka::sync::Cache<String, CachedPolicyStack>>,
}

impl PolicyManager {
    pub fn new_dangerously_allow_unsigned(provider: Arc<dyn PolicyProvider>) -> Self {
        eprintln!(
            "WARNING: PolicyManager initialized with new_dangerously_allow_unsigned(). Cryptographic signatures will NOT be verified!"
        );
        Self {
            provider,
            public_key: None,
            allow_unsigned_guardrail_only: false,
            cache_ttl_secs: DEFAULT_POLICY_CACHE_TTL_SECS,
            cache: build_policy_cache(DEFAULT_POLICY_CACHE_TTL_SECS),
        }
    }

    /// Creates a policy manager that accepts unsigned manifests **only** when they explicitly
    /// declare `encryption.mode = "guardrail_only"` with no required tags or columns.
    pub fn new_explicit_unsigned_guardrail(provider: Arc<dyn PolicyProvider>) -> Self {
        eprintln!(
            "WARNING: PolicyManager initialized in explicit unsigned guardrail-only mode. Only unsigned mode='guardrail_only' manifests are permitted."
        );
        Self {
            provider,
            public_key: None,
            allow_unsigned_guardrail_only: true,
            cache_ttl_secs: DEFAULT_POLICY_CACHE_TTL_SECS,
            cache: build_policy_cache(DEFAULT_POLICY_CACHE_TTL_SECS),
        }
    }

    pub fn with_public_key(provider: Arc<dyn PolicyProvider>, public_key: [u8; 32]) -> Self {
        Self {
            provider,
            public_key: Some(public_key),
            allow_unsigned_guardrail_only: false,
            cache_ttl_secs: DEFAULT_POLICY_CACHE_TTL_SECS,
            cache: build_policy_cache(DEFAULT_POLICY_CACHE_TTL_SECS),
        }
    }

    /// Configures the verified policy stack cache TTL in seconds (`0` disables caching).
    pub fn with_cache_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.cache_ttl_secs = ttl_secs;
        self.cache = build_policy_cache(ttl_secs);
        self
    }

    pub fn cache_ttl_secs(&self) -> u64 {
        self.cache_ttl_secs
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

            if self.public_key.is_none()
                && self.allow_unsigned_guardrail_only
                && !Self::is_guardrail_only(&manifest)
            {
                return Err(PolicyError::InvalidSignature);
            }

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
        let parsed_policies = self.verify_signatures(policies)?;
        Ok(fold_verified_layers(parsed_policies))
    }

    fn fetch_verify_merge_with_expiry(
        &self,
        target: &str,
    ) -> Result<CachedPolicyStack, PolicyError> {
        let policies = self.discover_policies(target)?;
        let is_empty = policies.is_empty();
        let parsed = self.verify_signatures(&policies)?;
        let earliest_expires_at = parsed
            .iter()
            .filter_map(|(_, m)| m.expires_at.as_deref())
            .filter_map(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&chrono::Utc))
            .min();
        let manifest = fold_verified_layers(parsed);
        Ok(CachedPolicyStack {
            manifest,
            earliest_expires_at,
            is_empty,
        })
    }

    fn resolve_cached_inner(
        &self,
        target: &str,
        require_non_empty: bool,
    ) -> Result<PolicyManifest, PolicyError> {
        let entry = match self.cache {
            None => self.fetch_verify_merge_with_expiry(target)?,
            Some(ref cache) => {
                let key = self.provider.cache_key_for_target(target);
                if let Some(cached) = cache.get(&key) {
                    if !cached.is_expired() {
                        if require_non_empty && cached.is_empty {
                            return Err(PolicyError::DiscoveryFailed(format!(
                                "No policy manifests discovered for '{}'",
                                target
                            )));
                        }
                        return Ok(cached.manifest);
                    }
                    cache.invalidate(&key);
                }

                let fetched = cache
                    .try_get_with(key.clone(), || self.fetch_verify_merge_with_expiry(target))
                    .map_err(|arc_err| (*arc_err).clone())?;

                if fetched.is_expired() {
                    cache.invalidate(&key);
                    self.fetch_verify_merge_with_expiry(target)?
                } else {
                    fetched
                }
            }
        };

        if require_non_empty && entry.is_empty {
            return Err(PolicyError::DiscoveryFailed(format!(
                "No policy manifests discovered for '{}'",
                target
            )));
        }
        Ok(entry.manifest)
    }

    /// Discovers, verifies, merges, and caches the policy stack using the provider's canonical key.
    /// Live `expires_at` checks evict expired entries immediately; errors are never cached.
    pub fn resolve_cached_policy_stack(&self, target: &str) -> Result<PolicyManifest, PolicyError> {
        self.resolve_cached_inner(target, false)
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

    /// Determines whether a verified `PolicyManifest` requires encryption or explicitly
    /// opts into `encryption.mode = "guardrail_only"`.
    /// Omitted or empty encryption blocks always classify as `TableEncryptionMode::Required` (fail-closed).
    pub fn classify_encryption_mode(policy: &PolicyManifest) -> TableEncryptionMode {
        match &policy.encryption {
            Some(enc)
                if enc.mode == Some(EncryptionMode::GuardrailOnly)
                    && enc.required_tags.is_empty()
                    && enc.required_columns.is_empty() =>
            {
                TableEncryptionMode::GuardrailOnly
            }
            _ => TableEncryptionMode::Required,
        }
    }

    /// Returns `true` only when the policy explicitly activates `encryption.mode = "guardrail_only"`
    /// with no required tags or columns.
    pub fn is_guardrail_only(policy: &PolicyManifest) -> bool {
        Self::classify_encryption_mode(policy) == TableEncryptionMode::GuardrailOnly
    }

    fn lookup_key_alias(
        alias: &str,
        key_aliases: &HashMap<String, String>,
        scope_label: &str,
    ) -> Result<String, PolicyError> {
        let trimmed_alias = alias.trim();
        if trimmed_alias.is_empty() {
            return Err(PolicyError::KeyRoutingError(format!(
                "Empty KMS key alias configured for {}",
                scope_label
            )));
        }
        let resolved = key_aliases
            .get(trimmed_alias)
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                PolicyError::KeyRoutingError(format!(
                    "Policy references KMS key alias '{}' for {}, but it is missing or empty in [kms] key_aliases",
                    trimmed_alias, scope_label
                ))
            })?;
        Ok(resolved.to_string())
    }

    /// Resolves the master key ID for Parquet footer encryption.
    /// Falls back to `default_key_id` (`kms.key_id`) when `footer_key_alias` is omitted.
    pub fn resolve_footer_key_id(
        policy: &PolicyManifest,
        key_aliases: &HashMap<String, String>,
        default_key_id: Option<&str>,
    ) -> Result<Option<String>, PolicyError> {
        if let Some(alias) = policy
            .encryption
            .as_ref()
            .and_then(|e| e.footer_key_alias.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Self::lookup_key_alias(alias, key_aliases, "footer_key_alias").map(Some);
        }
        Ok(default_key_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string))
    }

    /// Resolves the master key ID for a column (`column_keys` > `tag_keys` > `default_key_id`).
    /// Fails closed on conflicting `tag_keys` aliases or missing entries in `[kms] key_aliases`.
    pub fn resolve_column_key_id(
        policy: &PolicyManifest,
        column_name: &str,
        tags: &[String],
        key_aliases: &HashMap<String, String>,
        default_key_id: Option<&str>,
    ) -> Result<Option<String>, PolicyError> {
        if let Some(enc) = &policy.encryption {
            if let Some((_, alias)) = enc
                .column_keys
                .iter()
                .find(|(col_key, _)| col_key.eq_ignore_ascii_case(column_name))
            {
                return Self::lookup_key_alias(
                    alias,
                    key_aliases,
                    &format!("column '{}'", column_name),
                )
                .map(Some);
            }

            let mut matched_aliases: BTreeSet<String> = BTreeSet::new();
            for tag in tags {
                for (tag_key, alias) in &enc.tag_keys {
                    if tag_key.eq_ignore_ascii_case(tag) {
                        matched_aliases.insert(alias.trim().to_string());
                    }
                }
            }

            if matched_aliases.len() > 1 {
                return Err(PolicyError::KeyRoutingError(format!(
                    "Column '{}' matches conflicting tag_keys aliases: {:?}",
                    column_name, matched_aliases
                )));
            }
            if let Some(alias) = matched_aliases.into_iter().next() {
                return Self::lookup_key_alias(
                    &alias,
                    key_aliases,
                    &format!("column '{}' tag rule", column_name),
                )
                .map(Some);
            }
        }

        Ok(default_key_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string))
    }

    /// Discovers, cryptographically verifies, merges, and classifies a table-scoped policy.
    /// Falls back to `table_identifier` only when `table_location` is empty, missing, or yields zero manifests;
    /// signature/expiration/parse errors always fail closed immediately, and zero discovered manifests never synthesize
    /// a `GuardrailOnly` policy.
    pub fn resolve_table_scoped_policy(
        &self,
        table_location: &str,
        table_identifier: Option<&str>,
    ) -> Result<(PolicyManifest, TableEncryptionMode), PolicyError> {
        let loc_trimmed = table_location.trim();
        let tid_trimmed = table_identifier.map(str::trim).filter(|s| !s.is_empty());

        let merged = if loc_trimmed.is_empty() {
            let tid = tid_trimmed
                .ok_or_else(|| PolicyError::DiscoveryFailed("Empty table target".to_string()))?;
            self.resolve_cached_inner(&Self::table_policy_target(tid), true)?
        } else {
            let target = Self::table_policy_target(loc_trimmed);
            match self.resolve_cached_inner(&target, true) {
                Ok(m) => m,
                Err(PolicyError::DiscoveryFailed(err)) => {
                    if let Some(tid) = tid_trimmed {
                        self.resolve_cached_inner(&Self::table_policy_target(tid), true)?
                    } else {
                        return Err(PolicyError::DiscoveryFailed(err));
                    }
                }
                Err(err) => return Err(err),
            }
        };

        let mode = Self::classify_encryption_mode(&merged);
        Ok((merged, mode))
    }

    /// Unified sensitivity check shared across write-time column encryption selection
    /// and read-time `DataLeakPrevented` checks.
    pub fn is_column_policy_encrypted(
        policy: &PolicyManifest,
        column_name: &str,
        tags: &[String],
    ) -> bool {
        let Some(enc) = &policy.encryption else {
            return false;
        };

        if enc
            .excluded_columns
            .iter()
            .any(|ex| ex.eq_ignore_ascii_case(column_name))
        {
            return false;
        }

        let tag_matched = enc
            .required_tags
            .iter()
            .any(|req_tag| tags.iter().any(|t| t.eq_ignore_ascii_case(req_tag)));
        if tag_matched {
            return true;
        }

        let col_lower = column_name.to_lowercase();
        enc.required_columns
            .iter()
            .any(|req_col| col_lower.contains(&req_col.to_lowercase()))
    }

    // @trace TASK-071
    pub fn resolve_columns_to_encrypt(
        &self,
        contract: &DataContract,
        policy: &PolicyManifest,
    ) -> Vec<String> {
        let mut columns_to_encrypt = Vec::new();
        for col in &contract.columns {
            let tags = col.tags.as_deref().unwrap_or(&[]);
            if Self::is_column_policy_encrypted(policy, &col.name, tags) {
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

    #[test]
    fn test_classify_encryption_mode_and_merge_hardening() {
        let omitted = PolicyManifest::default();
        assert_eq!(
            PolicyManager::classify_encryption_mode(&omitted),
            TableEncryptionMode::Required
        );

        let empty_enc = PolicyManifest {
            encryption: Some(crate::policy::manifest::EncryptionBlock::default()),
            ..Default::default()
        };
        assert_eq!(
            PolicyManager::classify_encryption_mode(&empty_enc),
            TableEncryptionMode::Required
        );

        let guardrail = PolicyManifest {
            max_credential_ttl_secs: Some(7200),
            encryption: Some(crate::policy::manifest::EncryptionBlock {
                mode: Some(EncryptionMode::GuardrailOnly),
                excluded_columns: vec!["email".to_string()],
                footer_key_alias: Some("local_footer".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            PolicyManager::classify_encryption_mode(&guardrail),
            TableEncryptionMode::GuardrailOnly
        );

        let global = PolicyManifest {
            max_credential_ttl_secs: Some(3600),
            encryption: Some(crate::policy::manifest::EncryptionBlock {
                mode: Some(EncryptionMode::Required),
                required_tags: vec!["pii".to_string()],
                footer_key_alias: Some("global_footer".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };

        let merged = guardrail.merge(global);
        assert_eq!(
            PolicyManager::classify_encryption_mode(&merged),
            TableEncryptionMode::Required
        );
        assert_eq!(merged.max_credential_ttl_secs, Some(3600));
        let enc = merged.encryption.unwrap();
        assert!(enc.excluded_columns.is_empty());
        assert_eq!(enc.footer_key_alias.as_deref(), Some("global_footer"));

        // Local GuardrailOnly + Global omitted encryption MUST stay Required (never downgrade)
        let local_guardrail = PolicyManifest {
            encryption: Some(crate::policy::manifest::EncryptionBlock {
                mode: Some(EncryptionMode::GuardrailOnly),
                ..Default::default()
            }),
            ..Default::default()
        };
        let global_omitted = PolicyManifest::default();
        assert_eq!(
            PolicyManager::classify_encryption_mode(&local_guardrail.clone().merge(global_omitted)),
            TableEncryptionMode::Required
        );
        // Local GuardrailOnly + Global empty encryption block MUST stay Required
        let global_empty = PolicyManifest {
            encryption: Some(crate::policy::manifest::EncryptionBlock::default()),
            ..Default::default()
        };
        assert_eq!(
            PolicyManager::classify_encryption_mode(&local_guardrail.merge(global_empty)),
            TableEncryptionMode::Required
        );
    }

    #[test]
    fn test_key_alias_routing_precedence_and_conflicts() {
        let mut tag_keys = HashMap::new();
        tag_keys.insert("pii".to_string(), "alias_pii".to_string());
        tag_keys.insert("pci".to_string(), "alias_pci".to_string());
        let mut column_keys = HashMap::new();
        column_keys.insert("card_number".to_string(), "alias_card".to_string());

        let policy = PolicyManifest {
            encryption: Some(crate::policy::manifest::EncryptionBlock {
                footer_key_alias: Some("alias_footer".to_string()),
                tag_keys,
                column_keys,
                ..Default::default()
            }),
            ..Default::default()
        };

        let mut aliases = HashMap::new();
        aliases.insert("alias_footer".to_string(), "local://footer".to_string());
        aliases.insert("alias_pii".to_string(), "local://pii".to_string());
        aliases.insert("alias_pci".to_string(), "local://pci".to_string());
        aliases.insert("alias_card".to_string(), "local://card".to_string());

        assert_eq!(
            PolicyManager::resolve_footer_key_id(&policy, &aliases, Some("local://default"))
                .unwrap()
                .as_deref(),
            Some("local://footer")
        );
        // column_keys wins over conflicting tag_keys
        assert_eq!(
            PolicyManager::resolve_column_key_id(
                &policy,
                "card_number",
                &["pii".to_string(), "pci".to_string()],
                &aliases,
                Some("local://default"),
            )
            .unwrap()
            .as_deref(),
            Some("local://card")
        );
        // conflicting tags without column_keys override fail closed
        assert!(matches!(
            PolicyManager::resolve_column_key_id(
                &policy,
                "other_col",
                &["pii".to_string(), "pci".to_string()],
                &aliases,
                Some("local://default"),
            ),
            Err(PolicyError::KeyRoutingError(_))
        ));
        // single tag match resolves alias
        assert_eq!(
            PolicyManager::resolve_column_key_id(
                &policy,
                "email",
                &["PII".to_string()],
                &aliases,
                Some("local://default"),
            )
            .unwrap()
            .as_deref(),
            Some("local://pii")
        );
        // missing alias fails closed
        aliases.remove("alias_pii");
        assert!(matches!(
            PolicyManager::resolve_column_key_id(
                &policy,
                "email",
                &["pii".to_string()],
                &aliases,
                Some("local://default"),
            ),
            Err(PolicyError::KeyRoutingError(_))
        ));
        // omitted footer_key_alias falls back to default_key_id
        let no_footer = PolicyManifest::default();
        assert_eq!(
            PolicyManager::resolve_footer_key_id(&no_footer, &aliases, Some("local://default"))
                .unwrap()
                .as_deref(),
            Some("local://default")
        );
    }
}
