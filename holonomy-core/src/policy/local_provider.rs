// @trace TASK-131
use crate::ingestion::local_file_provider::file_uri_to_local_path;
use crate::local_kms::expand_tilde;
use crate::manager::policy_manager::{PolicyError, PolicyProvider};
use crate::policy::manifest::{PolicyEnvelope, PolicyLevel};
use crate::policy::s3_provider::S3PolicyProvider;
use crate::policy::signer;
use std::fs;
use std::path::{Path, PathBuf};

/// Discovery and signature-handling mode for `LocalPolicyProvider`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalPolicyMode {
    /// Legacy flat directory scan that signs raw manifests in-memory with an ephemeral key.
    LegacyEphemeralAutoSign,
    /// Hierarchical `Global > Domain > Local` discovery requiring pre-signed `PolicyEnvelope` files.
    StrictSigned,
    /// Hierarchical `Global > Domain > Local` discovery permitting raw unsigned manifests with warnings.
    ExplicitUnsignedGuardrail,
}

pub struct LocalPolicyProvider {
    directory: PathBuf,
    private_key: [u8; 32],
    mode: LocalPolicyMode,
}

impl LocalPolicyProvider {
    /// Legacy constructor kept for existing development/unit tests.
    pub fn new(directory: String, private_key: [u8; 32]) -> Self {
        Self {
            directory: PathBuf::from(directory),
            private_key,
            mode: LocalPolicyMode::LegacyEphemeralAutoSign,
        }
    }

    /// Creates a hierarchical local policy provider requiring pre-signed `PolicyEnvelope` JSON files.
    pub fn new_strict_signed(directory: PathBuf) -> Self {
        Self {
            directory,
            private_key: [0u8; 32],
            mode: LocalPolicyMode::StrictSigned,
        }
    }

    /// Creates a hierarchical local policy provider allowing unsigned manifests in explicit guardrail-only mode.
    pub fn new_explicit_unsigned_guardrail(directory: PathBuf) -> Self {
        Self {
            directory,
            private_key: [0u8; 32],
            mode: LocalPolicyMode::ExplicitUnsignedGuardrail,
        }
    }

    /// Builds a strict signed provider from a `file://` URI or local path (with tilde expansion).
    pub fn from_uri_strict_signed(uri: &str) -> Result<Self, String> {
        let local_path = resolve_local_dir_uri(uri)?;
        Ok(Self::new_strict_signed(local_path))
    }

    /// Builds an explicit unsigned guardrail provider from a `file://` URI or local path.
    pub fn from_uri_explicit_unsigned(uri: &str) -> Result<Self, String> {
        let local_path = resolve_local_dir_uri(uri)?;
        Ok(Self::new_explicit_unsigned_guardrail(local_path))
    }

    pub fn mode(&self) -> LocalPolicyMode {
        self.mode
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    fn discover_hierarchical(
        &self,
        target: &str,
    ) -> Result<Vec<(PolicyLevel, String)>, PolicyError> {
        let canonical_root = fs::canonicalize(&self.directory).map_err(|e| {
            PolicyError::DiscoveryFailed(format!(
                "Failed to resolve local policy root {:?}: {}",
                self.directory, e
            ))
        })?;
        let candidate_keys = S3PolicyProvider::policy_keys_for_target(target);
        let mut policies = Vec::new();

        for (level, rel_key) in candidate_keys {
            if rel_key.contains('\\')
                || rel_key.contains('\0')
                || rel_key.split('/').any(|seg| seg == "." || seg == "..")
            {
                return Err(PolicyError::DiscoveryFailed(format!(
                    "Policy path '{}' contains forbidden traversal segment",
                    rel_key
                )));
            }

            let file_path = self.directory.join(&rel_key);
            match fs::symlink_metadata(&file_path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if level == PolicyLevel::Global {
                        return Err(PolicyError::DiscoveryFailed(format!(
                            "Required global policy file not found at {:?}",
                            file_path
                        )));
                    }
                    continue;
                }
                Err(e) => {
                    return Err(PolicyError::DiscoveryFailed(format!(
                        "Failed to inspect policy path {:?}: {}",
                        file_path, e
                    )));
                }
                Ok(_) => {}
            }

            // Canonicalize resolves symlinks and fails closed on dangling symlinks.
            let canonical_file = fs::canonicalize(&file_path).map_err(|e| {
                PolicyError::DiscoveryFailed(format!(
                    "Failed to resolve policy file {:?} (dangling symlink or I/O error): {}",
                    file_path, e
                ))
            })?;
            if !canonical_file.starts_with(&canonical_root) {
                return Err(PolicyError::DiscoveryFailed(format!(
                    "Policy file {:?} escapes policy directory {:?}",
                    file_path, canonical_root
                )));
            }
            if !canonical_file.is_file() {
                return Err(PolicyError::DiscoveryFailed(format!(
                    "Policy path {:?} is not a regular file",
                    file_path
                )));
            }

            let content = fs::read_to_string(&canonical_file)
                .map_err(|e| PolicyError::DiscoveryFailed(e.to_string()))?;

            let parsed_env = serde_json::from_str::<PolicyEnvelope>(&content).ok();

            let envelope_json = match self.mode {
                LocalPolicyMode::StrictSigned => {
                    let Some(env) = parsed_env else {
                        return Err(PolicyError::InvalidSignature);
                    };
                    if env.signature.trim().is_empty() {
                        return Err(PolicyError::InvalidSignature);
                    }
                    content
                }
                LocalPolicyMode::ExplicitUnsignedGuardrail => {
                    if let Some(env) = parsed_env {
                        if env.signature.trim().is_empty() {
                            let manifest: crate::policy::manifest::PolicyManifest =
                                serde_json::from_str(&env.payload)
                                    .map_err(|e| PolicyError::ParseError(e.to_string()))?;
                            if !crate::manager::policy_manager::PolicyManager::is_guardrail_only(
                                &manifest,
                            ) {
                                return Err(PolicyError::InvalidSignature);
                            }
                            eprintln!(
                                "WARNING: Loading unsigned local policy envelope from {:?} in explicit guardrail-only mode.",
                                file_path
                            );
                        }
                        content
                    } else {
                        let manifest: crate::policy::manifest::PolicyManifest =
                            serde_json::from_str(&content)
                                .map_err(|e| PolicyError::ParseError(e.to_string()))?;
                        if !crate::manager::policy_manager::PolicyManager::is_guardrail_only(
                            &manifest,
                        ) {
                            return Err(PolicyError::InvalidSignature);
                        }
                        eprintln!(
                            "WARNING: Loading unsigned local policy from {:?} in explicit guardrail-only mode.",
                            file_path
                        );
                        let envelope = PolicyEnvelope {
                            signature: String::new(),
                            payload: content,
                        };
                        serde_json::to_string(&envelope)
                            .map_err(|e| PolicyError::ParseError(e.to_string()))?
                    }
                }
                LocalPolicyMode::LegacyEphemeralAutoSign => unreachable!(),
            };

            policies.push((level, envelope_json));
        }

        Ok(policies)
    }
}

fn resolve_local_dir_uri(uri: &str) -> Result<PathBuf, String> {
    let trimmed = uri.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("file://") {
        let rest = &trimmed[7..];
        if rest.starts_with('~') {
            return Ok(expand_tilde(rest));
        }
        return file_uri_to_local_path(trimmed);
    }
    if trimmed.contains("://") {
        return Err(format!(
            "Local policy directory requires a local path or file:// URI, got '{}'",
            trimmed
        ));
    }
    Ok(expand_tilde(trimmed))
}

impl PolicyProvider for LocalPolicyProvider {
    fn cache_key_for_target(&self, target: &str) -> String {
        let norm_dir = self
            .directory
            .to_string_lossy()
            .trim_end_matches('/')
            .to_string();
        if self.mode == LocalPolicyMode::LegacyEphemeralAutoSign {
            return format!("local\0{:?}\0{}", self.mode, norm_dir);
        }
        let suffix = crate::manager::policy_manager::format_policy_cache_suffix(
            &S3PolicyProvider::policy_keys_for_target(target),
        );
        format!("local\0{:?}\0{}\0{}", self.mode, norm_dir, suffix)
    }

    fn discover_policies(&self, target: &str) -> Result<Vec<(PolicyLevel, String)>, PolicyError> {
        if self.mode != LocalPolicyMode::LegacyEphemeralAutoSign {
            return self.discover_hierarchical(target);
        }

        let mut policies = Vec::new();
        let path = Path::new(&self.directory);

        if !path.exists() || !path.is_dir() {
            // No local policies found, return empty
            return Ok(policies);
        }

        let entries =
            fs::read_dir(path).map_err(|e| PolicyError::DiscoveryFailed(e.to_string()))?;

        for entry in entries {
            let entry = entry.map_err(|e| PolicyError::DiscoveryFailed(e.to_string()))?;
            let file_path = entry.path();
            if file_path.is_file()
                && let Some(ext) = file_path
                    .extension()
                    .map(|e| e.to_string_lossy().to_lowercase())
                && (ext == "yaml" || ext == "yml" || ext == "json")
            {
                let content = fs::read_to_string(&file_path)
                    .map_err(|e| PolicyError::DiscoveryFailed(e.to_string()))?;

                // Try parsing it as a PolicyEnvelope first. If it already is an envelope, just pass it through.
                let is_envelope = serde_json::from_str::<PolicyEnvelope>(&content).is_ok();

                let envelope_json = if is_envelope {
                    content
                } else {
                    // If it's a raw manifest, sign it in-memory
                    let signature = signer::sign_manifest(&content, &self.private_key)
                        .map_err(|_| PolicyError::InvalidSignature)?;

                    let envelope = PolicyEnvelope {
                        signature,
                        payload: content,
                    };

                    serde_json::to_string(&envelope)
                        .map_err(|e| PolicyError::ParseError(e.to_string()))?
                };

                policies.push((PolicyLevel::Local, envelope_json));
            }
        }

        Ok(policies)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_local_cache_key_groups_same_directory_and_separates_modes() {
        let strict = LocalPolicyProvider::new_strict_signed(PathBuf::from("/tmp/pol"));
        let unsigned =
            LocalPolicyProvider::new_explicit_unsigned_guardrail(PathBuf::from("/tmp/pol"));

        let k1 = strict.cache_key_for_target("file:///data/analytics/part-1.parquet");
        let k2 = strict.cache_key_for_target("file:///data/analytics/part-2.parquet");
        let k3 = strict.cache_key_for_target("file:///data/finance/part-1.parquet");
        let k4 = unsigned.cache_key_for_target("file:///data/analytics/part-1.parquet");

        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k1, k4);
    }
}
