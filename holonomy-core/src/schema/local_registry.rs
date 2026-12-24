use crate::ingestion::local_file_provider::file_uri_to_local_path;
use crate::local_kms::expand_tilde;
use crate::manager::governance_manager::{SchemaRegistryProvider, table_contract_candidates};
use crate::schema::s3_registry::S3SchemaRegistryProvider;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const MAX_ENCODED_FILENAME_LEN: usize = 200;

/// Normalizes a contract target key (percent-decoding `file://` URIs and trimming trailing `/`)
/// so `file:///tmp/my%20dir/a.parquet` and `/tmp/my dir/a.parquet` share the same slot.
fn canonicalize_contract_target(target: &str) -> String {
    let trimmed = target.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("file://") {
        let rest = &trimmed[7..];
        let path_str = if rest.starts_with('~') {
            expand_tilde(rest).to_string_lossy().into_owned()
        } else if let Ok(local) = file_uri_to_local_path(trimmed) {
            local.to_string_lossy().into_owned()
        } else {
            trimmed.to_string()
        };
        return path_str.trim_end_matches('/').to_string();
    }
    trimmed.trim_end_matches('/').to_string()
}

fn contract_filename_for_canonical(canonical: &str) -> String {
    let encoded = S3SchemaRegistryProvider::encode_contract_key(canonical);
    if encoded.len() > MAX_ENCODED_FILENAME_LEN {
        let digest = hex::encode(Sha256::digest(canonical.as_bytes()));
        format!("sha256_{}.json", digest)
    } else {
        encoded
    }
}

/// Local filesystem schema contract registry storing JSON contracts inside a directory.
pub struct LocalSchemaRegistryProvider {
    directory: PathBuf,
}

impl LocalSchemaRegistryProvider {
    pub fn new(directory: PathBuf) -> Self {
        Self { directory }
    }

    /// Creates a registry from a `file://` URI or local directory path (with tilde expansion).
    /// Rejects non-`file://` URI schemes (such as `s3://` or `https://`).
    pub fn from_uri(uri: &str) -> Result<Self, String> {
        let trimmed = uri.trim();
        let path = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("file://") {
            let rest = &trimmed[7..];
            if rest.starts_with('~') {
                expand_tilde(rest)
            } else {
                file_uri_to_local_path(trimmed)?
            }
        } else if trimmed.contains("://") {
            return Err(format!(
                "Local schema registry requires a local path or file:// URI, got '{}'",
                trimmed
            ));
        } else {
            expand_tilde(trimmed)
        };
        Ok(Self::new(path))
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Validates `contract_json` and atomically writes it to `<directory>/<key>.json`.
    pub fn publish_contract(&self, target: &str, contract_json: &str) -> Result<PathBuf, String> {
        crate::linter::validator::Validator::from_json(contract_json)
            .map_err(|e| format!("Invalid contract JSON: {}", e))?;

        if !self.directory.exists() {
            fs::create_dir_all(&self.directory).map_err(|e| {
                format!(
                    "Failed to create local contract registry directory {:?}: {}",
                    self.directory, e
                )
            })?;
        }

        let canonical = canonicalize_contract_target(target);
        let key = contract_filename_for_canonical(&canonical);
        let dest = self.directory.join(&key);
        let tmp_name = format!(
            ".{}.{}.{}.tmp",
            key,
            std::process::id(),
            rand::random::<u32>()
        );
        let tmp_path = self.directory.join(tmp_name);

        let mut tmp_file = fs::File::create(&tmp_path)
            .map_err(|e| format!("Failed to create temp contract file {:?}: {}", tmp_path, e))?;
        tmp_file
            .write_all(contract_json.as_bytes())
            .map_err(|e| format!("Failed to write temp contract file {:?}: {}", tmp_path, e))?;
        tmp_file
            .sync_all()
            .map_err(|e| format!("Failed to sync temp contract file {:?}: {}", tmp_path, e))?;
        drop(tmp_file);

        fs::rename(&tmp_path, &dest).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!(
                "Failed to atomically publish local contract {:?}: {}",
                dest, e
            )
        })?;
        Ok(dest)
    }

    /// Resolves an Iceberg table contract using canonical location and identifier candidate keys.
    pub fn resolve_table_contract(
        &self,
        table_identifier: &str,
        table_location: Option<&str>,
    ) -> Option<String> {
        for candidate in table_contract_candidates(table_identifier, table_location) {
            if let Some(contract) = self.resolve_contract(&candidate) {
                return Some(contract);
            }
        }
        None
    }
}

impl SchemaRegistryProvider for LocalSchemaRegistryProvider {
    fn resolve_contract(&self, target: &str) -> Option<String> {
        let canonical = canonicalize_contract_target(target);
        let key = contract_filename_for_canonical(&canonical);
        let path = self.directory.join(key);
        if let Ok(content) = fs::read_to_string(&path) {
            return Some(content);
        }

        // Legacy fallback for un-canonicalized target keys written prior to normalization.
        let legacy_key = S3SchemaRegistryProvider::encode_contract_key(target);
        if legacy_key.len() <= MAX_ENCODED_FILENAME_LEN {
            let legacy_path = self.directory.join(legacy_key);
            if legacy_path != path
                && let Ok(content) = fs::read_to_string(&legacy_path)
            {
                return Some(content);
            }
        }
        None
    }
}
