use crate::audit::ring_buffer::{Action, AuditEvent, AuditRingBuffer};
use crate::auth::jwt_validator::{IdentityTrustLevel, UserContext};
use crate::crypto::pkmt1::KeyMaterialFormat;
use crate::crypto::pme_encrypt::{PmeEncryptor, S3MultipartUploader};
use crate::ingestion::local_file_provider::{
    atomic_replace_local_file, delete_local_file, file_uri_to_local_path, is_local_uri_or_path,
};
use crate::ingestion::s3_client::{copy_or_replace_object, delete_object, parse_s3_bucket_key};
use crate::local_kms::mock_guard::guard_mock_target;
use crate::manager::crypto_manager::CryptoManager;
use crate::manager::governance_manager::GovernanceManager;
use crate::manager::policy_manager::PolicyManager;
use crate::manager::sidecar::{SidecarKeyEntry, SidecarMetadata};
use crate::schema::footer::{ends_with_parquet, list_parquet_uris, path_to_file_uri};
use crate::schema::key_boundaries::{
    KeyBoundaryFormat, inspect_file_key_boundaries, sidecar_uri_for_parquet,
};
use aws_sdk_s3::Client as S3Client;
use base64::Engine;
use bytes::Bytes;
use chrono::Utc;
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_reader::{ArrowReaderOptions, ParquetRecordBatchReaderBuilder};
use parquet::file::metadata::KeyValue;
use reqwest::Client as ReqwestClient;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

/// Key metadata format emitted on re-encrypted output files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputKeyMaterialFormat {
    /// Preserves source `PKMT1` vs Holonomy envelope format (upgrading `holonomy_v1` to `holonomy_v2`).
    #[default]
    Auto,
    Holonomy,
    Pkmt1,
}

/// Options controlling optional zero-disk dataset re-encryption.
#[derive(Debug, Clone)]
pub struct ReencryptOptions {
    pub target_uri: String,
    pub output_uri: Option<String>,
    pub in_place: bool,
    pub purpose: String,
    pub key_material_format: OutputKeyMaterialFormat,
}

/// Non-secret summary emitted after re-encryption completes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReencryptSummary {
    pub files_reencrypted: usize,
    pub total_rows: usize,
    pub encrypted_columns: Vec<String>,
    pub output_uris: Vec<String>,
}

/// Context bundle passed into `reencrypt_dataset`.
pub struct ReencryptContext<'a> {
    pub s3_client: Option<&'a S3Client>,
    pub reqwest_client: Option<&'a ReqwestClient>,
    pub crypto_manager: &'a Arc<CryptoManager>,
    pub policy_manager: Option<&'a PolicyManager>,
    pub audit_buffer: &'a AuditRingBuffer,
    pub user_ctx: &'a UserContext,
    pub default_kms_key_id: Option<&'a str>,
    pub kms_key_aliases: &'a HashMap<String, String>,
    pub storage_endpoint: Option<&'a str>,
    pub storage_region: Option<&'a str>,
    pub is_mock_kms: bool,
    pub is_mock_auth: bool,
}

fn canonical_target_matches_or_contains(src: &str, out: &str) -> bool {
    let a_trim = src.trim().trim_end_matches('/');
    let b_trim = out.trim().trim_end_matches('/');
    if is_local_uri_or_path(a_trim) && is_local_uri_or_path(b_trim) {
        let Ok(pa) = file_uri_to_local_path(a_trim) else {
            return a_trim == b_trim;
        };
        let Ok(pb) = file_uri_to_local_path(b_trim) else {
            return a_trim == b_trim;
        };
        let ca = std::fs::canonicalize(&pa).unwrap_or(pa);
        let cb = std::fs::canonicalize(&pb).unwrap_or(pb);
        return ca == cb || (ca.is_dir() && cb.starts_with(&ca));
    }
    if let (Ok((ba, ka)), Ok((bb, kb))) = (parse_s3_bucket_key(a_trim), parse_s3_bucket_key(b_trim))
    {
        let ka_n = ka.trim_end_matches('/');
        let kb_n = kb.trim_end_matches('/');
        if ba != bb {
            return false;
        }
        if ka_n == kb_n {
            return true;
        }
        if !ends_with_parquet(a_trim)
            && (ka_n.is_empty() || kb_n.starts_with(&format!("{}/", ka_n)))
        {
            return true;
        }
        return false;
    }
    a_trim == b_trim
}

fn extract_embedded_column_tags(kv_metadata: &[KeyValue], col_name: &str) -> Vec<String> {
    let prefix = format!("holonomy.tags.{}", col_name);
    for item in kv_metadata {
        if item.key.eq_ignore_ascii_case(&prefix)
            && let Some(ref v) = item.value
        {
            return v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
    }
    Vec::new()
}

fn extract_parquet_kv_metadata(kv: Option<&Vec<KeyValue>>) -> Vec<KeyValue> {
    kv.cloned().unwrap_or_default()
}

async fn read_object_bytes(s3_client: Option<&S3Client>, uri: &str) -> Result<Bytes, String> {
    if is_local_uri_or_path(uri) {
        let path = file_uri_to_local_path(uri)?;
        let data = std::fs::read(&path)
            .map_err(|e| format!("Failed to read local file {:?}: {}", path, e))?;
        return Ok(Bytes::from(data));
    }
    let (bucket, key) = parse_s3_bucket_key(uri).map_err(|e| format!("{:?}", e))?;
    let s3 = s3_client.ok_or_else(|| "S3 client required for remote reencrypt".to_string())?;
    let resp = s3
        .get_object()
        .bucket(bucket)
        .key(key)
        .send()
        .await
        .map_err(|e| format!("S3 get_object failed for '{}': {:?}", uri, e))?;
    let data = resp
        .body
        .collect()
        .await
        .map_err(|e| format!("Failed reading S3 body for '{}': {}", uri, e))?;
    Ok(data.into_bytes())
}

async fn write_object_bytes(
    ctx: &ReencryptContext<'_>,
    uri: &str,
    data: Vec<u8>,
) -> Result<(), String> {
    if is_local_uri_or_path(uri) {
        let path = file_uri_to_local_path(uri)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create dir {:?}: {}", parent, e))?;
        }
        std::fs::write(&path, &data)
            .map_err(|e| format!("Failed to write local file {:?}: {}", path, e))?;
        return Ok(());
    }
    let (bucket, key) = parse_s3_bucket_key(uri).map_err(|e| format!("{:?}", e))?;
    let uploader = match ctx.s3_client {
        Some(client) => S3MultipartUploader::from_client(client.clone(), bucket, None),
        None => {
            S3MultipartUploader::new(
                bucket,
                ctx.storage_endpoint.map(str::to_string),
                ctx.storage_region.map(str::to_string),
                None,
                None,
            )
            .await
        }
    };
    uploader
        .upload_file(&key, data)
        .await
        .map_err(|e| format!("Failed uploading '{}' via multipart upload: {}", uri, e))
}

fn strip_scheme_case_insensitive(uri: &str) -> (&str, &str) {
    let trimmed = uri.trim().trim_end_matches('/');
    let lower = trimmed.to_ascii_lowercase();
    for scheme in ["r2://", "s3a://", "s3://", "file://"] {
        if lower.starts_with(scheme) {
            return (&trimmed[..scheme.len()], &trimmed[scheme.len()..]);
        }
    }
    ("", trimmed)
}

fn resolve_output_uri_for_file(
    src_root: &str,
    src_file: &str,
    out_root: &str,
    is_single_file: bool,
) -> Result<String, String> {
    if is_single_file {
        return Ok(out_root.to_string());
    }
    let root_trim = src_root.trim().trim_end_matches('/');
    let out_trim = out_root.trim().trim_end_matches('/');
    let rel = if is_local_uri_or_path(root_trim) {
        let src_norm = path_to_file_uri(&file_uri_to_local_path(root_trim)?);
        src_file
            .strip_prefix(src_norm.trim_end_matches('/'))
            .map(|s| s.trim_start_matches('/'))
    } else {
        let (root_scheme, root_rest) = strip_scheme_case_insensitive(root_trim);
        let (file_scheme, file_rest) = strip_scheme_case_insensitive(src_file);
        if root_scheme.eq_ignore_ascii_case(file_scheme) {
            file_rest
                .strip_prefix(root_rest)
                .map(|s| s.trim_start_matches('/'))
        } else {
            None
        }
    }
    .ok_or_else(|| {
        format!(
            "Could not compute relative path of '{}' under '{}'",
            src_file, src_root
        )
    })?;
    if is_local_uri_or_path(out_trim) {
        let base = file_uri_to_local_path(out_trim)?;
        let joined: PathBuf = base.join(rel);
        Ok(path_to_file_uri(&joined))
    } else {
        Ok(format!("{}/{}", out_trim, rel))
    }
}

fn staging_uri_for_in_place(dest_uri: &str) -> Result<String, String> {
    let mut rand_bytes = [0u8; 16];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut rand_bytes);
    let token = hex::encode(rand_bytes);
    if is_local_uri_or_path(dest_uri) {
        let path = file_uri_to_local_path(dest_uri)?;
        let parent = path
            .parent()
            .ok_or_else(|| format!("Destination path {:?} has no parent directory", path))?;
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("output");
        Ok(path_to_file_uri(&parent.join(format!(
            ".{}.holonomy_reencrypt.tmp.{}",
            fname, token
        ))))
    } else {
        Ok(format!("{}.holonomy_reencrypt.tmp.{}", dest_uri, token))
    }
}

fn dataset_name_from_uri(uri: &str) -> String {
    let trimmed = uri.trim();
    if let Some((_, fname)) = trimmed.rsplit_once('/') {
        fname.strip_suffix(".parquet").unwrap_or(fname).to_string()
    } else {
        trimmed.to_string()
    }
}

async fn refresh_sidecar_if_present(
    ctx: &ReencryptContext<'_>,
    src_file: &str,
    dest_file: &str,
    new_entries: &[SidecarKeyEntry],
    dest_sidecar_cache: &mut HashMap<String, SidecarMetadata>,
) -> Result<(), String> {
    let Some(src_sidecar) = sidecar_uri_for_parquet(src_file) else {
        return Ok(());
    };
    let Some(dest_sidecar) = sidecar_uri_for_parquet(dest_file) else {
        return Ok(());
    };

    let existing = if let Some(cached) = dest_sidecar_cache.get(&dest_sidecar) {
        Some(cached.clone())
    } else if is_local_uri_or_path(&src_sidecar) {
        let Ok(path) = file_uri_to_local_path(&src_sidecar) else {
            return Ok(());
        };
        if !path.is_file() {
            return Ok(());
        }
        match std::fs::read_to_string(&path) {
            Ok(s) => match serde_json::from_str::<SidecarMetadata>(&s) {
                Ok(parsed) => Some(parsed),
                Err(e) => {
                    eprintln!(
                        "WARNING: Ignoring corrupt sidecar metadata at '{}': {}",
                        src_sidecar, e
                    );
                    None
                }
            },
            Err(_) => None,
        }
    } else if let Some(s3) = ctx.s3_client
        && let Ok((bucket, key)) = parse_s3_bucket_key(&src_sidecar)
    {
        match s3.get_object().bucket(bucket).key(key).send().await {
            Ok(resp) => match resp.body.collect().await {
                Ok(b) => match serde_json::from_slice::<SidecarMetadata>(&b.into_bytes()) {
                    Ok(parsed) => Some(parsed),
                    Err(e) => {
                        eprintln!(
                            "WARNING: Ignoring corrupt sidecar metadata at '{}': {}",
                            src_sidecar, e
                        );
                        None
                    }
                },
                Err(_) => None,
            },
            Err(_) => None,
        }
    } else {
        None
    };

    let Some(mut sidecar) = existing else {
        return Ok(());
    };

    let replaced_cols: BTreeSet<String> = new_entries
        .iter()
        .map(|e| e.column.to_ascii_lowercase())
        .collect();
    // Drop stale entries for replaced columns across ALL purposes so retired keys do not linger.
    sidecar
        .keys
        .retain(|entry| !replaced_cols.contains(&entry.column.to_ascii_lowercase()));
    sidecar.keys.extend_from_slice(new_entries);

    let json = serde_json::to_vec_pretty(&sidecar)
        .map_err(|e| format!("Failed serializing sidecar JSON: {}", e))?;
    write_object_bytes(ctx, &dest_sidecar, json).await?;
    dest_sidecar_cache.insert(dest_sidecar, sidecar);
    Ok(())
}

async fn cleanup_staging_file(ctx: &ReencryptContext<'_>, write_uri: &str) {
    let _ = if is_local_uri_or_path(write_uri) {
        delete_local_file(write_uri)
    } else {
        delete_object(ctx.s3_client, write_uri).await
    };
}

enum SourceReader {
    Local(parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder<std::fs::File>),
    Memory(parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder<Bytes>),
}

impl SourceReader {
    fn metadata(&self) -> &parquet::file::metadata::ParquetMetaData {
        match self {
            SourceReader::Local(b) => b.metadata(),
            SourceReader::Memory(b) => b.metadata(),
        }
    }

    fn schema(&self) -> arrow::datatypes::SchemaRef {
        match self {
            SourceReader::Local(b) => b.schema().clone(),
            SourceReader::Memory(b) => b.schema().clone(),
        }
    }

    fn build(
        self,
    ) -> Result<parquet::arrow::arrow_reader::ParquetRecordBatchReader, parquet::errors::ParquetError>
    {
        match self {
            SourceReader::Local(b) => b.build(),
            SourceReader::Memory(b) => b.build(),
        }
    }
}

/// Re-encrypts a single Parquet file or multi-file directory prefix strictly in volatile memory
/// under the active primary KMS key without applying consumer masking, hashing, or sampling.
pub async fn reencrypt_dataset(
    ctx: &ReencryptContext<'_>,
    opts: &ReencryptOptions,
) -> Result<ReencryptSummary, String> {
    let valid_purpose = opts.purpose.trim();
    if valid_purpose.is_empty() {
        return Err("Missing mandatory --purpose for reencrypt".to_string());
    }
    if ctx.crypto_manager.is_none_kms() {
        return Err(
            "Refusing reencrypt while kms.provider = 'none'. Configure an active KMS provider."
                .to_string(),
        );
    }

    match (&opts.output_uri, opts.in_place) {
        (Some(_), true) => {
            return Err("Specify either --out <dest> or --in-place, not both".to_string());
        }
        (None, false) => {
            return Err(
                "Missing destination: pass --out <dest> or explicitly opt in with --in-place"
                    .to_string(),
            );
        }
        (Some(out), false) => {
            if canonical_target_matches_or_contains(&opts.target_uri, out) {
                return Err(format!(
                    "Refusing to overwrite source '{}' via --out '{}' without explicit --in-place",
                    opts.target_uri, out
                ));
            }
        }
        (None, true) => {}
    }

    if ctx.is_mock_kms
        || ctx.is_mock_auth
        || ctx.crypto_manager.requires_target_uri_guard()
        || ctx.user_ctx.trust_level == IdentityTrustLevel::Mock
    {
        guard_mock_target(Some(&opts.target_uri), ctx.storage_endpoint, "Reencrypt")
            .map_err(|e| e.to_string())?;
        if let Some(ref out) = opts.output_uri {
            guard_mock_target(Some(out), ctx.storage_endpoint, "Reencrypt")
                .map_err(|e| e.to_string())?;
        }
    }

    let source_files = list_parquet_uris(ctx.s3_client, &opts.target_uri, None)
        .await
        .map_err(|e| format!("Failed listing source files: {}", e))?;
    if source_files.is_empty() {
        return Err(format!("No parquet files found at '{}'", opts.target_uri));
    }
    let is_single_file = source_files.len() == 1
        && (is_local_uri_or_path(&opts.target_uri)
            && file_uri_to_local_path(&opts.target_uri)
                .map(|p| p.is_file())
                .unwrap_or(false)
            || ends_with_parquet(&opts.target_uri));

    let mut total_rows = 0usize;
    let mut output_uris = Vec::with_capacity(source_files.len());
    let mut all_encrypted_cols: BTreeSet<String> = BTreeSet::new();
    let mut dest_sidecar_cache: HashMap<String, SidecarMetadata> = HashMap::new();

    for src_uri in &source_files {
        let src_boundary = inspect_file_key_boundaries(ctx.s3_client, ctx.reqwest_client, src_uri)
            .await
            .map_err(|e| format!("Failed inspecting '{}': {}", src_uri, e))?;

        let source_encrypted_cols: Vec<String> = if src_boundary.encrypted_footer {
            Vec::new()
        } else {
            src_boundary
                .columns
                .iter()
                .filter(|c| c.encrypted)
                .map(|c| c.column_name.clone())
                .collect()
        };
        if !src_boundary.encrypted_footer && source_encrypted_cols.is_empty() {
            return Err(format!(
                "Refusing reencrypt on '{}': source file contains zero encrypted columns",
                src_uri
            ));
        }

        let dataset_name = dataset_name_from_uri(src_uri);
        let mut read_aad = BTreeMap::new();
        read_aad.insert("tool".to_string(), "holonomy".to_string());
        read_aad.insert("dataset".to_string(), dataset_name.clone());

        let dec_props = ctx
            .crypto_manager
            .get_decryption_properties(Some(read_aad), Some(ctx.user_ctx.identity()))
            .map_err(|e| format!("Failed building decryption properties: {}", e))?;
        let options = ArrowReaderOptions::new().with_file_decryption_properties(dec_props);
        let builder = if is_local_uri_or_path(src_uri) {
            let src_path = file_uri_to_local_path(src_uri)?;
            let src_file = std::fs::File::open(&src_path)
                .map_err(|e| format!("Failed opening local file {:?}: {}", src_path, e))?;
            SourceReader::Local(
                ParquetRecordBatchReaderBuilder::try_new_with_options(src_file, options).map_err(
                    |e| format!("Failed opening encrypted Parquet '{}': {}", src_uri, e),
                )?,
            )
        } else {
            let raw_bytes = read_object_bytes(ctx.s3_client, src_uri).await?;
            SourceReader::Memory(
                ParquetRecordBatchReaderBuilder::try_new_with_options(raw_bytes, options).map_err(
                    |e| format!("Failed opening encrypted Parquet '{}': {}", src_uri, e),
                )?,
            )
        };

        let source_kv =
            extract_parquet_kv_metadata(builder.metadata().file_metadata().key_value_metadata());
        let schema = builder.schema();

        // Determine target encrypted columns & key aliases (source encrypted union policy-required).
        // For encrypted-footer (PARE) sources, unconditionally preserve PARE and encrypt ALL columns.
        let mut target_cols: BTreeSet<String> = if src_boundary.encrypted_footer {
            schema.fields().iter().map(|f| f.name().clone()).collect()
        } else {
            source_encrypted_cols.into_iter().collect()
        };
        let mut footer_master_key_id = ctx
            .default_kms_key_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mut col_master_key_ids: HashMap<String, String> = HashMap::new();

        if let Some(pm) = ctx.policy_manager {
            let policy = pm
                .resolve_cached_policy_stack(src_uri)
                .map_err(|e| format!("Policy resolution failed for '{}': {}", src_uri, e))?;
            GovernanceManager::check_credential_constraints(
                ctx.user_ctx,
                &policy,
                Some(valid_purpose),
            )
            .map_err(|e| format!("Access denied for reencrypt: {}", e))?;

            footer_master_key_id = PolicyManager::resolve_footer_key_id(
                &policy,
                ctx.kms_key_aliases,
                ctx.default_kms_key_id,
            )
            .map_err(|e| format!("Footer key alias resolution failed: {}", e))?;

            for field in schema.fields() {
                let col_name = field.name();
                let tags = extract_embedded_column_tags(&source_kv, col_name);
                if PolicyManager::is_column_policy_encrypted(&policy, col_name, &tags) {
                    target_cols.insert(col_name.clone());
                }
            }
            for col in &target_cols {
                let tags = extract_embedded_column_tags(&source_kv, col);
                if let Some(kid) = PolicyManager::resolve_column_key_id(
                    &policy,
                    col,
                    &tags,
                    ctx.kms_key_aliases,
                    ctx.default_kms_key_id,
                )
                .map_err(|e| format!("Key alias routing failed for '{}': {}", col, e))?
                {
                    col_master_key_ids.insert(col.clone(), kid);
                }
            }
        }

        if target_cols.is_empty() && !src_boundary.encrypted_footer {
            return Err(format!(
                "No target columns selected for re-encryption in '{}'",
                src_uri
            ));
        }

        let effective_format = match opts.key_material_format {
            OutputKeyMaterialFormat::Auto => {
                let is_pkmt1 = src_boundary
                    .footer_key_format
                    .is_some_and(|f| f == KeyBoundaryFormat::Pkmt1)
                    || src_boundary
                        .columns
                        .iter()
                        .any(|c| c.key_format == KeyBoundaryFormat::Pkmt1);
                if is_pkmt1 {
                    KeyMaterialFormat::Pkmt1
                } else {
                    KeyMaterialFormat::Holonomy
                }
            }
            OutputKeyMaterialFormat::Holonomy => KeyMaterialFormat::Holonomy,
            OutputKeyMaterialFormat::Pkmt1 => KeyMaterialFormat::Pkmt1,
        };

        let dest_uri = if opts.in_place {
            src_uri.clone()
        } else {
            resolve_output_uri_for_file(
                &opts.target_uri,
                src_uri,
                opts.output_uri.as_deref().unwrap(),
                is_single_file,
            )?
        };
        let write_uri = if opts.in_place {
            staging_uri_for_in_place(&dest_uri)?
        } else {
            dest_uri.clone()
        };

        let user_id = ctx.user_ctx.identity();
        let footer_dek = PmeEncryptor::generate_or_get_dek_for_format_with_target(
            ctx.crypto_manager,
            &dataset_name,
            valid_purpose,
            "__footer__",
            &user_id,
            effective_format,
            footer_master_key_id.as_deref(),
            Some(&dest_uri),
        )
        .await
        .map_err(|e| format!("Failed wrapping footer DEK: {}", e))?;

        let mut col_deks = HashMap::new();
        let mut wrapped_col_deks = HashMap::new();
        let mut sidecar_entries = Vec::with_capacity(target_cols.len() + 1);
        let footer_aad = if effective_format == KeyMaterialFormat::Holonomy {
            let mut m = BTreeMap::new();
            m.insert("tool".to_string(), "holonomy".to_string());
            m.insert("dataset".to_string(), dataset_name.clone());
            m.insert("column".to_string(), "__footer__".to_string());
            Some(m)
        } else {
            None
        };
        sidecar_entries.push(SidecarKeyEntry {
            purpose: valid_purpose.to_string(),
            column: "__footer__".to_string(),
            wrapped_dek: base64::engine::general_purpose::STANDARD.encode(&footer_dek.wrapped),
            master_key_id: footer_master_key_id.clone(),
            aad: footer_aad,
        });

        for col in &target_cols {
            let col_kid = col_master_key_ids
                .get(col)
                .map(String::as_str)
                .or(footer_master_key_id.as_deref());
            let dek = PmeEncryptor::generate_or_get_dek_for_format_with_target(
                ctx.crypto_manager,
                &dataset_name,
                valid_purpose,
                col,
                &user_id,
                effective_format,
                col_kid,
                Some(&dest_uri),
            )
            .await
            .map_err(|e| format!("Failed wrapping DEK for column '{}': {}", col, e))?;
            let col_aad = if effective_format == KeyMaterialFormat::Holonomy {
                let mut m = BTreeMap::new();
                m.insert("tool".to_string(), "holonomy".to_string());
                m.insert("dataset".to_string(), dataset_name.clone());
                m.insert("column".to_string(), col.clone());
                Some(m)
            } else {
                None
            };
            sidecar_entries.push(SidecarKeyEntry {
                purpose: valid_purpose.to_string(),
                column: col.clone(),
                wrapped_dek: base64::engine::general_purpose::STANDARD.encode(&dek.wrapped),
                master_key_id: col_kid.map(str::to_string),
                aad: col_aad,
            });
            col_deks.insert(col.clone(), dek.plaintext);
            wrapped_col_deks.insert(col.clone(), dek.wrapped);
        }

        let mut encryptor = PmeEncryptor::new(
            dataset_name,
            footer_dek.plaintext,
            footer_dek.wrapped,
            col_deks,
            wrapped_col_deks,
        )
        .with_encrypt_footer(src_boundary.encrypted_footer)
        .with_column_master_key_ids(col_master_key_ids.clone())
        .with_pkmt1_utf8_wire_dek(ctx.crypto_manager.wrapped_dek_is_utf8_wire_string());
        encryptor = match effective_format {
            KeyMaterialFormat::Pkmt1 => encryptor
                .with_pkmt1_master_key_id(footer_master_key_id.as_deref().unwrap_or("default")),
            KeyMaterialFormat::Holonomy => encryptor.with_master_key_id(footer_master_key_id),
        };

        let mut props_builder = encryptor.get_writer_properties_builder();
        if !source_kv.is_empty() {
            props_builder = props_builder.set_key_value_metadata(Some(source_kv));
        }

        let reader = builder
            .build()
            .map_err(|e| format!("Failed building Parquet reader for '{}': {}", src_uri, e))?;
        let mut file_rows = 0usize;

        if is_local_uri_or_path(&write_uri) {
            let out_path = file_uri_to_local_path(&write_uri)?;
            if let Some(parent) = out_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create dir {:?}: {}", parent, e))?;
            }
            let out_file = std::fs::File::create(&out_path)
                .map_err(|e| format!("Failed creating output file {:?}: {}", out_path, e))?;
            let mut writer = ArrowWriter::try_new(out_file, schema, Some(props_builder.build()))
                .map_err(|e| format!("Failed initializing reencrypt ArrowWriter: {}", e))?;
            for batch_res in reader {
                let batch = match batch_res {
                    Ok(b) => b,
                    Err(e) => {
                        drop(writer);
                        cleanup_staging_file(ctx, &write_uri).await;
                        return Err(format!("Failed decrypting batch in '{}': {}", src_uri, e));
                    }
                };
                file_rows += batch.num_rows();
                if let Err(e) = writer.write(&batch) {
                    drop(writer);
                    cleanup_staging_file(ctx, &write_uri).await;
                    return Err(format!("Failed writing re-encrypted batch: {}", e));
                }
            }
            if let Err(e) = writer.close() {
                cleanup_staging_file(ctx, &write_uri).await;
                return Err(format!("Failed closing re-encrypted Parquet file: {}", e));
            }
        } else {
            let mut out_buf = Vec::new();
            let mut writer =
                ArrowWriter::try_new(&mut out_buf, schema, Some(props_builder.build()))
                    .map_err(|e| format!("Failed initializing reencrypt ArrowWriter: {}", e))?;
            for batch_res in reader {
                let batch = batch_res
                    .map_err(|e| format!("Failed decrypting batch in '{}': {}", src_uri, e))?;
                file_rows += batch.num_rows();
                writer
                    .write(&batch)
                    .map_err(|e| format!("Failed writing re-encrypted batch: {}", e))?;
            }
            writer
                .close()
                .map_err(|e| format!("Failed closing re-encrypted Parquet buffer: {}", e))?;
            write_object_bytes(ctx, &write_uri, out_buf).await?;
        }

        if opts.in_place {
            // Verify staged output footer parses cleanly AND preserves encryption before replacing source.
            let staged_report =
                match inspect_file_key_boundaries(ctx.s3_client, ctx.reqwest_client, &write_uri)
                    .await
                {
                    Ok(rep) => rep,
                    Err(err) => {
                        cleanup_staging_file(ctx, &write_uri).await;
                        return Err(format!(
                            "Staged re-encrypted file verification failed for '{}': {}",
                            write_uri, err
                        ));
                    }
                };
            let staged_encrypted_count =
                staged_report.columns.iter().filter(|c| c.encrypted).count();
            let enc_ok = staged_report.encrypted_footer == src_boundary.encrypted_footer
                && (staged_report.encrypted_footer
                    || (staged_encrypted_count > 0 && staged_encrypted_count == target_cols.len()));
            if !enc_ok {
                cleanup_staging_file(ctx, &write_uri).await;
                return Err(format!(
                    "Staged re-encrypted file '{}' failed encryption parity check (expected encrypted_footer={}, encrypted_cols={}; got encrypted_footer={}, encrypted_cols={})",
                    write_uri,
                    src_boundary.encrypted_footer,
                    target_cols.len(),
                    staged_report.encrypted_footer,
                    staged_encrypted_count
                ));
            }
            if is_local_uri_or_path(&write_uri) {
                if let Err(e) = atomic_replace_local_file(&write_uri, &dest_uri) {
                    cleanup_staging_file(ctx, &write_uri).await;
                    return Err(format!("Atomic local replace failed: {:?}", e));
                }
            } else {
                if let Err(e) = copy_or_replace_object(ctx.s3_client, &write_uri, &dest_uri).await {
                    cleanup_staging_file(ctx, &write_uri).await;
                    return Err(format!("Remote replace failed: {:?}", e));
                }
                cleanup_staging_file(ctx, &write_uri).await;
            }
        }

        refresh_sidecar_if_present(
            ctx,
            src_uri,
            &dest_uri,
            &sidecar_entries,
            &mut dest_sidecar_cache,
        )
        .await?;

        let col_vec: Vec<String> = target_cols.iter().cloned().collect();
        ctx.audit_buffer.push(AuditEvent {
            timestamp: Utc::now(),
            user_hash: user_id,
            trust_level: ctx.user_ctx.trust_level,
            file_signature: dest_uri.clone(),
            accessed_columns: Some(col_vec),
            business_purpose: valid_purpose.to_string(),
            action: Action::Write,
        });

        total_rows += file_rows;
        all_encrypted_cols.extend(target_cols);
        output_uris.push(dest_uri);
    }

    Ok(ReencryptSummary {
        files_reencrypted: output_uris.len(),
        total_rows,
        encrypted_columns: all_encrypted_cols.into_iter().collect(),
        output_uris,
    })
}
