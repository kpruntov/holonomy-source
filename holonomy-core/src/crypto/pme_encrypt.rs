// @trace TASK-016
// @trace TASK-040
// @trace TASK-042
use aws_credential_types::Credentials;
use aws_sdk_s3::types::{CompletedMultipartUpload, CompletedPart};
use aws_sdk_s3::{Client as S3Client, primitives::ByteStream};
use parquet::encryption::encrypt::FileEncryptionProperties;

use crate::crypto::pkmt1::{self, KeyMaterialFormat};
use crate::ingestion::s3_client::VendedStorageCredentials;
use crate::manager::crypto_manager::CryptoManager;
use moka::future::Cache;
use rand::Rng;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

// @trace TASK-070
#[derive(Clone)]
pub struct CachedDek {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub wrapped: Vec<u8>,
}

pub struct WriteDekCache {
    pub ttl_secs: u64,
    pub cache: Option<Cache<String, CachedDek>>,
}

impl WriteDekCache {
    pub fn new(ttl_secs: u64) -> Self {
        let cache = if ttl_secs == 0 {
            None
        } else {
            Some(
                Cache::builder()
                    .time_to_live(Duration::from_secs(ttl_secs))
                    .build(),
            )
        };
        Self { ttl_secs, cache }
    }
}

pub enum StreamItem {
    Data(Vec<u8>),
    Success,
}

// @trace TASK-144
pub struct PmeEncryptor {
    pub dataset_name: String,
    pub footer_dek: Zeroizing<Vec<u8>>,
    pub wrapped_footer_dek: Vec<u8>,
    pub column_deks: std::collections::HashMap<String, Zeroizing<Vec<u8>>>,
    pub wrapped_column_deks: std::collections::HashMap<String, Vec<u8>>,
    pub key_material_format: KeyMaterialFormat,
    pub master_key_id: Option<String>,
    pub column_master_key_ids: std::collections::HashMap<String, String>,
    pub max_row_group_row_count: Option<usize>,
    pub pkmt1_utf8_wire_dek: bool,
    pub encrypt_footer: bool,
}

impl PmeEncryptor {
    pub fn new(
        dataset_name: String,
        footer_dek: Zeroizing<Vec<u8>>,
        wrapped_footer_dek: Vec<u8>,
        column_deks: std::collections::HashMap<String, Zeroizing<Vec<u8>>>,
        wrapped_column_deks: std::collections::HashMap<String, Vec<u8>>,
    ) -> Self {
        Self {
            dataset_name,
            footer_dek,
            wrapped_footer_dek,
            column_deks,
            wrapped_column_deks,
            key_material_format: KeyMaterialFormat::Holonomy,
            master_key_id: None,
            column_master_key_ids: std::collections::HashMap::new(),
            max_row_group_row_count: Some(100),
            pkmt1_utf8_wire_dek: false,
            encrypt_footer: false,
        }
    }

    /// Configures whether the Parquet footer itself is encrypted (`PARE`) instead of plaintext (`PAR1`).
    pub fn with_encrypt_footer(mut self, encrypt_footer: bool) -> Self {
        self.encrypt_footer = encrypt_footer;
        self
    }

    /// Sets the footer (and default column) `master_key_id` embedded in Holonomy v2 metadata.
    pub fn with_master_key_id(mut self, master_key_id: Option<String>) -> Self {
        self.master_key_id = master_key_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    /// Sets per-column `master_key_id` overrides for key-alias routing.
    pub fn with_column_master_key_ids(
        mut self,
        column_master_key_ids: std::collections::HashMap<String, String>,
    ) -> Self {
        self.column_master_key_ids = column_master_key_ids;
        self
    }

    /// Configures Apache Parquet standard `PKMT1` key metadata emission for Spark/Trino interop.
    pub fn with_pkmt1_master_key_id(mut self, master_key_id: impl Into<String>) -> Self {
        self.key_material_format = KeyMaterialFormat::Pkmt1;
        self.master_key_id = Some(master_key_id.into());
        self
    }

    /// Preserves already-encoded UTF-8 wire DEK strings (GCP Base64 / Vault `vault:v1:...`) in `PKMT1`.
    pub fn with_pkmt1_utf8_wire_dek(mut self, utf8_wire: bool) -> Self {
        self.pkmt1_utf8_wire_dek = utf8_wire;
        self
    }

    /// Overrides the maximum row count per row group (Iceberg data files typically use 1M rows).
    pub fn with_max_row_group_row_count(mut self, max_rows: Option<usize>) -> Self {
        self.max_row_group_row_count = max_rows;
        self
    }

    fn encode_key_metadata(
        &self,
        wrapped_dek: &[u8],
        column_name: &str,
        is_footer: bool,
    ) -> Vec<u8> {
        let effective_kid = if is_footer {
            self.master_key_id.as_deref()
        } else {
            self.column_master_key_ids
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(column_name))
                .map(|(_, v)| v.as_str())
                .or(self.master_key_id.as_deref())
        };
        match self.key_material_format {
            KeyMaterialFormat::Holonomy => pkmt1::emit_holonomy_key_material_with_key_id(
                wrapped_dek,
                &self.dataset_name,
                column_name,
                effective_kid,
            ),
            KeyMaterialFormat::Pkmt1 => {
                let master_key_id = effective_kid.unwrap_or("default");
                pkmt1::emit_pkmt1_key_material_with_encoding(
                    wrapped_dek,
                    master_key_id,
                    is_footer,
                    self.pkmt1_utf8_wire_dek,
                )
            }
        }
    }

    // @trace TASK-144
    pub fn get_writer_properties_builder(
        &self,
    ) -> parquet::file::properties::WriterPropertiesBuilder {
        let footer_metadata =
            self.encode_key_metadata(&self.wrapped_footer_dek, "__footer__", true);

        // RISK ACCEPTANCE (BR-001 Zero Persistence):
        // The upstream Apache Parquet Rust crate requires a standard `Vec<u8>` for keys.
        // It takes ownership of these vectors and drops them via the global allocator,
        // bypassing the `Zeroizing` pattern. We accept this known limitation.
        // The DEK is briefly exposed in Parquet's memory but remains protected in our DekCache.
        let mut builder = FileEncryptionProperties::builder(self.footer_dek.as_slice().to_vec())
            .with_plaintext_footer(!self.encrypt_footer)
            .with_footer_key_metadata(footer_metadata);

        for (col, dek) in &self.column_deks {
            let wrapped = &self.wrapped_column_deks[col];
            let col_metadata = self.encode_key_metadata(wrapped, col, false);

            builder =
                builder.with_column_key_and_metadata(col, dek.as_slice().to_vec(), col_metadata);
        }
        let file_encryption = builder.build().unwrap();

        parquet::file::properties::WriterProperties::builder()
            .set_writer_version(parquet::file::properties::WriterVersion::PARQUET_2_0)
            .set_max_row_group_row_count(self.max_row_group_row_count)
            .with_file_encryption_properties(file_encryption)
    }

    // @trace TASK-070
    // @trace TASK-144
    pub async fn generate_or_get_dek(
        crypto_manager: &Arc<CryptoManager>,
        dataset_name: &str,
        purpose: &str,
        column_name: &str,
        user_ctx: &str,
    ) -> Result<CachedDek, Box<dyn std::error::Error + Send + Sync>> {
        Self::generate_or_get_dek_for_format(
            crypto_manager,
            dataset_name,
            purpose,
            column_name,
            user_ctx,
            KeyMaterialFormat::Holonomy,
            None,
        )
        .await
    }

    /// Generates or fetches a cached write DEK wrapped for the specified key-material format.
    /// Fails closed when `KeyMaterialFormat::Pkmt1` lacks a non-empty `master_key_id`.
    pub async fn generate_or_get_dek_for_format(
        crypto_manager: &Arc<CryptoManager>,
        dataset_name: &str,
        purpose: &str,
        column_name: &str,
        user_ctx: &str,
        format: KeyMaterialFormat,
        master_key_id: Option<&str>,
    ) -> Result<CachedDek, Box<dyn std::error::Error + Send + Sync>> {
        Self::generate_or_get_dek_for_format_with_target(
            crypto_manager,
            dataset_name,
            purpose,
            column_name,
            user_ctx,
            format,
            master_key_id,
            None,
        )
        .await
    }

    /// Generates or fetches a cached write DEK while passing `target_uri` strictly to guarded mock
    /// KMS adapters (never polluting real KMS AAD payloads).
    #[allow(clippy::too_many_arguments)]
    pub async fn generate_or_get_dek_for_format_with_target(
        crypto_manager: &Arc<CryptoManager>,
        dataset_name: &str,
        purpose: &str,
        column_name: &str,
        user_ctx: &str,
        format: KeyMaterialFormat,
        master_key_id: Option<&str>,
        target_uri: Option<&str>,
    ) -> Result<CachedDek, Box<dyn std::error::Error + Send + Sync>> {
        let normalized_kid = master_key_id.map(str::trim).filter(|s| !s.is_empty());
        if format == KeyMaterialFormat::Pkmt1 && normalized_kid.is_none() {
            return Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "PKMT1 key material requires an explicit non-empty master_key_id",
            )));
        }

        // Validate mock target containment BEFORE cache lookup so per-file URIs never bust table-scoped reuse.
        if crypto_manager.requires_target_uri_guard() {
            crate::local_kms::mock_guard::guard_mock_target(
                target_uri,
                crypto_manager.mock_guard_endpoint(),
                "Write",
            )
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
        }

        let wrap_new = || async {
            let mut raw_key = Zeroizing::new(vec![0u8; 16]);
            rand::rng().fill_bytes(raw_key.as_mut_slice());

            let wrapped = match format {
                KeyMaterialFormat::Pkmt1 => {
                    crypto_manager
                        .wrap_key_for_target(raw_key.as_slice(), None, normalized_kid, target_uri)
                        .await
                }
                KeyMaterialFormat::Holonomy => {
                    let mut aad_context = std::collections::BTreeMap::new();
                    aad_context.insert("tool".to_string(), "holonomy".to_string());
                    aad_context.insert("dataset".to_string(), dataset_name.to_string());
                    aad_context.insert("column".to_string(), column_name.to_string());
                    crypto_manager
                        .wrap_key_for_target(
                            raw_key.as_slice(),
                            Some(&aad_context),
                            normalized_kid,
                            target_uri,
                        )
                        .await
                }
            }
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;

            Ok::<CachedDek, Box<dyn std::error::Error + Send + Sync>>(CachedDek {
                plaintext: raw_key,
                wrapped,
            })
        };

        let Some(ref cache) = crypto_manager.write_dek_cache.cache else {
            crypto_manager.record_write_cache_miss();
            return wrap_new().await;
        };

        let cache_key = {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update([match format {
                KeyMaterialFormat::Holonomy => 0u8,
                KeyMaterialFormat::Pkmt1 => 1u8,
            }]);
            match normalized_kid {
                None => hasher.update([0u8]),
                Some(kid) => {
                    hasher.update([1u8]);
                    hasher.update((kid.len() as u64).to_be_bytes());
                    hasher.update(kid.as_bytes());
                }
            }
            for field in [dataset_name, purpose, column_name, user_ctx] {
                hasher.update((field.len() as u64).to_be_bytes());
                hasher.update(field.as_bytes());
            }
            hex::encode(hasher.finalize())
        };

        let did_init = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let did_init_flag = did_init.clone();
        let cm_for_miss = crypto_manager.clone();
        let dek = cache
            .try_get_with(cache_key, async move {
                did_init_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                cm_for_miss.record_write_cache_miss();
                wrap_new().await
            })
            .await
            .map_err(|e| {
                Box::new(std::io::Error::other(e.to_string()))
                    as Box<dyn std::error::Error + Send + Sync>
            })?;

        if !did_init.load(std::sync::atomic::Ordering::Relaxed) {
            crypto_manager.record_write_cache_hit();
        }

        Ok(dek)
    }
}

// @trace TASK-099
pub struct MultipartUploadGuard {
    client: S3Client,
    bucket: String,
    key: String,
    upload_id: String,
    pub completed: bool,
}

impl Drop for MultipartUploadGuard {
    fn drop(&mut self) {
        if !self.completed {
            let client = self.client.clone();
            let bucket = self.bucket.clone();
            let key = self.key.clone();
            let upload_id = self.upload_id.clone();

            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = client
                        .abort_multipart_upload()
                        .bucket(&bucket)
                        .key(&key)
                        .upload_id(&upload_id)
                        .send()
                        .await;
                });
            }
        }
    }
}

pub struct S3MultipartUploader {
    client: S3Client,
    bucket: String,
    chunk_size: usize,
}

#[allow(clippy::double_must_use)]
#[async_trait::async_trait]
pub trait StorageUploader: Send + Sync {
    async fn upload_stream(
        &self,
        key: &str,
        mut rx: tokio::sync::mpsc::Receiver<StreamItem>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;
}

impl S3MultipartUploader {
    pub async fn new(
        bucket: String,
        endpoint_url: Option<String>,
        region_name: Option<String>,
        chunk_size: Option<usize>,
        credentials: Option<(String, String)>,
    ) -> Self {
        let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest());
        if let Some(reg) = region_name {
            loader = loader.region(aws_config::Region::new(reg));
        }
        let sdk_config = loader.load().await;

        let mut builder = aws_sdk_s3::config::Builder::from(&sdk_config);

        if let Some(url) = endpoint_url {
            builder = builder.endpoint_url(url).force_path_style(true);
        }

        if let Some((access_key, secret_key)) = credentials {
            builder = builder.credentials_provider(Credentials::new(
                access_key, secret_key, None, None, "injected",
            ));
        }

        let client = S3Client::from_conf(builder.build());
        let chunk_size = chunk_size.unwrap_or(5 * 1024 * 1024); // Default 5MB
        Self {
            client,
            bucket: crate::config::resolver::normalize_bucket_name(&bucket),
            chunk_size,
        }
    }

    /// Constructs an uploader reusing an existing configured `S3Client`.
    pub fn from_client(client: S3Client, bucket: String, chunk_size: Option<usize>) -> Self {
        Self {
            client,
            bucket: crate::config::resolver::normalize_bucket_name(&bucket),
            chunk_size: chunk_size.unwrap_or(5 * 1024 * 1024),
        }
    }

    /// Constructs an uploader pinned strictly to catalog-vended credentials without reading ambient env creds.
    pub fn new_with_vended_credentials(
        bucket: String,
        vended: &VendedStorageCredentials,
        chunk_size: Option<usize>,
    ) -> Self {
        let region_name = vended
            .region
            .clone()
            .filter(|r| !r.trim().is_empty())
            .unwrap_or_else(|| "us-east-1".to_string());
        let creds = Credentials::new(
            vended.access_key_id.clone(),
            vended.secret_access_key.clone(),
            vended.session_token.clone(),
            None,
            "vended",
        );

        let mut builder = aws_sdk_s3::config::Builder::new()
            .behavior_version(aws_config::BehaviorVersion::latest())
            .region(aws_sdk_s3::config::Region::new(region_name))
            .credentials_provider(creds);

        if let Some(url) = &vended.endpoint
            && !url.trim().is_empty()
        {
            builder = builder.endpoint_url(url.clone()).force_path_style(true);
        }

        let client = S3Client::from_conf(builder.build());
        let chunk_size = chunk_size.unwrap_or(5 * 1024 * 1024);
        Self {
            client,
            bucket: crate::config::resolver::normalize_bucket_name(&bucket),
            chunk_size,
        }
    }

    // @trace TASK-098
    // @trace TASK-099
    pub async fn upload_file(
        &self,
        key: &str,
        data: Vec<u8>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Step 1: Create multipart upload
        let create_res = self
            .client
            .create_multipart_upload()
            .bucket(&self.bucket)
            .key(key)
            .checksum_algorithm(aws_sdk_s3::types::ChecksumAlgorithm::Crc32)
            .send()
            .await?;

        let upload_id = create_res
            .upload_id()
            .ok_or("Missing upload_id")?
            .to_string();

        let mut guard = MultipartUploadGuard {
            client: self.client.clone(),
            bucket: self.bucket.clone(),
            key: key.to_string(),
            upload_id: upload_id.clone(),
            completed: false,
        };

        // Step 2: Upload parts concurrently with bounds
        let mut join_set = tokio::task::JoinSet::new();
        let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(8));

        for (i, chunk) in data.chunks(self.chunk_size).enumerate() {
            let permit = semaphore.clone().acquire_owned().await.unwrap();
            let part_number = (i + 1) as i32;
            let stream = ByteStream::from(chunk.to_vec());
            let client = self.client.clone();
            let bucket = self.bucket.clone();
            let key = key.to_string();
            let uid = upload_id.clone();

            join_set.spawn(async move {
                let res = client
                    .upload_part()
                    .bucket(&bucket)
                    .key(&key)
                    .upload_id(&uid)
                    .part_number(part_number)
                    .body(stream)
                    .send()
                    .await;
                drop(permit);
                (part_number, res)
            });
        }

        let mut completed_parts_with_index = Vec::new();
        while let Some(result) = join_set.join_next().await {
            let (part_num, s3_res) = result?;
            let upload_part_res = s3_res?;

            let mut part_builder = CompletedPart::builder()
                .e_tag(upload_part_res.e_tag().unwrap_or_default())
                .part_number(part_num);

            if let Some(crc32) = upload_part_res.checksum_crc32() {
                part_builder = part_builder.checksum_crc32(crc32);
            }

            completed_parts_with_index.push((part_num, part_builder.build()));
        }

        completed_parts_with_index.sort_by_key(|(num, _)| *num);
        let completed_parts: Vec<_> = completed_parts_with_index
            .into_iter()
            .map(|(_, p)| p)
            .collect();

        // Step 3: Complete multipart upload
        let completed_upload = CompletedMultipartUpload::builder()
            .set_parts(Some(completed_parts))
            .build();

        self.client
            .complete_multipart_upload()
            .bucket(&self.bucket)
            .key(key)
            .upload_id(&upload_id)
            .multipart_upload(completed_upload)
            .send()
            .await?;

        guard.completed = true;
        Ok(())
    }
}

pub(crate) fn normalize_s3_object_key(raw_key: &str) -> &str {
    let trimmed = raw_key.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        let off = if lower.starts_with("https://") { 8 } else { 7 };
        let rest = &trimmed[off..];
        if let Some((_, after_host)) = rest.split_once('/')
            && let Some((_, obj_key)) = after_host.split_once('/')
            && !obj_key.is_empty()
        {
            return obj_key;
        }
    } else if lower.starts_with("s3://")
        || lower.starts_with("s3a://")
        || lower.starts_with("r2://")
    {
        let off = if lower.starts_with("s3a://") { 6 } else { 5 };
        let rest = &trimmed[off..];
        if let Some((_, obj_key)) = rest.split_once('/')
            && !obj_key.is_empty()
        {
            return obj_key;
        }
    }
    trimmed
}

#[async_trait::async_trait]
impl StorageUploader for S3MultipartUploader {
    // @trace TASK-098
    // @trace TASK-099
    async fn upload_stream(
        &self,
        key: &str,
        mut rx: tokio::sync::mpsc::Receiver<StreamItem>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let key = normalize_s3_object_key(key);
        let create_res = self
            .client
            .create_multipart_upload()
            .bucket(&self.bucket)
            .key(key)
            .checksum_algorithm(aws_sdk_s3::types::ChecksumAlgorithm::Crc32)
            .send()
            .await?;

        let upload_id = create_res
            .upload_id()
            .ok_or("Missing upload_id")?
            .to_string();

        let mut guard = MultipartUploadGuard {
            client: self.client.clone(),
            bucket: self.bucket.clone(),
            key: key.to_string(),
            upload_id: upload_id.clone(),
            completed: false,
        };

        let mut join_set = tokio::task::JoinSet::new();
        let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
        let mut part_number = 1;
        let mut success_signal_received = false;
        let mut upload_error: Option<Box<dyn std::error::Error + Send + Sync>> = None;
        let mut completed_parts_with_index = Vec::new();

        let mut permit_opt: Option<tokio::sync::OwnedSemaphorePermit> = None;

        loop {
            tokio::select! {
                permit_res = semaphore.clone().acquire_owned(), if permit_opt.is_none() => {
                    permit_opt = Some(permit_res.unwrap());
                }
                item = rx.recv(), if permit_opt.is_some() => {
                    match item {
                        Some(StreamItem::Data(chunk)) => {
                            let permit = permit_opt.take().unwrap();
                            let stream = ByteStream::from(chunk);
                            let client = self.client.clone();
                            let bucket = self.bucket.clone();
                            let key_str = key.to_string();
                            let uid = upload_id.clone();

                            join_set.spawn(async move {
                                let res = client
                                    .upload_part()
                                    .bucket(&bucket)
                                    .key(&key_str)
                                    .upload_id(&uid)
                                    .part_number(part_number)
                                    .body(stream)
                                    .send()
                                    .await;
                                drop(permit);
                                (part_number, res)
                            });

                            part_number += 1;
                        }
                        Some(StreamItem::Success) => {
                            success_signal_received = true;
                            break;
                        }
                        None => {
                            break;
                        }
                    }
                }
                Some(result) = join_set.join_next(), if !join_set.is_empty() => {
                    match result {
                        Ok((part_num, Ok(upload_part_res))) => {
                            let mut part_builder = CompletedPart::builder()
                                .e_tag(upload_part_res.e_tag().unwrap_or_default())
                                .part_number(part_num);

                            if let Some(crc32) = upload_part_res.checksum_crc32() {
                                part_builder = part_builder.checksum_crc32(crc32);
                            }
                            completed_parts_with_index.push((part_num, part_builder.build()));
                        }
                        Ok((_, Err(e))) => {
                            upload_error = Some(Box::new(e) as Box<dyn std::error::Error + Send + Sync>);
                            break;
                        }
                        Err(e) => {
                            upload_error = Some(Box::new(std::io::Error::other(format!("Task panicked: {}", e))) as Box<dyn std::error::Error + Send + Sync>);
                            break;
                        }
                    }
                }
            }
        }

        if upload_error.is_none() {
            while let Some(result) = join_set.join_next().await {
                match result {
                    Ok((part_num, Ok(upload_part_res))) => {
                        let mut part_builder = CompletedPart::builder()
                            .e_tag(upload_part_res.e_tag().unwrap_or_default())
                            .part_number(part_num);

                        if let Some(crc32) = upload_part_res.checksum_crc32() {
                            part_builder = part_builder.checksum_crc32(crc32);
                        }
                        completed_parts_with_index.push((part_num, part_builder.build()));
                    }
                    Ok((_, Err(e))) => {
                        upload_error =
                            Some(Box::new(e) as Box<dyn std::error::Error + Send + Sync>);
                        break;
                    }
                    Err(e) => {
                        upload_error = Some(Box::new(std::io::Error::other(format!(
                            "Task panicked: {}",
                            e
                        )))
                            as Box<dyn std::error::Error + Send + Sync>);
                        break;
                    }
                }
            }
        }

        if !success_signal_received || upload_error.is_some() {
            // Prevent redundant second abort attempt inside `MultipartUploadGuard::drop`.
            guard.completed = true;
            if let Err(abort_err) = self
                .client
                .abort_multipart_upload()
                .bucket(&self.bucket)
                .key(key)
                .upload_id(&upload_id)
                .send()
                .await
            {
                eprintln!(
                    "WARNING: Explicit abort_multipart_upload failed for '{}': {:?}",
                    key, abort_err
                );
            }
            if let Some(err) = upload_error {
                return Err(err);
            } else {
                return Err("Upload aborted due to missing success signal from stream".into());
            }
        }

        completed_parts_with_index.sort_by_key(|(num, _)| *num);
        let completed_parts: Vec<_> = completed_parts_with_index
            .into_iter()
            .map(|(_, p)| p)
            .collect();

        let completed_upload = CompletedMultipartUpload::builder()
            .set_parts(Some(completed_parts))
            .build();

        self.client
            .complete_multipart_upload()
            .bucket(&self.bucket)
            .key(key)
            .upload_id(&upload_id)
            .multipart_upload(completed_upload)
            .send()
            .await?;

        guard.completed = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_s3_object_key;

    #[test]
    fn test_normalize_s3_object_key() {
        assert_eq!(
            normalize_s3_object_key("s3://bucket/dir/file.parquet"),
            "dir/file.parquet"
        );
        assert_eq!(
            normalize_s3_object_key("r2://bucket/users.parquet"),
            "users.parquet"
        );
        assert_eq!(
            normalize_s3_object_key("https://account.r2.cloudflarestorage.com/bucket/a/b.parquet"),
            "a/b.parquet"
        );
        assert_eq!(
            normalize_s3_object_key("dir/file.parquet"),
            "dir/file.parquet"
        );
    }
}
