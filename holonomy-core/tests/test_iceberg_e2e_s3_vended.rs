use arrow::array::{Array, Int64Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::{RecordBatch, RecordBatchIterator, RecordBatchReader};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use holonomy_core::audit::ring_buffer::AuditRingBuffer;
use holonomy_core::auth::jwt_validator::UserContext;
use holonomy_core::crypto::dek_cache::DekCache;
use holonomy_core::crypto::pkmt1::KeyMaterialFormat;
use holonomy_core::crypto::pme_encrypt::{PmeEncryptor, StorageUploader, StreamItem};
use holonomy_core::ingestion::s3_client::{
    DisabledIngestionProvider, Predicate, PredicateValue, VendedStorageCredentials,
};
use holonomy_core::manager::crypto_manager::{CryptoError, CryptoManager, KmsProvider};
use holonomy_core::manager::governance_manager::{GovernanceManager, SchemaRegistryProvider};
use holonomy_core::manager::policy_manager::{PolicyError, PolicyManager, PolicyProvider};
use holonomy_core::manager::scan_orchestrator::ScanOrchestrator;
use holonomy_core::manager::write_orchestrator::WriteOrchestrator;
use holonomy_core::policy::manifest::{PolicyEnvelope, PolicyLevel};
use holonomy_core::table::field_mapping::PARQUET_FIELD_ID_META_KEY;
use holonomy_core::table::puffin_dv::{encode_deletion_vector_blob, encode_puffin_file_with_dv};
use holonomy_core::table::scan_task::{
    DeleteFileKind, IcebergDeleteFile, IcebergScanPlan, IcebergScanTask, IcebergTableWriteRequest,
};
use parquet::arrow::ArrowWriter;
use parquet::file::properties::WriterVersion;
use roaring::RoaringTreemap;
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

static UPLOAD_SEQ: AtomicU64 = AtomicU64::new(1);

type MultipartUploads = Arc<Mutex<HashMap<String, BTreeMap<u32, Vec<u8>>>>>;

#[derive(Debug, Clone)]
struct RecordedHttpRequest {
    method: String,
    target: String,
    authorization: Option<String>,
    security_token: Option<String>,
}

struct MockS3Server {
    endpoint: String,
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    requests: Arc<Mutex<Vec<RecordedHttpRequest>>>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for MockS3Server {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl MockS3Server {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let endpoint = format!("http://127.0.0.1:{}", addr.port());
        let objects: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let uploads: MultipartUploads = Arc::new(Mutex::new(HashMap::new()));
        let requests: Arc<Mutex<Vec<RecordedHttpRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let obj_clone = objects.clone();
        let upl_clone = uploads.clone();
        let req_clone = requests.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept_res = listener.accept() => {
                        let Ok((stream, _)) = accept_res else { break; };
                        let objs = obj_clone.clone();
                        let upls = upl_clone.clone();
                        let reqs = req_clone.clone();
                        tokio::spawn(async move {
                            let _ = handle_s3_conn(stream, objs, upls, reqs).await;
                        });
                    }
                }
            }
        });

        Self {
            endpoint,
            objects,
            requests,
            shutdown_tx: Some(shutdown_tx),
        }
    }

    fn insert_object(&self, bucket: &str, key: &str, data: Vec<u8>) {
        self.objects
            .lock()
            .unwrap()
            .insert(format!("{}/{}", bucket, key), data);
    }

    fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn decode_aws_chunked_if_needed(raw: Vec<u8>, is_aws_streaming: bool) -> Vec<u8> {
    if !is_aws_streaming {
        return raw;
    }
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let header_line = String::from_utf8_lossy(&raw[pos..pos + rel_crlf]);
        let size_hex = header_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > raw.len() {
            break;
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
    out
}

async fn handle_s3_conn(
    stream: tokio::net::TcpStream,
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    uploads: MultipartUploads,
    requests: Arc<Mutex<Vec<RecordedHttpRequest>>>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    loop {
        let mut request_line = String::new();
        let n = reader.read_line(&mut request_line).await?;
        if n == 0 {
            return Ok(());
        }
        let parts: Vec<&str> = request_line.split_whitespace().collect();
        if parts.len() < 2 {
            return Ok(());
        }
        let method = parts[0].to_string();
        let target = parts[1].to_string();

        let mut headers = HashMap::new();
        loop {
            let mut line = String::new();
            let hn = reader.read_line(&mut line).await?;
            if hn == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.trim_end_matches(&['\r', '\n'][..]).split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let is_http_chunked = headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let is_aws_streaming = headers
            .get("x-amz-content-sha256")
            .is_some_and(|v| v.starts_with("STREAMING-"));

        let raw_body = if is_http_chunked {
            let mut body = Vec::new();
            loop {
                let mut size_line = String::new();
                reader.read_line(&mut size_line).await?;
                let hex_str = size_line.trim().split(';').next().unwrap_or("0");
                let chunk_sz = usize::from_str_radix(hex_str, 16).unwrap_or(0);
                if chunk_sz == 0 {
                    let mut trail = String::new();
                    let _ = reader.read_line(&mut trail).await?;
                    break;
                }
                let mut chunk = vec![0u8; chunk_sz];
                reader.read_exact(&mut chunk).await?;
                body.extend_from_slice(&chunk);
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).await?;
            }
            body
        } else if let Some(cl) = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
        {
            let mut body = vec![0u8; cl];
            reader.read_exact(&mut body).await?;
            body
        } else {
            Vec::new()
        };

        let body = decode_aws_chunked_if_needed(raw_body, is_aws_streaming);

        requests.lock().unwrap().push(RecordedHttpRequest {
            method: method.clone(),
            target: target.clone(),
            authorization: headers.get("authorization").cloned(),
            security_token: headers.get("x-amz-security-token").cloned(),
        });

        let (path_raw, query_raw) = target.split_once('?').unwrap_or((&target, ""));
        let object_path = path_raw.trim_start_matches('/').to_string();
        let query_params: HashMap<String, String> = query_raw
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (k.to_string(), v.to_string())
            })
            .collect();

        let (status, resp_headers, resp_body): (&str, Vec<(&str, String)>, Vec<u8>) = match method
            .as_str()
        {
            "POST" if query_params.contains_key("uploads") => {
                let seq = UPLOAD_SEQ.fetch_add(1, Ordering::Relaxed);
                let upload_id = format!("upload-e2e-{}", seq);
                let (bucket, obj_key) = object_path.split_once('/').unwrap_or((&object_path, ""));
                uploads
                    .lock()
                    .unwrap()
                    .insert(upload_id.clone(), BTreeMap::new());
                let xml = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                    <InitiateMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                    <Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId>\
                    </InitiateMultipartUploadResult>",
                    bucket, obj_key, upload_id
                );
                (
                    "200 OK",
                    vec![("Content-Type", "application/xml".into())],
                    xml.as_bytes().to_vec(),
                )
            }
            "PUT"
                if query_params.contains_key("partNumber")
                    && query_params.contains_key("uploadId") =>
            {
                let upload_id = &query_params["uploadId"];
                let part_num: u32 = query_params["partNumber"].parse().unwrap_or(1);
                uploads
                    .lock()
                    .unwrap()
                    .entry(upload_id.clone())
                    .or_default()
                    .insert(part_num, body);
                (
                    "200 OK",
                    vec![("ETag", format!("\"part-{}\"", part_num))],
                    Vec::new(),
                )
            }
            "POST" if query_params.contains_key("uploadId") => {
                let upload_id = &query_params["uploadId"];
                let parts_map = uploads
                    .lock()
                    .unwrap()
                    .remove(upload_id)
                    .unwrap_or_default();
                let mut combined = Vec::new();
                for (_part_num, part_bytes) in parts_map {
                    combined.extend_from_slice(&part_bytes);
                }
                objects
                    .lock()
                    .unwrap()
                    .insert(object_path.clone(), combined);
                let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                    <CompleteMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"/>";
                (
                    "200 OK",
                    vec![("Content-Type", "application/xml".into())],
                    xml.as_bytes().to_vec(),
                )
            }
            "DELETE" if query_params.contains_key("uploadId") => {
                uploads.lock().unwrap().remove(&query_params["uploadId"]);
                ("204 No Content", vec![], Vec::new())
            }
            "HEAD" => {
                let maybe = objects.lock().unwrap().get(&object_path).map(|d| d.len());
                match maybe {
                    Some(len) => (
                        "200 OK",
                        vec![("Content-Length", len.to_string())],
                        Vec::new(),
                    ),
                    None => ("404 Not Found", vec![], Vec::new()),
                }
            }
            "GET" => {
                let maybe = objects.lock().unwrap().get(&object_path).cloned();
                match maybe {
                    Some(data) => {
                        if let Some(range_hdr) = headers.get("range")
                            && let Some(spec) = range_hdr.strip_prefix("bytes=")
                            && let Some((s_str, e_str)) = spec.split_once('-')
                        {
                            let (start, end) = if s_str.is_empty() {
                                let suffix: usize = e_str.parse().unwrap_or(0);
                                (
                                    data.len().saturating_sub(suffix),
                                    data.len().saturating_sub(1),
                                )
                            } else {
                                let s: usize = s_str.parse().unwrap_or(0);
                                let e: usize = e_str
                                    .parse::<usize>()
                                    .unwrap_or(data.len().saturating_sub(1))
                                    .min(data.len().saturating_sub(1));
                                (s, e)
                            };
                            let slice = if start <= end && start < data.len() {
                                data[start..=end].to_vec()
                            } else {
                                Vec::new()
                            };
                            (
                                "206 Partial Content",
                                vec![(
                                    "Content-Range",
                                    format!("bytes {}-{}/{}", start, end, data.len()),
                                )],
                                slice,
                            )
                        } else {
                            ("200 OK", vec![], data)
                        }
                    }
                    None => ("404 Not Found", vec![], Vec::new()),
                }
            }
            _ => ("400 Bad Request", vec![], Vec::new()),
        };

        let explicit_cl = resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
            .map(|(_, v)| v.clone());
        let mut head = format!(
            "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
            status,
            explicit_cl.unwrap_or_else(|| resp_body.len().to_string())
        );
        for (k, v) in resp_headers {
            if !k.eq_ignore_ascii_case("Content-Length") {
                head.push_str(&format!("{}: {}\r\n", k, v));
            }
        }
        head.push_str("\r\n");

        let stream_mut = reader.get_mut();
        stream_mut.write_all(head.as_bytes()).await?;
        if !resp_body.is_empty() {
            stream_mut.write_all(&resp_body).await?;
        }
        stream_mut.flush().await?;
    }
}

struct FailClosedUploader;

#[async_trait]
impl StorageUploader for FailClosedUploader {
    async fn upload_stream(
        &self,
        _key: &str,
        _rx: tokio::sync::mpsc::Receiver<StreamItem>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Err("FailClosedUploader must never be called when vended credentials are supplied".into())
    }
}

struct StrictPkmt1Kms {
    expected_key_id: String,
    denied_key_id: String,
}

#[async_trait]
impl KmsProvider for StrictPkmt1Kms {
    async fn decrypt_dek(
        &self,
        wrapped_dek_ciphertext: &[u8],
        context: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        self.decrypt_dek_with_key_id(wrapped_dek_ciphertext, context, None)
            .await
    }

    async fn wrap_key(
        &self,
        key: &[u8],
        context: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        self.wrap_key_with_key_id(key, context, None).await
    }

    async fn decrypt_dek_with_key_id(
        &self,
        wrapped_dek_ciphertext: &[u8],
        context: Option<&BTreeMap<String, String>>,
        master_key_id: Option<&str>,
    ) -> Result<Vec<u8>, CryptoError> {
        if context.is_some() {
            return Err(CryptoError::KmsFailed(
                "PKMT1 must not pass Holonomy AAD context".to_string(),
            ));
        }
        if master_key_id == Some(self.denied_key_id.as_str()) {
            return Err(CryptoError::DecryptionFailed);
        }
        if master_key_id != Some(self.expected_key_id.as_str()) {
            return Err(CryptoError::KmsFailed(format!(
                "masterKeyID mismatch: expected {:?}, got {:?}",
                self.expected_key_id, master_key_id
            )));
        }
        wrapped_dek_ciphertext
            .strip_prefix(b"wrapped:")
            .map(|s| s.to_vec())
            .ok_or(CryptoError::DecryptionFailed)
    }

    async fn wrap_key_with_key_id(
        &self,
        key: &[u8],
        context: Option<&BTreeMap<String, String>>,
        master_key_id: Option<&str>,
    ) -> Result<Vec<u8>, CryptoError> {
        if context.is_some() {
            return Err(CryptoError::KmsFailed(
                "PKMT1 wrap must not receive Holonomy AAD context".to_string(),
            ));
        }
        if master_key_id != Some(self.expected_key_id.as_str()) {
            return Err(CryptoError::KmsFailed(format!(
                "wrap masterKeyID mismatch: expected {:?}, got {:?}",
                self.expected_key_id, master_key_id
            )));
        }
        let mut out = b"wrapped:".to_vec();
        out.extend_from_slice(key);
        Ok(out)
    }
}

struct StaticPolicyProvider(HashMap<String, Vec<(PolicyLevel, String)>>);

impl PolicyProvider for StaticPolicyProvider {
    fn discover_policies(&self, target: &str) -> Result<Vec<(PolicyLevel, String)>, PolicyError> {
        self.0
            .get(target)
            .cloned()
            .ok_or_else(|| PolicyError::DiscoveryFailed(target.to_string()))
    }
}

struct StaticContractProvider(HashMap<String, String>);

impl SchemaRegistryProvider for StaticContractProvider {
    fn resolve_contract(&self, target: &str) -> Option<String> {
        self.0.get(target).cloned()
    }
}

fn field_with_id(name: &str, dt: DataType, nullable: bool, field_id: i32) -> Field {
    let mut meta = HashMap::new();
    meta.insert(PARQUET_FIELD_ID_META_KEY.to_string(), field_id.to_string());
    Field::new(name, dt, nullable).with_metadata(meta)
}

#[tokio::test(flavor = "multi_thread")]
async fn test_iceberg_s3_vended_e2e_write_and_mor_scan() {
    let server = MockS3Server::start().await;
    let vended = VendedStorageCredentials {
        access_key_id: "ASIAVENDEDE2E".to_string(),
        secret_access_key: "vended-e2e-secret".to_string(),
        session_token: Some("sts-token-e2e-wave4".to_string()),
        endpoint: Some(server.endpoint.clone()),
        region: Some("us-east-1".to_string()),
    };

    let table_location = "s3://iceberg-e2e/analytics/customers";
    let data_uri = "s3://iceberg-e2e/analytics/customers/data/00000.parquet";

    let contract_json = json!({
        "name": "analytics.customers",
        "version": "1.0",
        "columns": [
            {"name": "id", "type": "int64", "required": true},
            {"name": "cust_email", "type": "string", "required": true, "tags": ["pii"]},
            {"name": "email", "type": "string", "required": false, "tags": ["pii"]},
            {"name": "tier", "type": "string", "required": false}
        ]
    })
    .to_string();

    let signing_key = SigningKey::from_bytes(&rand::random());
    let pub_key_bytes = signing_key.verifying_key().to_bytes();
    let policy_manifest = json!({
        "version": "1.0",
        "principals": {
            "analyst": {"tag_masks": {"pii": "REDACT"}},
            "admin": {"tag_masks": {"pii": "PLAINTEXT"}}
        },
        "encryption": {"required_tags": ["pii"]}
    })
    .to_string();
    let sig = signing_key.sign(policy_manifest.as_bytes());
    let envelope = serde_json::to_string(&PolicyEnvelope {
        signature: hex::encode(sig.to_bytes()),
        payload: policy_manifest,
    })
    .unwrap();

    let mut policies = HashMap::new();
    policies.insert(
        format!("{}/__table__", table_location),
        vec![(PolicyLevel::Local, envelope.clone())],
    );
    policies.insert(
        "analytics.customers/__table__".to_string(),
        vec![(PolicyLevel::Local, envelope)],
    );
    let mut contracts = HashMap::new();
    contracts.insert(table_location.to_string(), contract_json);

    let audit_buffer = Arc::new(AuditRingBuffer::new(128));
    let crypto_manager = Arc::new(CryptoManager::new(
        Arc::new(DekCache::default()),
        Arc::new(StrictPkmt1Kms {
            expected_key_id: "arn:aws:kms:us-east-1:123456789012:key/e2e-key".to_string(),
            denied_key_id: "arn:aws:kms:us-east-1:123456789012:key/eq-denied-key".to_string(),
        }),
    ));
    let policy_manager = Arc::new(PolicyManager::with_public_key(
        Arc::new(StaticPolicyProvider(policies)),
        pub_key_bytes,
    ));
    let gov_manager = Arc::new(GovernanceManager::new(Arc::new(StaticContractProvider(
        contracts,
    ))));

    // 1. Stream multi-batch write using PKMT1 + VendedStorageCredentials (fallback uploader fails closed!)
    let v1_schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("cust_email", DataType::Utf8, false),
    ]));
    let batch1 = RecordBatch::try_new(
        v1_schema.clone(),
        vec![
            Arc::new(Int64Array::from(vec![1, 2, 3])),
            Arc::new(StringArray::from(vec![
                "alice@e2e.com",
                "bob@e2e.com",
                "carol@e2e.com",
            ])),
        ],
    )
    .unwrap();
    let batch2 = RecordBatch::try_new(
        v1_schema.clone(),
        vec![
            Arc::new(Int64Array::from(vec![4, 5])),
            Arc::new(StringArray::from(vec!["dave@e2e.com", "eve@e2e.com"])),
        ],
    )
    .unwrap();

    let mut field_id_map = HashMap::new();
    field_id_map.insert("id".to_string(), 1);
    field_id_map.insert("cust_email".to_string(), 2);

    let write_orchestrator = WriteOrchestrator::new(
        audit_buffer.clone(),
        crypto_manager.clone(),
        Arc::new(FailClosedUploader),
        gov_manager.clone(),
        policy_manager.clone(),
    );
    let write_req = IcebergTableWriteRequest {
        table_identifier: "analytics.customers".to_string(),
        table_location: table_location.to_string(),
        target_file_uri: data_uri.to_string(),
        field_id_map,
        key_material_format: KeyMaterialFormat::Pkmt1,
        master_key_id: Some("arn:aws:kms:us-east-1:123456789012:key/e2e-key".to_string()),
        vended_credentials: Some(vended.clone()),
    };
    let reader: Box<dyn RecordBatchReader + Send> = Box::new(RecordBatchIterator::new(
        vec![Ok(batch1), Ok(batch2)],
        v1_schema,
    ));

    let writer_ctx = holonomy_core::auth::jwt_validator::UserContext {
        sub: Some("etl_writer".to_string()),
        trust_level: holonomy_core::auth::jwt_validator::IdentityTrustLevel::VerifiedIdp,
        ..Default::default()
    };
    let written = write_orchestrator
        .write_table_data_file_stream(reader, &write_req, Some("etl"), &writer_ctx, None)
        .await
        .expect("Vended S3 streaming PKMT1 write must succeed");
    assert_eq!(written.record_count, 5);
    assert_eq!(written.encrypted_columns, vec!["cust_email".to_string()]);

    // 2. Upload 3 MoR delete artifacts (Positional, Puffin DV, Encrypted Equality) into MockS3
    // 2a: Positional delete (drops row 0 -> id=1)
    let pos_schema = Arc::new(Schema::new(vec![
        field_with_id("file_path", DataType::Utf8, false, 2147483546),
        field_with_id("pos", DataType::Int64, false, 2147483545),
    ]));
    let pos_batch = RecordBatch::try_new(
        pos_schema.clone(),
        vec![
            Arc::new(StringArray::from(vec![data_uri])),
            Arc::new(Int64Array::from(vec![0])),
        ],
    )
    .unwrap();
    let mut pos_buf = Vec::new();
    {
        let mut pw = ArrowWriter::try_new(&mut pos_buf, pos_schema, None).unwrap();
        pw.write(&pos_batch).unwrap();
        pw.close().unwrap();
    }
    server.insert_object(
        "iceberg-e2e",
        "analytics/customers/del/pos.parquet",
        pos_buf,
    );

    // 2b: Puffin v3 deletion vector (drops row 1 -> id=2) with byte-range slice coords
    let mut dv_bitmap = RoaringTreemap::new();
    dv_bitmap.insert(1);
    let dv_blob_len = encode_deletion_vector_blob(&dv_bitmap).unwrap().len() as u64;
    let puffin_bytes = encode_puffin_file_with_dv(data_uri, &dv_bitmap).unwrap();
    server.insert_object(
        "iceberg-e2e",
        "analytics/customers/del/dv.puffin",
        puffin_bytes,
    );

    // 2c: Encrypted equality delete on field_id=2 ("carol@e2e.com", drops row 2 -> id=3)
    // Plus a second equality delete wrapped with a denied key for UnreadableEncryptedDeleteColumn E2E
    let eq_schema = Arc::new(Schema::new(vec![field_with_id(
        "email",
        DataType::Utf8,
        false,
        2,
    )]));
    let eq_batch = RecordBatch::try_new(
        eq_schema.clone(),
        vec![Arc::new(StringArray::from(vec!["carol@e2e.com"]))],
    )
    .unwrap();
    let dek = vec![0x42u8; 16];
    let mut wrapped = b"wrapped:".to_vec();
    wrapped.extend_from_slice(&dek);
    let mut col_deks = HashMap::new();
    col_deks.insert("email".to_string(), Zeroizing::new(dek.clone()));
    let mut wrapped_cols = HashMap::new();
    wrapped_cols.insert("email".to_string(), wrapped.clone());

    let eq_props = PmeEncryptor::new(
        "analytics.customers".to_string(),
        Zeroizing::new(dek.clone()),
        wrapped.clone(),
        col_deks.clone(),
        wrapped_cols.clone(),
    )
    .with_pkmt1_master_key_id("arn:aws:kms:us-east-1:123456789012:key/e2e-key")
    .get_writer_properties_builder()
    .set_writer_version(WriterVersion::PARQUET_2_0)
    .build();
    let mut eq_buf = Vec::new();
    {
        let mut ew = ArrowWriter::try_new(&mut eq_buf, eq_schema.clone(), Some(eq_props)).unwrap();
        ew.write(&eq_batch).unwrap();
        ew.close().unwrap();
    }
    server.insert_object("iceberg-e2e", "analytics/customers/del/eq.parquet", eq_buf);

    let eq_denied_props = PmeEncryptor::new(
        "analytics.customers".to_string(),
        Zeroizing::new(dek),
        wrapped,
        col_deks,
        wrapped_cols,
    )
    .with_pkmt1_master_key_id("arn:aws:kms:us-east-1:123456789012:key/eq-denied-key")
    .get_writer_properties_builder()
    .set_writer_version(WriterVersion::PARQUET_2_0)
    .build();
    let mut eq_denied_buf = Vec::new();
    {
        let mut ewd =
            ArrowWriter::try_new(&mut eq_denied_buf, eq_schema, Some(eq_denied_props)).unwrap();
        ewd.write(&eq_batch).unwrap();
        ewd.close().unwrap();
    }
    server.insert_object(
        "iceberg-e2e",
        "analytics/customers/del/eq-denied.parquet",
        eq_denied_buf,
    );

    // 3. Evolved table schema (renamed cust_email -> email keeping field_id=2, added optional tier=3)
    let table_schema = Arc::new(Schema::new(vec![
        field_with_id("id", DataType::Int64, false, 1),
        field_with_id("email", DataType::Utf8, false, 2),
        field_with_id("tier", DataType::Utf8, true, 3),
    ]));

    let scan_orchestrator = ScanOrchestrator::new(
        audit_buffer,
        Arc::new(DisabledIngestionProvider),
        crypto_manager,
        policy_manager,
        gov_manager,
    );

    let make_plan = |preds: Vec<Predicate>| IcebergScanPlan {
        table_identifier: "analytics.customers".to_string(),
        table_location: table_location.to_string(),
        table_schema: table_schema.clone(),
        tasks: vec![IcebergScanTask {
            data_file_path: data_uri.to_string(),
            file_size_in_bytes: Some(written.file_size_in_bytes),
            delete_files: vec![
                IcebergDeleteFile {
                    path: "s3://iceberg-e2e/analytics/customers/del/pos.parquet".to_string(),
                    kind: DeleteFileKind::Positional,
                    equality_field_ids: vec![],
                    content_offset: None,
                    content_size_in_bytes: None,
                    referenced_data_file: Some(data_uri.to_string()),
                },
                IcebergDeleteFile {
                    path: "s3://iceberg-e2e/analytics/customers/del/dv.puffin".to_string(),
                    kind: DeleteFileKind::DeletionVector,
                    equality_field_ids: vec![],
                    content_offset: Some(4),
                    content_size_in_bytes: Some(dv_blob_len),
                    referenced_data_file: Some(data_uri.to_string()),
                },
                IcebergDeleteFile {
                    path: "s3://iceberg-e2e/analytics/customers/del/eq.parquet".to_string(),
                    kind: DeleteFileKind::Equality,
                    equality_field_ids: vec![2],
                    content_offset: None,
                    content_size_in_bytes: None,
                    referenced_data_file: None,
                },
            ],
            residual_filter: None,
            residual_predicates: vec![],
        }],
        vended_credentials: Some(vended.clone()),
        projected_columns: None,
        predicates: preds,
        caller_filter_columns: vec![],
    };

    // 3a: Analyst receives surviving rows [4, 5], masked email, null-filled evolved tier
    let analyst_ctx = UserContext {
        sub: Some("analyst_u1".to_string()),
        client_id: None,
        email: None,
        principals: vec!["analyst".to_string()],
        extra: HashMap::new(),
        ..Default::default()
    };
    let reader_analyst = scan_orchestrator
        .scan_iceberg_table(
            make_plan(vec![]),
            Some("reporting"),
            &analyst_ctx,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    let batches_analyst: Vec<RecordBatch> =
        tokio::task::spawn_blocking(move || reader_analyst.collect::<Result<Vec<_>, _>>().unwrap())
            .await
            .unwrap();
    let total_rows_analyst: usize = batches_analyst.iter().map(|b| b.num_rows()).sum();
    assert_eq!(total_rows_analyst, 2);
    let ids_analyst: Vec<i64> = batches_analyst
        .iter()
        .flat_map(|b| {
            b.column(0)
                .as_any()
                .downcast_ref::<Int64Array>()
                .unwrap()
                .values()
                .iter()
                .copied()
        })
        .collect();
    assert_eq!(ids_analyst, vec![4, 5]);
    for b in &batches_analyst {
        let emails = b.column(1).as_any().downcast_ref::<StringArray>().unwrap();
        let tiers = b.column(2).as_any().downcast_ref::<StringArray>().unwrap();
        for i in 0..b.num_rows() {
            assert_eq!(emails.value(i), "***");
            assert!(tiers.is_null(i));
        }
    }

    // 3b: Admin receives surviving plaintext rows [4, 5]
    let admin_ctx = UserContext {
        sub: Some("admin_u1".to_string()),
        client_id: None,
        email: None,
        principals: vec!["admin".to_string()],
        extra: HashMap::new(),
        ..Default::default()
    };
    let reader_admin = scan_orchestrator
        .scan_iceberg_table(
            make_plan(vec![]),
            Some("audit"),
            &admin_ctx,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    let batches_admin: Vec<RecordBatch> =
        tokio::task::spawn_blocking(move || reader_admin.collect::<Result<Vec<_>, _>>().unwrap())
            .await
            .unwrap();
    let admin_emails: Vec<String> = batches_admin
        .into_iter()
        .flat_map(|b| {
            let arr = b.column(1).as_any().downcast_ref::<StringArray>().unwrap();
            (0..arr.len())
                .map(|i| arr.value(i).to_string())
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(admin_emails, vec!["dave@e2e.com", "eve@e2e.com"]);

    // 3c: Caller oracle filter on redacted column fails closed synchronously (M2 + C3), including empty tasks!
    let oracle_plan = make_plan(vec![Predicate::Eq {
        column: "email".to_string(),
        value: PredicateValue::String("dave@e2e.com".to_string()),
    }]);
    let oracle_err = scan_orchestrator
        .scan_iceberg_table(
            oracle_plan,
            Some("reporting"),
            &analyst_ctx,
            None,
            None,
            None,
        )
        .await
        .err()
        .expect("Expected synchronous Access Denied for caller filter on redacted column")
        .to_string();
    assert!(
        oracle_err.contains("Access Denied"),
        "Expected Access Denied oracle block, got: {}",
        oracle_err
    );

    let mut empty_tasks_oracle = make_plan(vec![]);
    empty_tasks_oracle.tasks.clear();
    empty_tasks_oracle.caller_filter_columns = vec!["email".to_string()];
    let empty_oracle_err = scan_orchestrator
        .scan_iceberg_table(
            empty_tasks_oracle,
            Some("reporting"),
            &analyst_ctx,
            None,
            None,
            None,
        )
        .await
        .err()
        .expect("Empty/pruned task plan with redacted caller_filter_columns must fail closed")
        .to_string();
    assert!(empty_oracle_err.contains("Access Denied"));

    let mut residual_oracle = make_plan(vec![]);
    residual_oracle.tasks[0].residual_predicates = vec![Predicate::Eq {
        column: "email".to_string(),
        value: PredicateValue::String("dave@e2e.com".to_string()),
    }];
    let residual_oracle_err = scan_orchestrator
        .scan_iceberg_table(
            residual_oracle,
            Some("reporting"),
            &analyst_ctx,
            None,
            None,
            None,
        )
        .await
        .err()
        .expect("Task residual_predicates oracle on redacted column must fail closed")
        .to_string();
    assert!(residual_oracle_err.contains("Access Denied"));

    // 3d: Denied KMS on encrypted equality delete must fail closed (UnreadableEncryptedDeleteColumn)
    let mut denied_eq_plan = make_plan(vec![]);
    denied_eq_plan.tasks[0].delete_files = vec![IcebergDeleteFile {
        path: "s3://iceberg-e2e/analytics/customers/del/eq-denied.parquet".to_string(),
        kind: DeleteFileKind::Equality,
        equality_field_ids: vec![2],
        content_offset: None,
        content_size_in_bytes: None,
        referenced_data_file: None,
    }];
    let eq_reader = scan_orchestrator
        .scan_iceberg_table(denied_eq_plan, Some("audit"), &admin_ctx, None, None, None)
        .await
        .unwrap();
    let eq_err = tokio::task::spawn_blocking(move || eq_reader.collect::<Result<Vec<_>, _>>())
        .await
        .unwrap()
        .unwrap_err()
        .to_string();
    assert!(
        eq_err.contains("unreadable equality delete column"),
        "Expected fail-closed unreadable equality delete column error, got: {}",
        eq_err
    );

    // 4. Verify 100% of S3 HTTP requests carried valid vended SigV4 headers & both writes and reads occurred
    let recorded = server.requests.lock().unwrap().clone();
    assert!(
        recorded
            .iter()
            .any(|r| r.method == "POST" || r.method == "PUT"),
        "Expected S3 write requests"
    );
    assert!(
        recorded.iter().any(|r| r.method == "GET"),
        "Expected S3 read requests"
    );
    for req in &recorded {
        let auth = req
            .authorization
            .as_deref()
            .expect("Missing Authorization header on S3 request");
        assert!(
            auth.starts_with("AWS4-HMAC-SHA256 "),
            "Expected SigV4 prefix on {} {}, got {}",
            req.method,
            req.target,
            auth
        );
        assert!(
            auth.contains("ASIAVENDEDE2E/") && auth.contains("/us-east-1/s3/aws4_request"),
            "Expected scoped SigV4 credential on {} {}, got {}",
            req.method,
            req.target,
            auth
        );
        assert!(
            auth.contains("SignedHeaders=") && auth.contains("x-amz-security-token"),
            "Expected x-amz-security-token in SignedHeaders on {} {}, got {}",
            req.method,
            req.target,
            auth
        );
        assert_eq!(
            req.security_token.as_deref(),
            Some("sts-token-e2e-wave4"),
            "Missing vended STS token on {} {}",
            req.method,
            req.target
        );
    }

    server.shutdown();
}
