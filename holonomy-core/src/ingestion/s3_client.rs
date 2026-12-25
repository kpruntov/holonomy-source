// @trace TASK-010
// @trace TASK-123
// @trace TASK-040
// @trace TASK-042
// @trace TASK-089
// @trace TASK-090
// @trace TASK-091
// @trace TASK-092
// @trace LCOMP-001
// @trace ADR-011
use aws_credential_types::provider::ProvideCredentials;
use bytes::Bytes;
use futures::stream::{self, StreamExt};
use parquet::errors::ParquetError;
use parquet::file::metadata::ParquetMetaDataReader;
use reqwest::{Client, Error as ReqwestError, header};
use std::ops::Range;
use std::time::Duration;

#[allow(clippy::double_must_use)]
#[async_trait::async_trait]
pub trait IngestionProvider: Send + Sync {
    async fn fetch_byte_range(
        &self,
        url: &str,
        range: Range<usize>,
    ) -> Result<Bytes, IngestionError>;

    async fn fetch_entire_file(&self, url: &str) -> Result<Bytes, IngestionError>;

    async fn fetch_multiple_ranges(
        &self,
        url: &str,
        ranges: Vec<Range<usize>>,
    ) -> Result<Vec<Bytes>, IngestionError>;

    async fn fetch_parquet_metadata(
        &self,
        url: &str,
        decryption_props: Option<parquet::encryption::decrypt::FileDecryptionProperties>,
    ) -> Result<parquet::file::metadata::ParquetMetaData, IngestionError>;
}

/// Short-lived catalog-vended S3 STS credentials for table-scoped storage access.
#[derive(Clone, PartialEq, Eq)]
pub struct VendedStorageCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
    pub endpoint: Option<String>,
    pub region: Option<String>,
}

impl std::fmt::Debug for VendedStorageCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VendedStorageCredentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .finish()
    }
}

impl Drop for VendedStorageCredentials {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret_access_key.zeroize();
        if let Some(ref mut token) = self.session_token {
            token.zeroize();
        }
    }
}

/// Fail-closed fallback provider used when vended credentials handle I/O so no ambient
/// AWS credential / IMDS probes can run.
pub struct DisabledIngestionProvider;

#[async_trait::async_trait]
impl IngestionProvider for DisabledIngestionProvider {
    async fn fetch_byte_range(
        &self,
        _url: &str,
        _range: Range<usize>,
    ) -> Result<Bytes, IngestionError> {
        Err(IngestionError::ParseFailed(
            "Ambient fallback S3 provider disabled when vended credentials are active".to_string(),
        ))
    }

    async fn fetch_entire_file(&self, _url: &str) -> Result<Bytes, IngestionError> {
        Err(IngestionError::ParseFailed(
            "Ambient fallback S3 provider disabled when vended credentials are active".to_string(),
        ))
    }

    async fn fetch_multiple_ranges(
        &self,
        _url: &str,
        _ranges: Vec<Range<usize>>,
    ) -> Result<Vec<Bytes>, IngestionError> {
        Err(IngestionError::ParseFailed(
            "Ambient fallback S3 provider disabled when vended credentials are active".to_string(),
        ))
    }

    async fn fetch_parquet_metadata(
        &self,
        _url: &str,
        _decryption_props: Option<parquet::encryption::decrypt::FileDecryptionProperties>,
    ) -> Result<parquet::file::metadata::ParquetMetaData, IngestionError> {
        Err(IngestionError::ParseFailed(
            "Ambient fallback S3 provider disabled when vended credentials are active".to_string(),
        ))
    }
}

/// Validates that an S3/object-store endpoint URL uses `http://` or `https://` with a non-empty host.
pub fn validate_http_endpoint_url(endpoint: &str) -> Result<String, String> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Err("Empty S3 endpoint URL".to_string());
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| format!("Invalid S3 endpoint URL '{}': {}", trimmed, e))?;
    if (parsed.scheme() != "http" && parsed.scheme() != "https") || parsed.host_str().is_none() {
        return Err(format!(
            "S3 endpoint URL '{}' must use http:// or https:// with a valid host",
            trimmed
        ));
    }
    Ok(trimmed.to_string())
}

/// S3/HTTP client for targeted byte-range requests.
pub struct S3Client {
    client: Client,
    pub sdk_config: Option<aws_config::SdkConfig>,
    isolated_vended: bool,
}

#[derive(Debug)]
pub enum IngestionError {
    Http(ReqwestError),
    Parquet(ParquetError),
    InvalidFooter,
    ContentLengthMissing,
    ParseFailed(String),
}

impl From<ReqwestError> for IngestionError {
    fn from(err: ReqwestError) -> Self {
        IngestionError::Http(err)
    }
}

impl From<ParquetError> for IngestionError {
    fn from(err: ParquetError) -> Self {
        IngestionError::Parquet(err)
    }
}

#[derive(Debug, Clone)]
pub struct ParsedS3Url {
    pub bucket: String,
    pub key: String,
    pub http_url: String,
    pub region: String,
}

impl Default for S3Client {
    fn default() -> Self {
        Self::new(None)
    }
}

impl S3Client {
    pub fn new(sdk_config: Option<aws_config::SdkConfig>) -> Self {
        let client = Client::builder()
            .pool_max_idle_per_host(100)
            .tcp_keepalive(Duration::from_secs(60))
            .build()
            .unwrap_or_else(|_| Client::new());

        Self {
            client,
            sdk_config,
            isolated_vended: false,
        }
    }

    /// Constructs an `S3Client` configured with explicit catalog-vended credentials,
    /// without inheriting ambient host AWS credentials or endpoint environment variables.
    pub fn from_vended_credentials(vended: &VendedStorageCredentials) -> Self {
        let creds = aws_credential_types::Credentials::new(
            vended.access_key_id.clone(),
            vended.secret_access_key.clone(),
            vended.session_token.clone(),
            None,
            "vended",
        );
        let region_name = vended
            .region
            .clone()
            .filter(|r| !r.trim().is_empty())
            .unwrap_or_else(|| "us-east-1".to_string());

        let mut builder = aws_config::SdkConfig::builder()
            .behavior_version(aws_config::BehaviorVersion::latest())
            .credentials_provider(
                aws_credential_types::provider::SharedCredentialsProvider::new(creds),
            )
            .region(aws_config::Region::new(region_name));

        if let Some(ep) = &vended.endpoint
            && !ep.trim().is_empty()
        {
            builder = builder.endpoint_url(ep.clone());
        }

        let mut s3 = Self::new(Some(builder.build()));
        s3.isolated_vended = true;
        s3
    }

    pub fn parse_url(&self, url: &str) -> Result<ParsedS3Url, IngestionError> {
        let region = self
            .sdk_config
            .as_ref()
            .and_then(|c| c.region().map(|r| r.as_ref().to_string()))
            .unwrap_or_else(|| "us-east-1".to_string());

        let endpoint_url = self
            .sdk_config
            .as_ref()
            .and_then(|c| c.endpoint_url().map(|s| s.to_string()))
            .or_else(|| {
                if self.isolated_vended {
                    None
                } else {
                    std::env::var("AWS_ENDPOINT_URL_S3")
                        .or_else(|_| std::env::var("AWS_ENDPOINT_URL"))
                        .ok()
                }
            });

        let (bucket, key) =
            if url.starts_with("s3://") || url.starts_with("s3a://") || url.starts_with("r2://") {
                let without_scheme = url
                    .strip_prefix("s3://")
                    .or_else(|| url.strip_prefix("s3a://"))
                    .or_else(|| url.strip_prefix("r2://"))
                    .unwrap_or(url);

                let slash_idx = without_scheme.find('/').ok_or_else(|| {
                    IngestionError::ParseFailed("Missing key in S3/R2 URL".to_string())
                })?;

                let bucket = &without_scheme[..slash_idx];
                let key = &without_scheme[slash_idx + 1..];
                (bucket.to_string(), key.to_string())
            } else if url.starts_with("http://") || url.starts_with("https://") {
                let without_scheme = url
                    .strip_prefix("http://")
                    .or_else(|| url.strip_prefix("https://"))
                    .unwrap_or(url);

                let slash_idx = without_scheme.find('/').unwrap_or(without_scheme.len());
                let domain = &without_scheme[..slash_idx];
                let path = if slash_idx < without_scheme.len() {
                    &without_scheme[slash_idx + 1..]
                } else {
                    ""
                };

                if domain.contains(".s3.") {
                    let bucket = domain.split('.').next().unwrap_or("").to_string();
                    (bucket, path.to_string())
                } else {
                    let bucket_slash = path.find('/').unwrap_or(path.len());
                    let bucket = &path[..bucket_slash];
                    let key = if bucket_slash < path.len() {
                        &path[bucket_slash + 1..]
                    } else {
                        ""
                    };
                    (bucket.to_string(), key.to_string())
                }
            } else {
                return Err(IngestionError::ParseFailed(
                    "Unsupported URL scheme".to_string(),
                ));
            };

        let http_url = if url.starts_with("http://") || url.starts_with("https://") {
            url.to_string()
        } else if let Some(ep) = endpoint_url {
            let ep = ep.trim_end_matches('/');
            format!("{}/{}/{}", ep, bucket, key)
        } else if url.starts_with("r2://") {
            let account_id = if self.isolated_vended {
                "unknown_account".to_string()
            } else {
                std::env::var("CF_ACCOUNT_ID").unwrap_or_else(|_| "unknown_account".to_string())
            };
            format!(
                "https://{}.r2.cloudflarestorage.com/{}/{}",
                account_id, bucket, key
            )
        } else {
            format!("https://{}.s3.{}.amazonaws.com/{}", bucket, region, key)
        };

        Ok(ParsedS3Url {
            bucket,
            key,
            http_url,
            region,
        })
    }

    pub async fn sign_request(
        &self,
        request: &mut reqwest::Request,
        region: &str,
    ) -> Result<(), IngestionError> {
        let sdk_config = match &self.sdk_config {
            Some(c) => c,
            None => return Ok(()),
        };

        let credentials_provider = match sdk_config.credentials_provider() {
            Some(provider) => provider,
            None => return Ok(()),
        };

        let credentials = credentials_provider
            .provide_credentials()
            .await
            .map_err(|e| IngestionError::ParseFailed(format!("Creds error: {}", e)))?;

        if !request.headers().contains_key("x-amz-content-sha256") {
            request.headers_mut().insert(
                reqwest::header::HeaderName::from_static("x-amz-content-sha256"),
                reqwest::header::HeaderValue::from_static(
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                ),
            );
        }

        // reqwest does not inject the Host header until the transport layer,
        // but AWS SigV4 strictly requires it in the Canonical Request.
        if !request.headers().contains_key(reqwest::header::HOST)
            && let Some(host) = request.url().host_str()
        {
            let host_header = if let Some(port) = request.url().port() {
                format!("{}:{}", host, port)
            } else {
                host.to_string()
            };
            request.headers_mut().insert(
                reqwest::header::HOST,
                reqwest::header::HeaderValue::from_str(&host_header).unwrap(),
            );
        }

        let url_str = request.url().as_str();
        let method = request.method().as_str();

        let mut headers_vec = Vec::new();
        for (k, v) in request.headers().iter() {
            if let Ok(v_str) = v.to_str() {
                headers_vec.push((k.as_str(), v_str));
            }
        }

        let signable_request = aws_sigv4::http_request::SignableRequest::new(
            method,
            url_str,
            headers_vec.into_iter(),
            aws_sigv4::http_request::SignableBody::Bytes(&[]),
        )
        .map_err(|e| IngestionError::ParseFailed(format!("SignableRequest error: {}", e)))?;

        let signing_settings = aws_sigv4::http_request::SigningSettings::default();
        let identity =
            aws_smithy_runtime_api::client::identity::Identity::new(credentials.clone(), None);
        let builder = aws_sigv4::sign::v4::SigningParams::builder()
            .identity(&identity)
            .region(region)
            .name("s3")
            .time(std::time::SystemTime::now())
            .settings(signing_settings);

        let signing_params = builder
            .build()
            .map_err(|e| IngestionError::ParseFailed(format!("SigningParams error: {}", e)))?;

        let (signing_instructions, _signature) =
            aws_sigv4::http_request::sign(signable_request, &signing_params.into())
                .map_err(|e| IngestionError::ParseFailed(format!("Signing error: {:?}", e)))?
                .into_parts();

        for (k, v) in signing_instructions.headers() {
            if let (Ok(k_name), Ok(v_val)) = (
                reqwest::header::HeaderName::from_bytes(k.as_bytes()),
                reqwest::header::HeaderValue::from_bytes(v.as_bytes()),
            ) {
                request.headers_mut().insert(k_name, v_val);
            }
        }

        Ok(())
    }
}

#[async_trait::async_trait]
impl IngestionProvider for S3Client {
    /// Fetches a specific byte range from the given URL.
    async fn fetch_byte_range(
        &self,
        url: &str,
        range: Range<usize>,
    ) -> Result<Bytes, IngestionError> {
        if range.is_empty() {
            return Ok(Bytes::new());
        }
        let parsed = self.parse_url(url)?;
        let range_header = format!("bytes={}-{}", range.start, range.end - 1);
        let mut request = self
            .client
            .get(&parsed.http_url)
            .header(header::RANGE, range_header)
            .build()?;

        self.sign_request(&mut request, &parsed.region).await?;

        let response = self.client.execute(request).await?.error_for_status()?;

        Ok(response.bytes().await?)
    }

    async fn fetch_entire_file(&self, url: &str) -> Result<Bytes, IngestionError> {
        let parsed = self.parse_url(url)?;
        let mut request = self.client.get(&parsed.http_url).build()?;
        self.sign_request(&mut request, &parsed.region).await?;
        let response = self.client.execute(request).await?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(IngestionError::ParseFailed("ObjectNotFound".into()));
        }
        let response = response.error_for_status()?;
        Ok(response.bytes().await?)
    }

    /// Orchestrates fetching multiple byte ranges in parallel to saturate network
    /// using bounded concurrency to prevent TCP port exhaustion.
    async fn fetch_multiple_ranges(
        &self,
        url: &str,
        ranges: Vec<Range<usize>>,
    ) -> Result<Vec<Bytes>, IngestionError> {
        let futures = ranges
            .into_iter()
            .map(|range| self.fetch_byte_range(url, range));

        let mut results: Vec<Result<Bytes, IngestionError>> = stream::iter(futures)
            .buffered(100) // Bound concurrency to 100 max in-flight requests
            .collect()
            .await;

        let mut final_results = Vec::with_capacity(results.len());
        for res in results.drain(..) {
            final_results.push(res?);
        }
        Ok(final_results)
    }

    /// Fetches and parses the Parquet footer using a speculative read to minimize RTT latency.
    async fn fetch_parquet_metadata(
        &self,
        url: &str,
        decryption_props: Option<parquet::encryption::decrypt::FileDecryptionProperties>,
    ) -> Result<parquet::file::metadata::ParquetMetaData, IngestionError> {
        // 1. Speculative read of the last 64KB (typical max parquet footer size)
        let parsed = self.parse_url(url)?;
        let fetch_size = 65536;
        let range_header = format!("bytes=-{}", fetch_size);

        let mut request = self
            .client
            .get(&parsed.http_url)
            .header(header::RANGE, range_header)
            .build()?;

        self.sign_request(&mut request, &parsed.region).await?;

        let response = self.client.execute(request).await?.error_for_status()?;

        let buf = response.bytes().await?;
        let buf_len = buf.len();

        if buf_len < 8 {
            return Err(IngestionError::InvalidFooter);
        }

        if &buf[buf_len - 4..buf_len] != b"PAR1" {
            return Err(IngestionError::InvalidFooter);
        }

        let metadata_len =
            u32::from_le_bytes(buf[buf_len - 8..buf_len - 4].try_into().unwrap()) as usize;

        if metadata_len + 8 <= buf_len {
            // Fast path: Metadata is entirely within our speculative buffer
            let metadata_with_footer = &buf[buf_len - 8 - metadata_len..buf_len];
            let reader = bytes::Bytes::copy_from_slice(metadata_with_footer);
            let mut builder = ParquetMetaDataReader::new();
            if let Some(props) = decryption_props.clone() {
                builder = builder.with_decryption_properties(Some(std::sync::Arc::new(props)));
            }
            return Ok(builder.parse_and_finish(&reader)?);
        }

        // Slow path: Metadata is larger than 64KB
        // We fallback to checking exactly what the content length is and making an exact range request.
        let mut head_req = self.client.head(&parsed.http_url).build()?;
        self.sign_request(&mut head_req, &parsed.region).await?;
        let head_resp = self.client.execute(head_req).await?.error_for_status()?;
        let content_length = head_resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok())
            .ok_or(IngestionError::ContentLengthMissing)?;

        if content_length < metadata_len + 8 {
            return Err(IngestionError::InvalidFooter);
        }

        let metadata_range = (content_length - 8 - metadata_len)..content_length;
        let exact_metadata_bytes = self.fetch_byte_range(url, metadata_range).await?;

        let reader = exact_metadata_bytes;
        let mut builder = ParquetMetaDataReader::new();
        if let Some(props) = decryption_props {
            builder = builder.with_decryption_properties(Some(std::sync::Arc::new(props)));
        }
        Ok(builder.parse_and_finish(&reader)?)
    }
}

use parquet::file::statistics::Statistics;

use serde::{Deserialize, Serialize};

// @trace TASK-053
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PredicateValue {
    Int64(i64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op")]
pub enum Predicate {
    Eq {
        column: String,
        value: PredicateValue,
    },
    Neq {
        column: String,
        value: PredicateValue,
    },
    Gt {
        column: String,
        value: PredicateValue,
    },
    Lt {
        column: String,
        value: PredicateValue,
    },
}

impl Predicate {
    pub fn parse_filter(filter_str: &str) -> Option<Self> {
        let operators = ["==", "!=", "=", ">", "<"];
        let mut found: Option<(usize, &str)> = None;
        let mut in_single_quote = false;
        let mut escaped = false;

        for (byte_idx, ch) in filter_str.char_indices() {
            if in_single_quote {
                if escaped {
                    escaped = false;
                    continue;
                }
                if ch == '\\' {
                    escaped = true;
                    continue;
                }
                if ch == '\'' {
                    in_single_quote = false;
                }
                continue;
            }
            if ch == '\'' {
                in_single_quote = true;
                continue;
            }

            let rest = &filter_str[byte_idx..];
            for op in operators {
                if rest.starts_with(op) {
                    found = Some((byte_idx, op));
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }

        let (idx, op) = found?;
        let col = filter_str[..idx].trim().to_string();
        if col.is_empty() {
            return None;
        }
        let val_str = filter_str[idx + op.len()..].trim();
        let val = if val_str.starts_with('\'') && val_str.ends_with('\'') && val_str.len() >= 2 {
            let inner = &val_str[1..val_str.len() - 1];
            let mut unescaped = String::with_capacity(inner.len());
            let mut chars = inner.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '\\' && chars.peek() == Some(&'\'') {
                    unescaped.push('\'');
                    chars.next();
                } else {
                    unescaped.push(c);
                }
            }
            PredicateValue::String(unescaped)
        } else if let Ok(num) = val_str.parse::<i64>() {
            PredicateValue::Int64(num)
        } else {
            PredicateValue::String(val_str.to_string())
        };

        match op {
            "==" | "=" => Some(Predicate::Eq {
                column: col,
                value: val,
            }),
            "!=" => Some(Predicate::Neq {
                column: col,
                value: val,
            }),
            ">" => Some(Predicate::Gt {
                column: col,
                value: val,
            }),
            "<" => Some(Predicate::Lt {
                column: col,
                value: val,
            }),
            _ => None,
        }
    }

    pub fn column(&self) -> &str {
        match self {
            Predicate::Eq { column, .. } => column,
            Predicate::Neq { column, .. } => column,
            Predicate::Gt { column, .. } => column,
            Predicate::Lt { column, .. } => column,
        }
    }

    pub fn with_column(&self, new_column: String) -> Self {
        match self {
            Predicate::Eq { value, .. } => Predicate::Eq {
                column: new_column,
                value: value.clone(),
            },
            Predicate::Neq { value, .. } => Predicate::Neq {
                column: new_column,
                value: value.clone(),
            },
            Predicate::Gt { value, .. } => Predicate::Gt {
                column: new_column,
                value: value.clone(),
            },
            Predicate::Lt { value, .. } => Predicate::Lt {
                column: new_column,
                value: value.clone(),
            },
        }
    }

    pub fn evaluate_statistics(&self, stats: &Statistics) -> bool {
        match (self, stats) {
            (Predicate::Neq { .. }, _) => true, // Conservatively keep row group for Neq
            (
                Predicate::Eq {
                    value: PredicateValue::Int64(v),
                    ..
                },
                Statistics::Int64(s),
            ) => {
                if let (Some(min), Some(max)) = (s.min_opt(), s.max_opt()) {
                    *v >= *min && *v <= *max
                } else {
                    true
                }
            }
            (
                Predicate::Eq {
                    value: PredicateValue::Int64(v),
                    ..
                },
                Statistics::Int32(s),
            ) => {
                if let (Some(min), Some(max)) = (s.min_opt(), s.max_opt()) {
                    *v >= (*min as i64) && *v <= (*max as i64)
                } else {
                    true
                }
            }
            (
                Predicate::Gt {
                    value: PredicateValue::Int64(v),
                    ..
                },
                Statistics::Int64(s),
            ) => {
                if let Some(max) = s.max_opt() {
                    *max > *v
                } else {
                    true
                }
            }
            (
                Predicate::Gt {
                    value: PredicateValue::Int64(v),
                    ..
                },
                Statistics::Int32(s),
            ) => {
                if let Some(max) = s.max_opt() {
                    (*max as i64) > *v
                } else {
                    true
                }
            }
            (
                Predicate::Lt {
                    value: PredicateValue::Int64(v),
                    ..
                },
                Statistics::Int64(s),
            ) => {
                if let Some(min) = s.min_opt() {
                    *min < *v
                } else {
                    true
                }
            }
            (
                Predicate::Lt {
                    value: PredicateValue::Int64(v),
                    ..
                },
                Statistics::Int32(s),
            ) => {
                if let Some(min) = s.min_opt() {
                    (*min as i64) < *v
                } else {
                    true
                }
            }
            (
                Predicate::Eq {
                    value: PredicateValue::String(v),
                    ..
                },
                Statistics::ByteArray(_),
            ) => {
                if let (Some(min_bytes), Some(max_bytes)) =
                    (stats.min_bytes_opt(), stats.max_bytes_opt())
                {
                    let v_bytes = v.as_bytes();
                    v_bytes >= min_bytes && v_bytes <= max_bytes
                } else {
                    true
                }
            }
            // If statistics are missing or type mismatch, we must not prune to avoid dropping valid data
            _ => true,
        }
    }
}

impl S3Client {
    /// Extracts byte ranges for all chunks of a specific column from the metadata.
    pub fn get_column_byte_ranges(
        metadata: &parquet::file::metadata::ParquetMetaData,
        column_name: &str,
    ) -> Vec<Range<usize>> {
        Self::get_pruned_column_byte_ranges(metadata, column_name, &[])
    }

    // @trace TASK-054
    /// Extracts byte ranges for multiple projected columns.
    pub fn get_projected_column_byte_ranges(
        metadata: &parquet::file::metadata::ParquetMetaData,
        column_names: &[&str],
        predicates: &[Predicate],
    ) -> std::collections::HashMap<String, Vec<Range<usize>>> {
        let mut result = std::collections::HashMap::new();
        for &col in column_names {
            let ranges = Self::get_pruned_column_byte_ranges(metadata, col, predicates);
            result.insert(col.to_string(), ranges);
        }
        result
    }

    fn find_primitive_leaf_index(
        schema_descr: &parquet::schema::types::SchemaDescriptor,
        column_name: &str,
    ) -> Option<usize> {
        schema_descr
            .columns()
            .iter()
            .position(|c| c.path().parts().len() == 1 && c.path().parts()[0] == column_name)
    }

    /// Evaluates predicates against Parquet row group stats to prune blocks before I/O (LF-033).
    pub fn get_pruned_column_byte_ranges(
        metadata: &parquet::file::metadata::ParquetMetaData,
        column_name: &str,
        predicates: &[Predicate],
    ) -> Vec<Range<usize>> {
        let mut ranges = Vec::new();

        let schema_descr = metadata.file_metadata().schema_descr();
        let col_idx = Self::find_primitive_leaf_index(schema_descr, column_name);

        if let Some(idx) = col_idx {
            for row_group in metadata.row_groups() {
                let mut keep = true;
                for predicate in predicates {
                    let pred_col_idx =
                        Self::find_primitive_leaf_index(schema_descr, predicate.column());

                    if let Some(p_idx) = pred_col_idx
                        && let Some(col_chunk) = row_group.columns().get(p_idx)
                        && let Some(stats) = col_chunk.statistics()
                        && !predicate.evaluate_statistics(stats)
                    {
                        keep = false;
                        break;
                    }
                }

                if keep && let Some(col_chunk) = row_group.columns().get(idx) {
                    let (start, len) = col_chunk.byte_range();
                    ranges.push((start as usize)..(start as usize + len as usize));
                }
            }
        }

        ranges
    }

    /// Evaluates predicates against Parquet row group stats to return valid row group indices.
    pub fn get_pruned_row_groups(
        metadata: &parquet::file::metadata::ParquetMetaData,
        column_name: &str,
        predicates: &[Predicate],
    ) -> Vec<usize> {
        let mut row_groups = Vec::new();

        let schema_descr = metadata.file_metadata().schema_descr();
        let col_idx = Self::find_primitive_leaf_index(schema_descr, column_name);

        if col_idx.is_some() {
            for (i, row_group) in metadata.row_groups().iter().enumerate() {
                let mut keep = true;
                for predicate in predicates {
                    let pred_col_idx =
                        Self::find_primitive_leaf_index(schema_descr, predicate.column());

                    if let Some(p_idx) = pred_col_idx
                        && let Some(col_chunk) = row_group.columns().get(p_idx)
                        && let Some(stats) = col_chunk.statistics()
                        && !predicate.evaluate_statistics(stats)
                    {
                        keep = false;
                        break;
                    }
                }

                if keep {
                    row_groups.push(i);
                }
            }
        }

        row_groups
    }
}

// @trace TASK-059
pub struct S3AsyncFileReader {
    client: std::sync::Arc<dyn IngestionProvider>,
    url: String,
    decryption_props:
        Option<std::sync::Arc<parquet::encryption::decrypt::FileDecryptionProperties>>,
}

impl S3AsyncFileReader {
    pub fn new(
        client: std::sync::Arc<dyn IngestionProvider>,
        url: String,
        decryption_props: Option<
            std::sync::Arc<parquet::encryption::decrypt::FileDecryptionProperties>,
        >,
    ) -> Self {
        Self {
            client,
            url,
            decryption_props,
        }
    }
}

impl parquet::arrow::async_reader::AsyncFileReader for S3AsyncFileReader {
    fn get_bytes(
        &mut self,
        range: std::ops::Range<u64>,
    ) -> futures::future::BoxFuture<'_, parquet::errors::Result<bytes::Bytes>> {
        let client = self.client.clone();
        let url = self.url.clone();
        let range_usize = range.start as usize..range.end as usize;
        Box::pin(async move {
            client
                .fetch_byte_range(&url, range_usize)
                .await
                .map_err(|e| parquet::errors::ParquetError::General(format!("{:?}", e)))
        })
    }

    fn get_byte_ranges(
        &mut self,
        ranges: Vec<std::ops::Range<u64>>,
    ) -> futures::future::BoxFuture<'_, parquet::errors::Result<Vec<bytes::Bytes>>> {
        let client = self.client.clone();
        let url = self.url.clone();
        let ranges_usize: Vec<std::ops::Range<usize>> = ranges
            .into_iter()
            .map(|r| r.start as usize..r.end as usize)
            .collect();
        Box::pin(async move {
            client
                .fetch_multiple_ranges(&url, ranges_usize)
                .await
                .map_err(|e| parquet::errors::ParquetError::General(format!("{:?}", e)))
        })
    }

    fn get_metadata(
        &mut self,
        _options: std::option::Option<&parquet::arrow::arrow_reader::ArrowReaderOptions>,
    ) -> futures::future::BoxFuture<
        '_,
        parquet::errors::Result<std::sync::Arc<parquet::file::metadata::ParquetMetaData>>,
    > {
        let client = self.client.clone();
        let url = self.url.clone();
        let dec_props = self.decryption_props.as_ref().map(|arc| (**arc).clone());
        Box::pin(async move {
            client
                .fetch_parquet_metadata(&url, dec_props)
                .await
                .map(std::sync::Arc::new)
                .map_err(|e| parquet::errors::ParquetError::General(format!("{:?}", e)))
        })
    }
}

/// Parses an `s3://`, `s3a://`, or `r2://` URI into `(bucket, key)`, rejecting empty components.
pub fn parse_s3_bucket_key(uri: &str) -> Result<(String, String), IngestionError> {
    let trimmed = uri.trim();
    let lower = trimmed.to_ascii_lowercase();
    let rest = if lower.starts_with("s3://") || lower.starts_with("r2://") {
        &trimmed[5..]
    } else if lower.starts_with("s3a://") {
        &trimmed[6..]
    } else {
        return Err(IngestionError::ParseFailed(format!(
            "Unsupported S3/R2 URI scheme in '{}'",
            trimmed
        )));
    };
    let (bucket, key) = rest.split_once('/').ok_or_else(|| {
        IngestionError::ParseFailed(format!("Missing object key in '{}'", trimmed))
    })?;
    if bucket.is_empty() || key.is_empty() {
        return Err(IngestionError::ParseFailed(format!(
            "Empty bucket or key in '{}'",
            trimmed
        )));
    }
    Ok((bucket.to_string(), key.to_string()))
}

fn percent_encode_copy_source(bucket: &str, key: &str) -> String {
    let mut out = String::with_capacity(bucket.len() + 1 + key.len());
    out.push_str(bucket);
    out.push('/');
    for byte in key.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{:02X}", byte)),
        }
    }
    out
}

/// Deletes a local file or remote S3/R2 object by URI (expects raw unencoded S3/R2 keys).
pub async fn delete_object(
    s3_client: Option<&aws_sdk_s3::Client>,
    uri: &str,
) -> Result<(), IngestionError> {
    let trimmed = uri.trim();
    if crate::ingestion::local_file_provider::is_local_uri_or_path(trimmed) {
        return crate::ingestion::local_file_provider::delete_local_file(trimmed);
    }
    let (bucket, key) = parse_s3_bucket_key(trimmed)?;
    let client = s3_client.ok_or_else(|| {
        IngestionError::ParseFailed("S3 client required to delete remote object".to_string())
    })?;
    client
        .delete_object()
        .bucket(bucket)
        .key(key)
        .send()
        .await
        .map_err(|e| IngestionError::ParseFailed(format!("S3 delete_object failed: {:?}", e)))?;
    Ok(())
}

/// Replaces `dest_uri` from `staged_uri` (expects raw unencoded S3/R2 keys).
///
/// Local `file://` uses atomic `rename` (moves `staged_uri`, same filesystem required).
/// S3/R2 uses single-shot `copy_object` (leaves `staged_uri` behind; 5 GiB AWS limit).
/// Refuses self-replacement (`staged_uri == dest_uri`).
pub async fn copy_or_replace_object(
    s3_client: Option<&aws_sdk_s3::Client>,
    staged_uri: &str,
    dest_uri: &str,
) -> Result<(), IngestionError> {
    let staged = staged_uri.trim();
    let dest = dest_uri.trim();
    let staged_is_local = crate::ingestion::local_file_provider::is_local_uri_or_path(staged);
    let dest_is_local = crate::ingestion::local_file_provider::is_local_uri_or_path(dest);
    if staged_is_local && dest_is_local {
        return crate::ingestion::local_file_provider::atomic_replace_local_file(staged, dest);
    }
    if staged_is_local != dest_is_local {
        return Err(IngestionError::ParseFailed(
            "Cannot replace across local and remote storage schemes".to_string(),
        ));
    }
    let (src_bucket, src_key) = parse_s3_bucket_key(staged)?;
    let (dst_bucket, dst_key) = parse_s3_bucket_key(dest)?;
    if src_bucket == dst_bucket && src_key == dst_key {
        return Err(IngestionError::ParseFailed(format!(
            "Refusing self-copy for s3://{}/{}",
            dst_bucket, dst_key
        )));
    }
    let client = s3_client.ok_or_else(|| {
        IngestionError::ParseFailed("S3 client required to copy remote object".to_string())
    })?;
    let copy_source = percent_encode_copy_source(&src_bucket, &src_key);
    client
        .copy_object()
        .bucket(dst_bucket)
        .key(dst_key)
        .copy_source(copy_source)
        .send()
        .await
        .map_err(|e| IngestionError::ParseFailed(format!("S3 copy_object failed: {:?}", e)))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_s3_bucket_key() {
        assert_eq!(
            parse_s3_bucket_key("s3://my-bucket/dir/file.parquet").unwrap(),
            ("my-bucket".to_string(), "dir/file.parquet".to_string())
        );
        assert_eq!(
            parse_s3_bucket_key("r2://bkt/a/b.parquet").unwrap(),
            ("bkt".to_string(), "a/b.parquet".to_string())
        );
        assert_eq!(
            parse_s3_bucket_key("s3a://bkt/x.parquet").unwrap(),
            ("bkt".to_string(), "x.parquet".to_string())
        );
        assert!(parse_s3_bucket_key("s3://only-bucket").is_err());
        assert!(parse_s3_bucket_key("s3://bucket/").is_err());
        assert!(parse_s3_bucket_key("file:///tmp/x.parquet").is_err());
        assert_eq!(
            percent_encode_copy_source("bkt", "dt=2026-01-01/a b.parquet"),
            "bkt/dt%3D2026-01-01/a%20b.parquet"
        );
    }

    #[tokio::test]
    async fn test_delete_and_replace_dispatch_local_and_reject_mixed_schemes() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("s.tmp");
        let dest = dir.path().join("d.parquet");
        std::fs::write(&staged, b"payload").unwrap();
        let s_uri = format!("file://{}", staged.display());
        let d_uri = format!("file://{}", dest.display());

        copy_or_replace_object(None, &s_uri, &d_uri).await.unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"payload");
        delete_object(None, &d_uri).await.unwrap();
        assert!(!dest.exists());

        assert!(
            copy_or_replace_object(None, &s_uri, "s3://bkt/k.parquet")
                .await
                .is_err()
        );
    }

    #[test]
    fn test_vended_creds_debug_redacts_secrets() {
        let creds = VendedStorageCredentials {
            access_key_id: "AKIAEXAMPLE".to_string(),
            secret_access_key: "super-secret-key".to_string(),
            session_token: Some("super-secret-token".to_string()),
            endpoint: Some("https://s3.example.com".to_string()),
            region: Some("us-east-1".to_string()),
        };
        let dbg = format!("{:?}", creds);
        assert!(dbg.contains("AKIAEXAMPLE"));
        assert!(!dbg.contains("super-secret-key"));
        assert!(!dbg.contains("super-secret-token"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn test_parse_filter_respects_quotes_and_escapes() {
        let p = Predicate::parse_filter("tag != 'a==b'").unwrap();
        match p {
            Predicate::Neq { column, value } => {
                assert_eq!(column, "tag");
                assert!(matches!(value, PredicateValue::String(s) if s == "a==b"));
            }
            _ => panic!("Expected Neq"),
        }

        let p2 = Predicate::parse_filter("name == 'O\\'Brien'").unwrap();
        match p2 {
            Predicate::Eq { column, value } => {
                assert_eq!(column, "name");
                assert!(matches!(value, PredicateValue::String(s) if s == "O'Brien"));
            }
            _ => panic!("Expected Eq"),
        }
    }
}
