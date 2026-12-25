// @trace TASK-044
// @trace TASK-072
use crate::ingestion::local_file_provider::{file_uri_to_local_path, is_local_uri_or_path};
use crate::ingestion::s3_client::parse_s3_bucket_key;
use aws_sdk_s3::Client as S3Client;
use bytes::Bytes;
use parquet::file::metadata::ParquetMetaData;
use parquet::file::metadata::ParquetMetaDataReader;
use reqwest::{Client as ReqwestClient, header::RANGE};
use std::path::Path;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum FooterError {
    #[error("Network error: {0}")]
    Network(#[from] reqwest::Error),
    #[error("S3 error: {0}")]
    S3Error(String),
    #[error("Byte stream error")]
    ByteStreamError,
    #[error("Invalid Parquet file: {0}")]
    InvalidParquet(String),
    #[error("Parquet Parse Error: {0}")]
    ParseError(#[from] parquet::errors::ParquetError),
    #[error("Unsupported URI: {0}")]
    UnsupportedUri(String),
}

/// Raw trailing Parquet footer bytes fetched without downloading row payloads.
#[derive(Debug, Clone)]
pub struct RawParquetFooter {
    pub is_encrypted_footer: bool,
    pub metadata_len: usize,
    pub footer_bytes: Bytes,
}

fn parse_footer_tail(tail: &[u8]) -> Result<(bool, usize), FooterError> {
    if tail.len() < 8 {
        return Err(FooterError::InvalidParquet("File too small".into()));
    }
    let magic = &tail[4..8];
    let is_encrypted_footer = match magic {
        b"PAR1" => false,
        b"PARE" => true,
        _ => return Err(FooterError::InvalidParquet("Invalid magic number".into())),
    };
    let metadata_len = u32::from_le_bytes(tail[0..4].try_into().unwrap()) as usize;
    if metadata_len == 0 {
        return Err(FooterError::InvalidParquet(
            "Zero footer metadata length".into(),
        ));
    }
    Ok((is_encrypted_footer, metadata_len))
}

pub(crate) fn path_to_file_uri(path: &Path) -> String {
    if let Ok(url) = reqwest::Url::from_file_path(path) {
        url.to_string()
    } else {
        format!("file://{}", path.to_string_lossy())
    }
}

pub(crate) fn ends_with_parquet(name_or_uri: &str) -> bool {
    name_or_uri.len() >= 8 && name_or_uri[name_or_uri.len() - 8..].eq_ignore_ascii_case(".parquet")
}

/// Fetches raw trailing Parquet footer bytes (`metadata_len + 8`) with zero row-group downloads.
/// Supports `s3://`, `s3a://`, `r2://`, `http://`, `https://`, `file://`, and bare local paths.
pub async fn fetch_raw_parquet_footer(
    s3_client: Option<&S3Client>,
    reqwest_client: Option<&ReqwestClient>,
    uri: &str,
) -> Result<RawParquetFooter, FooterError> {
    let trimmed = uri.trim();
    let lower = trimmed.to_ascii_lowercase();

    if lower.starts_with("s3://") || lower.starts_with("s3a://") || lower.starts_with("r2://") {
        let (bucket, key) = parse_s3_bucket_key(trimmed)
            .map_err(|e| FooterError::UnsupportedUri(format!("{:?}", e)))?;
        let s3 = s3_client.ok_or_else(|| {
            FooterError::UnsupportedUri("S3 client required for s3/r2 URIs".into())
        })?;

        let tail_resp = s3
            .get_object()
            .bucket(&bucket)
            .key(&key)
            .range("bytes=-8")
            .send()
            .await
            .map_err(|e| FooterError::S3Error(format!("{:?}", e)))?;
        let tail_bytes = tail_resp
            .body
            .collect()
            .await
            .map_err(|_| FooterError::ByteStreamError)?
            .into_bytes();
        let (is_encrypted_footer, metadata_len) = parse_footer_tail(&tail_bytes)?;
        let fetch_len = metadata_len
            .checked_add(8)
            .ok_or_else(|| FooterError::InvalidParquet("Footer metadata length overflow".into()))?;

        let resp = s3
            .get_object()
            .bucket(&bucket)
            .key(&key)
            .range(format!("bytes=-{}", fetch_len))
            .send()
            .await
            .map_err(|e| FooterError::S3Error(e.to_string()))?;
        let footer_bytes = resp
            .body
            .collect()
            .await
            .map_err(|_| FooterError::ByteStreamError)?
            .into_bytes();
        if footer_bytes.len() < fetch_len {
            return Err(FooterError::InvalidParquet(
                "Truncated Parquet footer response".into(),
            ));
        }
        let footer_bytes = if footer_bytes.len() > fetch_len {
            footer_bytes.slice(footer_bytes.len() - fetch_len..)
        } else {
            footer_bytes
        };

        Ok(RawParquetFooter {
            is_encrypted_footer,
            metadata_len,
            footer_bytes,
        })
    } else if lower.starts_with("http://") || lower.starts_with("https://") {
        let reqwest = reqwest_client.ok_or_else(|| {
            FooterError::UnsupportedUri("Reqwest client required for http/https URIs".into())
        })?;

        let tail_bytes = reqwest
            .get(trimmed)
            .header(RANGE, "bytes=-8")
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        let (is_encrypted_footer, metadata_len) = parse_footer_tail(&tail_bytes)?;
        let fetch_len = metadata_len
            .checked_add(8)
            .ok_or_else(|| FooterError::InvalidParquet("Footer metadata length overflow".into()))?;

        let footer_bytes = reqwest
            .get(trimmed)
            .header(RANGE, format!("bytes=-{}", fetch_len))
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        if footer_bytes.len() < fetch_len {
            return Err(FooterError::InvalidParquet(
                "Truncated Parquet footer response".into(),
            ));
        }
        let footer_bytes = if footer_bytes.len() > fetch_len {
            footer_bytes.slice(footer_bytes.len() - fetch_len..)
        } else {
            footer_bytes
        };

        Ok(RawParquetFooter {
            is_encrypted_footer,
            metadata_len,
            footer_bytes,
        })
    } else {
        use std::fs::File;
        use std::io::{Read, Seek, SeekFrom};

        let local_path = file_uri_to_local_path(trimmed).map_err(FooterError::UnsupportedUri)?;
        let mut file =
            File::open(&local_path).map_err(|e| FooterError::InvalidParquet(e.to_string()))?;
        let len = file
            .metadata()
            .map_err(|e| FooterError::InvalidParquet(e.to_string()))?
            .len();
        if len < 8 {
            return Err(FooterError::InvalidParquet("File too small".into()));
        }

        file.seek(SeekFrom::End(-8))
            .map_err(|e| FooterError::InvalidParquet(e.to_string()))?;
        let mut tail_bytes = [0u8; 8];
        file.read_exact(&mut tail_bytes)
            .map_err(|e| FooterError::InvalidParquet(e.to_string()))?;

        let (is_encrypted_footer, metadata_len) = parse_footer_tail(&tail_bytes)?;
        let fetch_len = metadata_len
            .checked_add(8)
            .ok_or_else(|| FooterError::InvalidParquet("Footer metadata length overflow".into()))?;
        if (fetch_len as u64) > len {
            return Err(FooterError::InvalidParquet(
                "Footer metadata length exceeds file size".into(),
            ));
        }

        let fetch_len_i64 = i64::try_from(fetch_len)
            .map_err(|_| FooterError::InvalidParquet("Footer metadata length overflow".into()))?;
        file.seek(SeekFrom::End(-fetch_len_i64))
            .map_err(|e| FooterError::InvalidParquet(e.to_string()))?;
        let mut full_footer = vec![0u8; fetch_len];
        file.read_exact(&mut full_footer)
            .map_err(|e| FooterError::InvalidParquet(e.to_string()))?;

        Ok(RawParquetFooter {
            is_encrypted_footer,
            metadata_len,
            footer_bytes: Bytes::from(full_footer),
        })
    }
}

pub async fn fetch_parquet_metadata(
    s3_client: Option<&S3Client>,
    reqwest_client: Option<&ReqwestClient>,
    uri: &str,
) -> Result<ParquetMetaData, FooterError> {
    let raw = fetch_raw_parquet_footer(s3_client, reqwest_client, uri).await?;
    let metadata = ParquetMetaDataReader::new().parse_and_finish(&raw.footer_bytes)?;
    Ok(metadata)
}

fn collect_local_parquet_files(
    dir: &Path,
    out: &mut Vec<String>,
    max_files: Option<usize>,
) -> Result<(), FooterError> {
    if max_files.is_some_and(|cap| out.len() >= cap) {
        return Ok(());
    }
    let entries = std::fs::read_dir(dir).map_err(|e| {
        FooterError::InvalidParquet(format!("Failed to read directory {:?}: {}", dir, e))
    })?;
    let mut paths = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            FooterError::InvalidParquet(format!(
                "Failed to read directory entry in {:?}: {}",
                dir, e
            ))
        })?;
        paths.push(entry.path());
    }
    paths.sort();
    for path in paths {
        if max_files.is_some_and(|cap| out.len() >= cap) {
            break;
        }
        if path.is_dir() {
            collect_local_parquet_files(&path, out, max_files)?;
        } else if path.is_file() {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if ends_with_parquet(name) && !name.contains(".holonomy_reencrypt.tmp") {
                out.push(path_to_file_uri(&path));
            }
        }
    }
    Ok(())
}

/// Lists Parquet file URIs for a single file or directory prefix (recursive, sorted, ignoring staging files).
/// Pass `max_files: None` for exhaustive compliance checks (e.g. `verify-erasure` or `reencrypt`).
pub async fn list_parquet_uris(
    s3_client: Option<&S3Client>,
    uri: &str,
    max_files: Option<usize>,
) -> Result<Vec<String>, FooterError> {
    let trimmed = uri.trim();
    if is_local_uri_or_path(trimmed) {
        let path = file_uri_to_local_path(trimmed).map_err(FooterError::UnsupportedUri)?;
        if path.is_file() {
            return Ok(vec![path_to_file_uri(&path)]);
        }
        if !path.is_dir() {
            return Err(FooterError::InvalidParquet(format!(
                "Path {:?} does not exist",
                path
            )));
        }
        let mut files = Vec::new();
        collect_local_parquet_files(&path, &mut files, max_files)?;
        return Ok(files);
    }

    let lower = trimmed.to_ascii_lowercase();
    let scheme = if lower.starts_with("r2://") {
        "r2://"
    } else if lower.starts_with("s3a://") {
        "s3a://"
    } else if lower.starts_with("s3://") {
        "s3://"
    } else {
        return Ok(vec![trimmed.to_string()]);
    };

    if ends_with_parquet(trimmed) {
        return Ok(vec![trimmed.to_string()]);
    }

    let rest = &trimmed[scheme.len()..];
    let (bucket, prefix) = match rest.split_once('/') {
        Some((b, p)) => (b.to_string(), p.to_string()),
        None => (rest.to_string(), String::new()),
    };
    if bucket.is_empty() {
        return Err(FooterError::UnsupportedUri(format!(
            "Missing bucket in '{}'",
            trimmed
        )));
    }
    let s3 = s3_client.ok_or_else(|| {
        FooterError::UnsupportedUri("S3 client required to list remote Parquet files".into())
    })?;

    let mut out = Vec::new();
    let mut continuation: Option<String> = None;
    loop {
        let mut req = s3.list_objects_v2().bucket(&bucket);
        if !prefix.is_empty() {
            req = req.prefix(&prefix);
        }
        if let Some(tok) = continuation.take() {
            req = req.continuation_token(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| FooterError::S3Error(format!("{:?}", e)))?;
        for obj in resp.contents() {
            if max_files.is_some_and(|cap| out.len() >= cap) {
                break;
            }
            if let Some(key) = obj.key()
                && ends_with_parquet(key)
                && !key.contains(".holonomy_reencrypt.tmp")
            {
                out.push(format!("{}{}/{}", scheme, bucket, key));
            }
        }
        if max_files.is_some_and(|cap| out.len() >= cap) {
            break;
        }
        if resp.is_truncated().unwrap_or(false) {
            continuation = resp.next_continuation_token().map(str::to_string);
            if continuation.is_none() {
                break;
            }
        } else {
            break;
        }
    }
    out.sort();
    Ok(out)
}
