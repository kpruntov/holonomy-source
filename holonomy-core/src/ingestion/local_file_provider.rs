// @trace TASK-123
use crate::ingestion::s3_client::{IngestionError, IngestionProvider};
use bytes::Bytes;
use parquet::file::metadata::ParquetMetaData;
use parquet::file::metadata::ParquetMetaDataReader;
use std::ops::Range;
use std::path::PathBuf;

/// Converts a `file://` URI (handling percent-encoding, `localhost`, and relative paths) or bare local path into a `PathBuf`.
pub fn file_uri_to_local_path(uri: &str) -> Result<PathBuf, String> {
    let trimmed = uri.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("file://") {
        let rest = &trimmed[7..];
        if rest.is_empty() {
            return Err(format!(
                "Cannot map empty file:// URI '{}' to local filesystem path",
                trimmed
            ));
        }
        if rest.starts_with('/')
            || (rest.len() >= 10 && rest[..10].eq_ignore_ascii_case("localhost/"))
        {
            let parsed = reqwest::Url::parse(trimmed)
                .map_err(|e| format!("Invalid file:// URI '{}': {}", trimmed, e))?;
            return parsed.to_file_path().map_err(|()| {
                format!(
                    "Cannot map file:// URI '{}' to local filesystem path",
                    trimmed
                )
            });
        }
        if !rest.contains("://") {
            return Ok(PathBuf::from(rest));
        }
        return Err(format!(
            "Cannot map file:// URI '{}' to local filesystem path",
            trimmed
        ));
    }
    if trimmed.contains("://") {
        return Err(format!("Unsupported local URI scheme in '{}'", trimmed));
    }
    Ok(PathBuf::from(trimmed))
}

fn is_local_uri_or_path(value: &str) -> bool {
    let trimmed = value.trim();
    (trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("file://")) || !trimmed.contains("://")
}

/// Compares two data file references, canonicalizing percent-encoded `file://` URIs against raw local paths.
pub fn data_file_paths_match(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    if is_local_uri_or_path(a)
        && is_local_uri_or_path(b)
        && let (Ok(pa), Ok(pb)) = (file_uri_to_local_path(a), file_uri_to_local_path(b))
    {
        return pa == pb;
    }
    false
}

pub struct LocalFileProvider;

#[async_trait::async_trait]
impl IngestionProvider for LocalFileProvider {
    async fn fetch_byte_range(
        &self,
        url: &str,
        range: Range<usize>,
    ) -> Result<Bytes, IngestionError> {
        let path = file_uri_to_local_path(url).map_err(IngestionError::ParseFailed)?;
        let mut file =
            std::fs::File::open(path).map_err(|e| IngestionError::ParseFailed(e.to_string()))?;
        use std::io::{Read, Seek, SeekFrom};
        file.seek(SeekFrom::Start(range.start as u64))
            .map_err(|e| IngestionError::ParseFailed(e.to_string()))?;
        let mut buf = vec![0u8; range.end - range.start];
        file.read_exact(&mut buf)
            .map_err(|e| IngestionError::ParseFailed(e.to_string()))?;
        Ok(Bytes::from(buf))
    }

    async fn fetch_entire_file(&self, url: &str) -> Result<Bytes, IngestionError> {
        let path = file_uri_to_local_path(url).map_err(IngestionError::ParseFailed)?;
        let bytes = std::fs::read(path).map_err(|e| IngestionError::ParseFailed(e.to_string()))?;
        Ok(Bytes::from(bytes))
    }

    async fn fetch_multiple_ranges(
        &self,
        url: &str,
        ranges: Vec<Range<usize>>,
    ) -> Result<Vec<Bytes>, IngestionError> {
        let mut res = Vec::with_capacity(ranges.len());
        for r in ranges {
            res.push(self.fetch_byte_range(url, r).await?);
        }
        Ok(res)
    }

    async fn fetch_parquet_metadata(
        &self,
        url: &str,
        decryption_props: Option<parquet::encryption::decrypt::FileDecryptionProperties>,
    ) -> Result<ParquetMetaData, IngestionError> {
        let path = file_uri_to_local_path(url).map_err(IngestionError::ParseFailed)?;
        let file =
            std::fs::File::open(path).map_err(|e| IngestionError::ParseFailed(e.to_string()))?;
        let mut builder = ParquetMetaDataReader::new();
        if let Some(props) = decryption_props {
            builder = builder.with_decryption_properties(Some(std::sync::Arc::new(props)));
        }
        Ok(builder
            .parse_and_finish(&file)
            .map_err(IngestionError::Parquet)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_file_uri_percent_decoding_and_matching() {
        let decoded =
            file_uri_to_local_path("file:///tmp/my%20warehouse/data/part%231.parquet").unwrap();
        assert_eq!(
            decoded,
            PathBuf::from("/tmp/my warehouse/data/part#1.parquet")
        );
        assert!(data_file_paths_match(
            "/tmp/my warehouse/data/part#1.parquet",
            "file:///tmp/my%20warehouse/data/part%231.parquet"
        ));
        assert!(data_file_paths_match(
            "file://localhost/tmp/a%20b.parquet",
            "file:///tmp/a%20b.parquet"
        ));
        assert_eq!(
            file_uri_to_local_path("file://users_encrypted.parquet").unwrap(),
            PathBuf::from("users_encrypted.parquet")
        );
        assert!(file_uri_to_local_path("s3://bucket/key.parquet").is_err());
    }
}
