// @trace TASK-123
use crate::ingestion::s3_client::{IngestionError, IngestionProvider};
use bytes::Bytes;
use parquet::file::metadata::ParquetMetaData;
use parquet::file::metadata::ParquetMetaDataReader;
use std::ops::Range;
use std::path::PathBuf;

/// Decodes `%XX` percent-encoded sequences in a UTF-8 URI path component.
fn percent_decode_utf8(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(format!("Truncated percent-encoding in '{}'", input));
            }
            let hex = &input[i + 1..i + 3];
            let byte = u8::from_str_radix(hex, 16)
                .map_err(|_| format!("Invalid percent-encoding '%{}' in '{}'", hex, input))?;
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|e| format!("Invalid UTF-8 in percent-decoded URI '{}': {}", input, e))
}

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
            let decoded = percent_decode_utf8(rest)?;
            return Ok(PathBuf::from(decoded));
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

pub(crate) fn is_local_uri_or_path(value: &str) -> bool {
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

/// Deletes a local file by `file://` URI or path. Succeeds if the file is already absent.
/// Rejects empty URIs. Callers handling untrusted paths must enforce directory confinement.
pub fn delete_local_file(uri: &str) -> Result<(), IngestionError> {
    if uri.trim().is_empty() {
        return Err(IngestionError::ParseFailed(
            "Cannot delete empty local file URI".to_string(),
        ));
    }
    let path = file_uri_to_local_path(uri).map_err(IngestionError::ParseFailed)?;
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(IngestionError::ParseFailed(format!(
            "Failed to delete local file {:?}: {}",
            path, e
        ))),
    }
}

/// Atomically replaces `dest_uri` with `staged_uri` using `std::fs::rename`.
/// Requires both paths to reside on the same filesystem (`EXDEV` fails) and rejects symlinks.
pub fn atomic_replace_local_file(staged_uri: &str, dest_uri: &str) -> Result<(), IngestionError> {
    if staged_uri.trim().is_empty() || dest_uri.trim().is_empty() {
        return Err(IngestionError::ParseFailed(
            "Staged and destination local file URIs must be non-empty".to_string(),
        ));
    }
    let staged = file_uri_to_local_path(staged_uri).map_err(IngestionError::ParseFailed)?;
    let dest = file_uri_to_local_path(dest_uri).map_err(IngestionError::ParseFailed)?;
    if staged == dest {
        return Err(IngestionError::ParseFailed(format!(
            "Refusing to replace {:?} with itself",
            dest
        )));
    }
    let meta = std::fs::symlink_metadata(&staged).map_err(|e| {
        IngestionError::ParseFailed(format!("Failed to stat staged file {:?}: {}", staged, e))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(IngestionError::ParseFailed(format!(
            "Staged path {:?} must be a regular non-symlink file",
            staged
        )));
    }
    if let Ok(dest_meta) = std::fs::symlink_metadata(&dest)
        && dest_meta.is_dir()
    {
        return Err(IngestionError::ParseFailed(format!(
            "Destination path {:?} is a directory",
            dest
        )));
    }
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            IngestionError::ParseFailed(format!(
                "Failed to create destination directory {:?}: {}",
                parent, e
            ))
        })?;
    }
    std::fs::rename(&staged, &dest).map_err(|e| {
        IngestionError::ParseFailed(format!(
            "Failed to atomically replace {:?} with {:?}: {}",
            dest, staged, e
        ))
    })
}

pub struct LocalFileProvider;

#[async_trait::async_trait]
impl IngestionProvider for LocalFileProvider {
    async fn fetch_byte_range(
        &self,
        url: &str,
        range: Range<usize>,
    ) -> Result<Bytes, IngestionError> {
        if range.end < range.start {
            return Err(IngestionError::ParseFailed(format!(
                "Invalid byte range {}..{} for '{}'",
                range.start, range.end, url
            )));
        }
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
        assert_eq!(
            file_uri_to_local_path("file://%2e%2e/secret.parquet").unwrap(),
            PathBuf::from("../secret.parquet")
        );
        assert_eq!(
            file_uri_to_local_path("file://dir%20with%20spaces/a.parquet").unwrap(),
            PathBuf::from("dir with spaces/a.parquet")
        );
        assert!(file_uri_to_local_path("file://bad%ZZ.parquet").is_err());
        assert!(file_uri_to_local_path("s3://bucket/key.parquet").is_err());
    }

    #[tokio::test]
    async fn test_fetch_byte_range_rejects_inverted_range() {
        let provider = LocalFileProvider;
        let err = provider
            .fetch_byte_range(
                "file:///tmp/does_not_matter.parquet",
                std::ops::Range { start: 10, end: 4 },
            )
            .await
            .unwrap_err();
        assert!(format!("{:?}", err).contains("Invalid byte range"));
    }

    #[test]
    fn test_atomic_replace_and_delete_local_file() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("staged.tmp");
        let dest = dir.path().join("nested/final.parquet");
        std::fs::write(&staged, b"new-bytes").unwrap();

        let staged_uri = format!("file://{}", staged.display());
        let dest_uri = format!("file://{}", dest.display());

        atomic_replace_local_file(&staged_uri, &dest_uri).unwrap();
        assert!(!staged.exists());
        assert_eq!(std::fs::read(&dest).unwrap(), b"new-bytes");

        delete_local_file(&dest_uri).unwrap();
        assert!(!dest.exists());
        // Deleting an already-absent file is idempotent.
        delete_local_file(&dest_uri).unwrap();
    }
}
