use crate::crypto::pkmt1::{self, KeyMaterialFormat};
use crate::ingestion::local_file_provider::{file_uri_to_local_path, is_local_uri_or_path};
use crate::ingestion::s3_client::parse_s3_bucket_key;
use crate::manager::sidecar::SidecarMetadata;
use crate::schema::footer::{
    FooterError, fetch_raw_parquet_footer, list_parquet_uris, path_to_file_uri,
};
use aws_sdk_s3::Client as S3Client;
use parquet::file::column_crypto_metadata::ColumnCryptoMetaData;
use parquet::file::metadata::ParquetMetaDataReader;
use reqwest::Client as ReqwestClient;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// Reported key metadata format for an encrypted footer or column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyBoundaryFormat {
    HolonomyV1,
    HolonomyV2,
    Pkmt1,
    Plaintext,
    Unknown,
}

impl KeyBoundaryFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            KeyBoundaryFormat::HolonomyV1 => "holonomy_v1",
            KeyBoundaryFormat::HolonomyV2 => "holonomy_v2",
            KeyBoundaryFormat::Pkmt1 => "pkmt1",
            KeyBoundaryFormat::Plaintext => "plaintext",
            KeyBoundaryFormat::Unknown => "unknown",
        }
    }

    pub fn to_pkmt1_format(&self) -> KeyMaterialFormat {
        match self {
            KeyBoundaryFormat::Pkmt1 => KeyMaterialFormat::Pkmt1,
            _ => KeyMaterialFormat::Holonomy,
        }
    }
}

/// Metadata-only key boundary description for one Parquet column.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnKeyBoundary {
    pub column_name: String,
    pub encrypted: bool,
    pub key_format: KeyBoundaryFormat,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub master_key_id: Option<String>,
    pub encrypted_with_footer_key: bool,
    pub opaque: bool,
    #[serde(skip_serializing, skip_deserializing)]
    pub wrapped_dek_b64: Option<String>,
    #[serde(skip_serializing, skip_deserializing)]
    pub aad: Option<BTreeMap<String, String>>,
}

/// Metadata-only key boundary report for one Parquet file (never contains plaintext DEKs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileKeyBoundaryReport {
    pub file_uri: String,
    pub encrypted_footer: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footer_key_format: Option<KeyBoundaryFormat>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footer_master_key_id: Option<String>,
    #[serde(skip_serializing, skip_deserializing)]
    pub footer_wrapped_dek_b64: Option<String>,
    #[serde(skip_serializing, skip_deserializing)]
    pub footer_aad: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sidecar_uri: Option<String>,
    pub columns: Vec<ColumnKeyBoundary>,
}

struct ParsedBoundaryMeta {
    key_format: KeyBoundaryFormat,
    master_key_id: Option<String>,
    wrapped_dek_b64: Option<String>,
    aad: Option<BTreeMap<String, String>>,
}

fn classify_raw_key_metadata(raw: &[u8]) -> ParsedBoundaryMeta {
    let Ok(parsed) = pkmt1::parse_key_material(raw) else {
        return ParsedBoundaryMeta {
            key_format: KeyBoundaryFormat::Unknown,
            master_key_id: None,
            wrapped_dek_b64: None,
            aad: None,
        };
    };
    let key_format = match parsed.format {
        KeyMaterialFormat::Pkmt1 => KeyBoundaryFormat::Pkmt1,
        KeyMaterialFormat::Holonomy => {
            if parsed.master_key_id.is_some() {
                KeyBoundaryFormat::HolonomyV2
            } else {
                KeyBoundaryFormat::HolonomyV1
            }
        }
    };
    ParsedBoundaryMeta {
        key_format,
        master_key_id: parsed.master_key_id,
        wrapped_dek_b64: Some(parsed.wrapped_dek_b64),
        aad: parsed.aad,
    }
}

// --- Minimal bounds-checked Thrift Compact Protocol binary field reader ---
struct CompactReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> CompactReader<'a> {
    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_varint(&mut self) -> Option<u64> {
        let mut shift = 0u32;
        let mut out = 0u64;
        loop {
            let b = self.read_u8()?;
            if shift == 63 && (b & 0x7f) > 1 {
                return None;
            }
            out |= u64::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Some(out);
            }
            shift += 7;
            if shift >= 64 {
                return None;
            }
        }
    }

    fn read_zigzag_i16(&mut self) -> Option<i16> {
        let n = self.read_varint()?;
        let signed = ((n >> 1) as i64) ^ -((n & 1) as i64);
        i16::try_from(signed).ok()
    }

    fn read_binary(&mut self) -> Option<Vec<u8>> {
        let len = usize::try_from(self.read_varint()?).ok()?;
        let end = self.pos.checked_add(len)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(slice.to_vec())
    }

    fn skip_value(&mut self, compact_type: u8, depth: usize, in_container: bool) -> Option<()> {
        if depth > 16 {
            return None;
        }
        match compact_type {
            1 | 2 => {
                // In Thrift Compact Protocol, BOOL struct fields carry their value in the header
                // (0 payload bytes), whereas BOOL elements inside LIST/SET/MAP occupy 1 byte.
                if in_container {
                    self.read_u8()?;
                }
                Some(())
            }
            3 => {
                self.read_u8()?;
                Some(())
            }
            4..=6 => {
                self.read_varint()?;
                Some(())
            }
            7 => {
                self.pos = self.pos.checked_add(8)?;
                (self.pos <= self.buf.len()).then_some(())
            }
            8 => {
                let len = usize::try_from(self.read_varint()?).ok()?;
                self.pos = self.pos.checked_add(len)?;
                (self.pos <= self.buf.len()).then_some(())
            }
            9 | 10 => {
                let header = self.read_u8()?;
                let elem_type = header & 0x0f;
                let mut count = usize::from((header >> 4) & 0x0f);
                if count == 15 {
                    count = usize::try_from(self.read_varint()?).ok()?;
                }
                if count > self.buf.len().saturating_sub(self.pos) {
                    return None;
                }
                for _ in 0..count {
                    self.skip_value(elem_type, depth + 1, true)?;
                }
                Some(())
            }
            11 => {
                let count = usize::try_from(self.read_varint()?).ok()?;
                if count > 0 {
                    let kv = self.read_u8()?;
                    let k_type = (kv >> 4) & 0x0f;
                    let v_type = kv & 0x0f;
                    if count > self.buf.len().saturating_sub(self.pos) / 2 {
                        return None;
                    }
                    for _ in 0..count {
                        self.skip_value(k_type, depth + 1, true)?;
                        self.skip_value(v_type, depth + 1, true)?;
                    }
                }
                Some(())
            }
            12 => self.skip_struct(depth + 1),
            13 => {
                self.pos = self.pos.checked_add(16)?;
                (self.pos <= self.buf.len()).then_some(())
            }
            _ => None,
        }
    }

    fn skip_struct(&mut self, depth: usize) -> Option<()> {
        if depth > 16 {
            return None;
        }
        loop {
            let header = self.read_u8()?;
            if header == 0 {
                return Some(());
            }
            let field_delta = (header >> 4) & 0x0f;
            let field_type = header & 0x0f;
            if field_delta == 0 {
                let _ = self.read_zigzag_i16()?;
            }
            self.skip_value(field_type, depth + 1, false)?;
        }
    }
}

/// Extracts top-level Thrift Compact Protocol binary field `target_field_id` without decoding
/// unrelated fields or touching any KMS provider.
///
/// Used for `FileMetaData.footer_signing_key_metadata` (field 9 in `PAR1`) and
/// `FileCryptoMetaData.key_metadata` (field 2 in `PARE`).
pub(crate) fn extract_thrift_binary_field(buf: &[u8], target_field_id: i16) -> Option<Vec<u8>> {
    let mut reader = CompactReader { buf, pos: 0 };
    let mut prev_id = 0i16;
    loop {
        let header = reader.read_u8()?;
        if header == 0 {
            return None;
        }
        let field_delta = (header >> 4) & 0x0f;
        let field_type = header & 0x0f;
        let field_id = if field_delta == 0 {
            reader.read_zigzag_i16()?
        } else {
            prev_id.checked_add(i16::from(field_delta))?
        };
        prev_id = field_id;
        if field_id == target_field_id && field_type == 8 {
            return reader.read_binary();
        }
        reader.skip_value(field_type, 1, false)?;
    }
}

pub(crate) fn sidecar_uri_for_parquet(parquet_uri: &str) -> Option<String> {
    let trimmed = parquet_uri.trim();
    if is_local_uri_or_path(trimmed) {
        let path = file_uri_to_local_path(trimmed).ok()?;
        let parent = path.parent()?;
        Some(path_to_file_uri(&parent.join("_holonomy_keys.json")))
    } else if let Some((dir, _)) = trimmed.rsplit_once('/') {
        let after_scheme = dir.split_once("://").map(|(_, rest)| rest).unwrap_or(dir);
        if after_scheme.is_empty() {
            return None;
        }
        Some(format!("{}/_holonomy_keys.json", dir))
    } else {
        None
    }
}

async fn load_sidecar_if_present(
    s3_client: Option<&S3Client>,
    parquet_uri: &str,
) -> Option<(String, SidecarMetadata)> {
    let sidecar_uri = sidecar_uri_for_parquet(parquet_uri)?;
    if is_local_uri_or_path(&sidecar_uri) {
        let path = file_uri_to_local_path(&sidecar_uri).ok()?;
        let content = std::fs::read_to_string(&path).ok()?;
        match serde_json::from_str::<SidecarMetadata>(&content) {
            Ok(parsed) => return Some((sidecar_uri, parsed)),
            Err(e) => {
                eprintln!(
                    "WARNING: Ignoring corrupt sidecar metadata at '{}': {}",
                    sidecar_uri, e
                );
                return None;
            }
        }
    }
    let s3 = s3_client?;
    let (bucket, key) = parse_s3_bucket_key(&sidecar_uri).ok()?;
    let resp = s3.get_object().bucket(bucket).key(key).send().await.ok()?;
    let bytes = resp.body.collect().await.ok()?.into_bytes();
    match serde_json::from_slice::<SidecarMetadata>(&bytes) {
        Ok(parsed) => Some((sidecar_uri, parsed)),
        Err(e) => {
            eprintln!(
                "WARNING: Ignoring corrupt sidecar metadata at '{}': {}",
                sidecar_uri, e
            );
            None
        }
    }
}

/// Inspects one Parquet file's encryption key boundaries from trailing footer bytes and optional
/// sibling `_holonomy_keys.json` sidecar with **zero KMS calls** and **zero row downloads**.
pub async fn inspect_file_key_boundaries(
    s3_client: Option<&S3Client>,
    reqwest_client: Option<&ReqwestClient>,
    uri: &str,
) -> Result<FileKeyBoundaryReport, FooterError> {
    let raw = fetch_raw_parquet_footer(s3_client, reqwest_client, uri).await?;
    let sidecar = load_sidecar_if_present(s3_client, uri).await;
    let sidecar_uri = sidecar.as_ref().map(|(u, _)| u.clone());
    let mut sidecar_by_col: HashMap<String, &crate::manager::sidecar::SidecarKeyEntry> =
        HashMap::new();
    if let Some((_, ref meta)) = sidecar {
        for entry in &meta.keys {
            sidecar_by_col.insert(entry.column.to_ascii_lowercase(), entry);
        }
    }

    if raw.is_encrypted_footer {
        // In PARE, the trailing `metadata_len` bytes hold plaintext `FileCryptoMetaData`
        // (field 2 = `key_metadata`), while the `FileMetaData` (schema & columns) is encrypted.
        let payload_len = raw.footer_bytes.len().saturating_sub(8);
        let crypto_meta_slice = &raw.footer_bytes[..payload_len];
        let footer_key_raw = extract_thrift_binary_field(crypto_meta_slice, 2);
        let parsed = footer_key_raw
            .as_deref()
            .map(classify_raw_key_metadata)
            .unwrap_or(ParsedBoundaryMeta {
                key_format: KeyBoundaryFormat::Unknown,
                master_key_id: None,
                wrapped_dek_b64: None,
                aad: None,
            });
        let footer_sidecar = sidecar_by_col.get("__footer__").copied();
        let footer_master_key_id = parsed
            .master_key_id
            .or_else(|| footer_sidecar.and_then(|e| e.master_key_id.clone()));
        let footer_wrapped_dek_b64 = parsed
            .wrapped_dek_b64
            .or_else(|| footer_sidecar.map(|e| e.wrapped_dek.clone()));
        let footer_aad = parsed
            .aad
            .or_else(|| footer_sidecar.and_then(|e| e.aad.clone()));
        return Ok(FileKeyBoundaryReport {
            file_uri: uri.to_string(),
            encrypted_footer: true,
            footer_key_format: Some(parsed.key_format),
            footer_master_key_id,
            footer_wrapped_dek_b64,
            footer_aad,
            sidecar_uri,
            columns: vec![ColumnKeyBoundary {
                column_name: "<encrypted_footer_columns>".to_string(),
                encrypted: true,
                key_format: parsed.key_format,
                master_key_id: None,
                encrypted_with_footer_key: true,
                opaque: true,
                wrapped_dek_b64: None,
                aad: None,
            }],
        });
    }

    // PAR1: extract optional footer key metadata (field 9 of FileMetaData) before Parquet parse.
    let payload_len = raw.footer_bytes.len().saturating_sub(8);
    let thrift_slice = &raw.footer_bytes[..payload_len];
    let footer_parsed = extract_thrift_binary_field(thrift_slice, 9)
        .as_deref()
        .map(classify_raw_key_metadata);

    let metadata = ParquetMetaDataReader::new().parse_and_finish(&raw.footer_bytes)?;
    let schema_descr = metadata.file_metadata().schema_descr();
    let num_cols = schema_descr.num_columns();
    let mut columns = Vec::with_capacity(num_cols);

    for idx in 0..num_cols {
        let col_descr = schema_descr.column(idx);
        let col_name = col_descr.name().to_string();
        let col_path = col_descr.path().string();
        let crypto_meta = metadata
            .row_groups()
            .iter()
            .find_map(|rg| (idx < rg.num_columns()).then(|| rg.column(idx).crypto_metadata()))
            .flatten();

        let sidecar_entry = sidecar_by_col
            .get(&col_path.to_ascii_lowercase())
            .or_else(|| {
                if col_path.contains('.') {
                    None
                } else {
                    sidecar_by_col.get(&col_name.to_ascii_lowercase())
                }
            })
            .copied();
        match crypto_meta {
            Some(ColumnCryptoMetaData::ENCRYPTION_WITH_FOOTER_KEY) => {
                let fmt = footer_parsed
                    .as_ref()
                    .map(|p| p.key_format)
                    .unwrap_or(KeyBoundaryFormat::Unknown);
                let kid = footer_parsed
                    .as_ref()
                    .and_then(|p| p.master_key_id.clone())
                    .or_else(|| sidecar_entry.and_then(|e| e.master_key_id.clone()));
                let wrapped = footer_parsed
                    .as_ref()
                    .and_then(|p| p.wrapped_dek_b64.clone())
                    .or_else(|| sidecar_entry.map(|e| e.wrapped_dek.clone()));
                let aad = footer_parsed
                    .as_ref()
                    .and_then(|p| p.aad.clone())
                    .or_else(|| sidecar_entry.and_then(|e| e.aad.clone()));
                columns.push(ColumnKeyBoundary {
                    column_name: col_name,
                    encrypted: true,
                    key_format: fmt,
                    master_key_id: kid,
                    encrypted_with_footer_key: true,
                    opaque: false,
                    wrapped_dek_b64: wrapped,
                    aad,
                });
            }
            Some(ColumnCryptoMetaData::ENCRYPTION_WITH_COLUMN_KEY(meta)) => {
                let parsed = meta
                    .key_metadata
                    .as_deref()
                    .map(classify_raw_key_metadata)
                    .unwrap_or(ParsedBoundaryMeta {
                        key_format: KeyBoundaryFormat::Unknown,
                        master_key_id: None,
                        wrapped_dek_b64: None,
                        aad: None,
                    });
                let kid = parsed
                    .master_key_id
                    .or_else(|| sidecar_entry.and_then(|e| e.master_key_id.clone()));
                let wrapped = parsed
                    .wrapped_dek_b64
                    .or_else(|| sidecar_entry.map(|e| e.wrapped_dek.clone()));
                let aad = parsed
                    .aad
                    .or_else(|| sidecar_entry.and_then(|e| e.aad.clone()));
                columns.push(ColumnKeyBoundary {
                    column_name: col_name,
                    encrypted: true,
                    key_format: parsed.key_format,
                    master_key_id: kid,
                    encrypted_with_footer_key: false,
                    opaque: false,
                    wrapped_dek_b64: wrapped,
                    aad,
                });
            }
            None => {
                columns.push(ColumnKeyBoundary {
                    column_name: col_name,
                    encrypted: false,
                    key_format: KeyBoundaryFormat::Plaintext,
                    master_key_id: None,
                    encrypted_with_footer_key: false,
                    opaque: false,
                    wrapped_dek_b64: None,
                    aad: None,
                });
            }
        }
    }

    Ok(FileKeyBoundaryReport {
        file_uri: uri.to_string(),
        encrypted_footer: false,
        footer_key_format: footer_parsed.as_ref().map(|p| p.key_format),
        footer_master_key_id: footer_parsed.as_ref().and_then(|p| p.master_key_id.clone()),
        footer_wrapped_dek_b64: footer_parsed
            .as_ref()
            .and_then(|p| p.wrapped_dek_b64.clone()),
        footer_aad: footer_parsed.as_ref().and_then(|p| p.aad.clone()),
        sidecar_uri,
        columns,
    })
}

/// Inspects key boundaries for a single file or up to 50 sampled Parquet files under a directory prefix.
pub async fn inspect_key_boundaries(
    s3_client: Option<&S3Client>,
    reqwest_client: Option<&ReqwestClient>,
    uri: &str,
) -> Result<Vec<FileKeyBoundaryReport>, FooterError> {
    let uris = list_parquet_uris(s3_client, uri, Some(50)).await?;
    if uris.is_empty() {
        return Err(FooterError::InvalidParquet(format!(
            "No parquet files found at '{}'",
            uri
        )));
    }
    let mut reports = Vec::with_capacity(uris.len());
    for file_uri in uris {
        reports.push(inspect_file_key_boundaries(s3_client, reqwest_client, &file_uri).await?);
    }
    Ok(reports)
}

#[cfg(test)]
mod tests {
    use super::extract_thrift_binary_field;

    #[test]
    fn test_thrift_skips_container_bools_and_reads_target_binary() {
        // Field 1: LIST of BOOL (elem_type=1, count=3 -> 0x31), followed by 3 x 1-byte bools.
        // Field 2: BINARY ("ok") -> delta=1, type=8 -> 0x18, len=2, b"ok".
        let buf = [0x19, 0x31, 0x01, 0x02, 0x01, 0x18, 0x02, b'o', b'k', 0x00];
        assert_eq!(extract_thrift_binary_field(&buf, 2), Some(b"ok".to_vec()));
    }

    #[test]
    fn test_thrift_rejects_varint_overflow_and_dos_container_count() {
        // 10th byte with bits > 1 (0x02) must return None instead of silently truncating.
        let overflow_varint = [
            0x15, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02, 0x00,
        ];
        assert_eq!(extract_thrift_binary_field(&overflow_varint, 2), None);

        // LIST<BOOL> claiming count=1_000_000 on a 6-byte buffer must fail fast without looping.
        let dos_list = [0x19, 0xf1, 0xc0, 0x84, 0x3d, 0x00];
        assert_eq!(extract_thrift_binary_field(&dos_list, 2), None);
    }

    #[test]
    fn test_thrift_rejects_excessive_nesting_and_truncated_buffers() {
        // 20 nested structs (> depth cap 16).
        let mut nested = vec![0x1c; 20];
        nested.extend_from_slice(&[0x00; 20]);
        assert_eq!(extract_thrift_binary_field(&nested, 2), None);

        // Truncated binary length.
        let truncated = [0x28, 0x10, b'a', b'b'];
        assert_eq!(extract_thrift_binary_field(&truncated, 2), None);
    }
}
