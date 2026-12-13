use crate::table::TableError;
use roaring::RoaringTreemap;
use serde::Deserialize;
use std::collections::HashMap;
use std::io::Cursor;

const PUFFIN_MAGIC: &[u8; 4] = b"PFA1";
const DV_BLOB_MAGIC: &[u8; 4] = &[0xD1, 0xD3, 0x39, 0x64];
const DV_BLOB_TYPE: &str = "deletion-vector-v1";
const FOOTER_FLAG_COMPRESSED: u8 = 0x01;

#[derive(Debug, Deserialize)]
struct PuffinFooter {
    #[serde(default)]
    blobs: Vec<PuffinBlobMetadata>,
}

#[derive(Debug, Deserialize)]
struct PuffinBlobMetadata {
    #[serde(rename = "type")]
    blob_type: String,
    offset: u64,
    length: u64,
    #[serde(rename = "compression-codec", default)]
    compression_codec: Option<String>,
    #[serde(default)]
    properties: HashMap<String, String>,
}

/// Parses a single Iceberg v3 `deletion-vector-v1` binary blob:
/// `[bitmap_data_len: u32 BE][0xD1,0xD3,0x39,0x64][Roaring64][crc32: u32 BE]`.
pub fn parse_deletion_vector_blob(blob_bytes: &[u8]) -> Result<RoaringTreemap, TableError> {
    if blob_bytes.len() < 12 {
        return Err(TableError::CorruptDeletionVector(format!(
            "Deletion vector blob too short ({} bytes)",
            blob_bytes.len()
        )));
    }

    let bitmap_data_len = u32::from_be_bytes(blob_bytes[0..4].try_into().unwrap()) as usize;
    if bitmap_data_len < 4 {
        return Err(TableError::CorruptDeletionVector(format!(
            "Invalid bitmapDataLength {} (expected >= 4)",
            bitmap_data_len
        )));
    }

    let crc_offset = 4usize
        .checked_add(bitmap_data_len)
        .ok_or_else(|| TableError::CorruptDeletionVector("Blob length overflow".to_string()))?;
    let total_needed = crc_offset
        .checked_add(4)
        .ok_or_else(|| TableError::CorruptDeletionVector("Blob CRC offset overflow".to_string()))?;
    if total_needed != blob_bytes.len() {
        return Err(TableError::CorruptDeletionVector(format!(
            "Deletion vector blob size mismatch: expected {} bytes, got {}",
            total_needed,
            blob_bytes.len()
        )));
    }

    let payload = &blob_bytes[4..crc_offset];
    if &payload[0..4] != DV_BLOB_MAGIC {
        return Err(TableError::CorruptDeletionVector(format!(
            "Invalid deletion vector magic {:02X?}",
            &payload[0..4]
        )));
    }

    let expected_crc = u32::from_be_bytes(blob_bytes[crc_offset..total_needed].try_into().unwrap());
    let actual_crc = crc32fast::hash(payload);
    if actual_crc != expected_crc {
        return Err(TableError::CorruptDeletionVector(format!(
            "CRC32 mismatch: expected {:#010x}, computed {:#010x}",
            expected_crc, actual_crc
        )));
    }

    let mut cursor = Cursor::new(&payload[4..]);
    let bitmap = RoaringTreemap::deserialize_from(&mut cursor).map_err(|e| {
        TableError::CorruptDeletionVector(format!("Failed decoding RoaringTreemap: {}", e))
    })?;
    if cursor.position() as usize != payload.len() - 4 {
        return Err(TableError::CorruptDeletionVector(format!(
            "Trailing unconsumed bytes in RoaringTreemap payload ({} != {})",
            cursor.position(),
            payload.len() - 4
        )));
    }
    Ok(bitmap)
}

/// Parses an entire Apache Iceberg Puffin file and unions all `deletion-vector-v1` blobs
/// matching `referenced_data_file` (or all DV blobs when `referenced_data_file` is `None`).
pub fn parse_puffin_file_dvs(
    puffin_bytes: &[u8],
    referenced_data_file: Option<&str>,
) -> Result<RoaringTreemap, TableError> {
    let len = puffin_bytes.len();
    if len < 20 {
        return Err(TableError::CorruptDeletionVector(format!(
            "Puffin file too small ({} bytes)",
            len
        )));
    }

    if &puffin_bytes[0..4] != PUFFIN_MAGIC || &puffin_bytes[len - 4..len] != PUFFIN_MAGIC {
        return Err(TableError::CorruptDeletionVector(
            "Invalid Puffin header/footer magic bytes (expected PFA1)".to_string(),
        ));
    }

    let flags = u32::from_le_bytes(puffin_bytes[len - 8..len - 4].try_into().unwrap());
    if (flags & u32::from(FOOTER_FLAG_COMPRESSED)) != 0 {
        return Err(TableError::UnsupportedPuffinFeature(
            "Compressed Puffin footers are not supported".to_string(),
        ));
    }
    if (flags & !u32::from(FOOTER_FLAG_COMPRESSED)) != 0 {
        return Err(TableError::UnsupportedPuffinFeature(format!(
            "Unknown Puffin footer flags {:#010x}",
            flags
        )));
    }

    let footer_size =
        u32::from_le_bytes(puffin_bytes[len - 12..len - 8].try_into().unwrap()) as usize;
    let footer_end = len - 12;
    let footer_start = footer_end.checked_sub(footer_size).ok_or_else(|| {
        TableError::CorruptDeletionVector("Puffin footer size exceeds file length".to_string())
    })?;
    if footer_start < 8 || &puffin_bytes[footer_start - 4..footer_start] != PUFFIN_MAGIC {
        return Err(TableError::CorruptDeletionVector(
            "Missing pre-footer Puffin magic (expected PFA1)".to_string(),
        ));
    }

    let footer: PuffinFooter = serde_json::from_slice(&puffin_bytes[footer_start..footer_end])
        .map_err(|e| {
            TableError::CorruptDeletionVector(format!("Invalid Puffin footer JSON: {}", e))
        })?;

    let mut combined = RoaringTreemap::new();
    for blob in footer.blobs {
        if blob.blob_type != DV_BLOB_TYPE {
            continue;
        }
        if let Some(codec) = blob.compression_codec.as_deref()
            && !codec.is_empty()
            && !codec.eq_ignore_ascii_case("none")
        {
            return Err(TableError::UnsupportedPuffinFeature(format!(
                "Unsupported Puffin blob compression codec '{}'",
                codec
            )));
        }

        if let Some(target_file) = referenced_data_file {
            match blob.properties.get("referenced-data-file") {
                Some(ref_file)
                    if crate::ingestion::local_file_provider::data_file_paths_match(
                        ref_file,
                        target_file,
                    ) => {}
                _ => continue,
            }
        }

        let offset = usize::try_from(blob.offset).map_err(|_| {
            TableError::CorruptDeletionVector("Puffin blob offset overflow".to_string())
        })?;
        let length = usize::try_from(blob.length).map_err(|_| {
            TableError::CorruptDeletionVector("Puffin blob length overflow".to_string())
        })?;
        let end = offset.checked_add(length).ok_or_else(|| {
            TableError::CorruptDeletionVector("Puffin blob range overflow".to_string())
        })?;
        if end > footer_start - 4 {
            return Err(TableError::CorruptDeletionVector(format!(
                "Puffin blob slice [{}..{}] overlaps footer at {}",
                offset,
                end,
                footer_start - 4
            )));
        }

        let blob_map = parse_deletion_vector_blob(&puffin_bytes[offset..end])?;
        combined |= blob_map;
    }

    Ok(combined)
}

/// Encodes a `RoaringTreemap` into an Iceberg v3 `deletion-vector-v1` blob with CRC32 checksum.
pub fn encode_deletion_vector_blob(positions: &RoaringTreemap) -> Result<Vec<u8>, TableError> {
    let mut payload = Vec::new();
    payload.extend_from_slice(DV_BLOB_MAGIC);
    positions.serialize_into(&mut payload).map_err(|e| {
        TableError::CorruptDeletionVector(format!("Failed serializing RoaringTreemap: {}", e))
    })?;

    let bitmap_data_len = u32::try_from(payload.len())
        .map_err(|_| TableError::CorruptDeletionVector("DV blob exceeds 4GiB".to_string()))?;
    let crc = crc32fast::hash(&payload);

    let mut blob = Vec::with_capacity(8 + payload.len());
    blob.extend_from_slice(&bitmap_data_len.to_be_bytes());
    blob.extend_from_slice(&payload);
    blob.extend_from_slice(&crc.to_be_bytes());
    Ok(blob)
}

/// Builds a minimal valid Puffin container holding one `deletion-vector-v1` blob
/// bound to `referenced_data_file`.
pub fn encode_puffin_file_with_dv(
    referenced_data_file: &str,
    positions: &RoaringTreemap,
) -> Result<Vec<u8>, TableError> {
    let blob = encode_deletion_vector_blob(positions)?;
    let offset = PUFFIN_MAGIC.len() as u64;
    let length = blob.len() as u64;

    let footer_json = serde_json::json!({
        "blobs": [
            {
                "type": DV_BLOB_TYPE,
                "fields": [2147483546i64],
                "snapshot-id": 1,
                "sequence-number": 1,
                "offset": offset,
                "length": length,
                "properties": {
                    "referenced-data-file": referenced_data_file,
                    "cardinality": positions.len().to_string()
                }
            }
        ]
    })
    .to_string()
    .into_bytes();

    let footer_size = u32::try_from(footer_json.len())
        .map_err(|_| TableError::CorruptDeletionVector("Puffin footer too large".to_string()))?;

    let mut out = Vec::with_capacity(4 + blob.len() + 4 + footer_json.len() + 12);
    out.extend_from_slice(PUFFIN_MAGIC);
    out.extend_from_slice(&blob);
    out.extend_from_slice(PUFFIN_MAGIC);
    out.extend_from_slice(&footer_json);
    out.extend_from_slice(&footer_size.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(PUFFIN_MAGIC);
    Ok(out)
}
