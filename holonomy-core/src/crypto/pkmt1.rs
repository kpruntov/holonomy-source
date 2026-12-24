use base64::Engine;
use std::collections::BTreeMap;
use thiserror::Error;

/// Key material serialization format embedded inside Parquet encryption metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyMaterialFormat {
    /// Holonomy native JSON envelope (`{"wrapped_dek": ..., "aad": ...}`).
    #[default]
    Holonomy,
    /// Apache Parquet standard KMS single-wrapping metadata (`keyMaterialType = "PKMT1"`).
    Pkmt1,
}

/// Decoded key material extracted from Parquet footer or column key metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedKeyMaterial {
    pub format: KeyMaterialFormat,
    pub wrapped_dek_b64: String,
    pub master_key_id: Option<String>,
    pub aad: Option<BTreeMap<String, String>>,
    pub is_footer_key: Option<bool>,
}

/// Errors produced when parsing Parquet key metadata envelopes.
#[derive(Error, Debug, PartialEq, Eq)]
pub enum KeyMaterialError {
    #[error("Key metadata is not valid UTF-8: {0}")]
    InvalidUtf8(String),
    #[error(
        "Unsupported PKMT1 doubleWrapping=true key material: only single-wrapped DEKs (doubleWrapping=false) are supported"
    )]
    UnsupportedDoubleWrapping,
    #[error(
        "Unsupported PKMT1 internalStorage=false: only internal key material storage is supported"
    )]
    UnsupportedExternalStorage,
    #[error("Missing required key material field '{0}'")]
    MissingField(&'static str),
    #[error("Invalid key material JSON: {0}")]
    InvalidJson(String),
}

/// Parses Parquet footer or column `key_metadata` in Holonomy JSON, standard `PKMT1` JSON,
/// or legacy raw base64 format.
pub fn parse_key_material(key_metadata: &[u8]) -> Result<ParsedKeyMaterial, KeyMaterialError> {
    let metadata_str = std::str::from_utf8(key_metadata)
        .map_err(|e| KeyMaterialError::InvalidUtf8(e.to_string()))?
        .trim();

    if metadata_str.is_empty() {
        return Err(KeyMaterialError::MissingField("key_metadata"));
    }

    let parsed_json = match serde_json::from_str::<serde_json::Value>(metadata_str) {
        Ok(value) => Some(value),
        Err(err) if metadata_str.starts_with('{') => {
            return Err(KeyMaterialError::InvalidJson(err.to_string()));
        }
        Err(_) => None,
    };

    if let Some(serde_json::Value::Object(obj)) = parsed_json {
        if let Some(km_type) = obj.get("keyMaterialType") {
            let km_type_str = km_type.as_str().ok_or_else(|| {
                KeyMaterialError::InvalidJson("keyMaterialType must be a string".to_string())
            })?;
            if km_type_str != "PKMT1" {
                return Err(KeyMaterialError::InvalidJson(format!(
                    "Unsupported keyMaterialType '{}'",
                    km_type_str
                )));
            }

            if obj.contains_key("keyReference") {
                return Err(KeyMaterialError::UnsupportedExternalStorage);
            }

            let std_internal = match obj.get("internalStorage") {
                Some(v) => Some(v.as_bool().ok_or_else(|| {
                    KeyMaterialError::InvalidJson("internalStorage must be a boolean".to_string())
                })?),
                None => None,
            };
            let legacy_internal = match obj.get("keyMaterialInternalStorage") {
                Some(v) => Some(v.as_bool().ok_or_else(|| {
                    KeyMaterialError::InvalidJson(
                        "keyMaterialInternalStorage must be a boolean".to_string(),
                    )
                })?),
                None => None,
            };
            match (std_internal, legacy_internal) {
                (Some(a), Some(b)) if a != b => {
                    return Err(KeyMaterialError::InvalidJson(
                        "Conflicting internalStorage and keyMaterialInternalStorage values"
                            .to_string(),
                    ));
                }
                (None, None) => return Err(KeyMaterialError::MissingField("internalStorage")),
                (Some(false), _) | (_, Some(false)) => {
                    return Err(KeyMaterialError::UnsupportedExternalStorage);
                }
                _ => {}
            }

            if obj.contains_key("wrappedKEK") || obj.contains_key("kekID") {
                return Err(KeyMaterialError::UnsupportedDoubleWrapping);
            }

            if let Some(dw_val) = obj.get("doubleWrapping") {
                let is_double_wrapped = dw_val.as_bool().ok_or_else(|| {
                    KeyMaterialError::InvalidJson("doubleWrapping must be a boolean".to_string())
                })?;
                if is_double_wrapped {
                    return Err(KeyMaterialError::UnsupportedDoubleWrapping);
                }
            }

            let is_footer_key = match obj.get("isFooterKey") {
                Some(v) => Some(v.as_bool().ok_or_else(|| {
                    KeyMaterialError::InvalidJson("isFooterKey must be a boolean".to_string())
                })?),
                None => None,
            };

            let master_key_id = match obj.get("masterKeyID") {
                Some(v) => {
                    let s = v
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            KeyMaterialError::InvalidJson(
                                "masterKeyID must be a non-empty string".to_string(),
                            )
                        })?;
                    Some(s.to_string())
                }
                None => return Err(KeyMaterialError::MissingField("masterKeyID")),
            };

            let wrapped_dek_b64 = obj
                .get("wrappedDEK")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or(KeyMaterialError::MissingField("wrappedDEK"))?
                .to_string();

            return Ok(ParsedKeyMaterial {
                format: KeyMaterialFormat::Pkmt1,
                wrapped_dek_b64,
                master_key_id,
                aad: None,
                is_footer_key,
            });
        }

        let wrapped_dek_b64 = obj
            .get("wrapped_dek")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(KeyMaterialError::MissingField("wrapped_dek"))?
            .to_string();

        let aad = obj.get("aad").and_then(|v| v.as_object()).map(|aad_obj| {
            aad_obj
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect::<BTreeMap<String, String>>()
        });

        let master_key_id = obj
            .get("master_key_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        return Ok(ParsedKeyMaterial {
            format: KeyMaterialFormat::Holonomy,
            wrapped_dek_b64,
            master_key_id,
            aad,
            is_footer_key: None,
        });
    }

    Ok(ParsedKeyMaterial {
        format: KeyMaterialFormat::Holonomy,
        wrapped_dek_b64: metadata_str.to_string(),
        master_key_id: None,
        aad: None,
        is_footer_key: None,
    })
}

/// Encodes Holonomy native key metadata JSON (`wrapped_dek` + `aad`).
pub fn emit_holonomy_key_material(
    wrapped_dek: &[u8],
    dataset_name: &str,
    column_name: &str,
) -> Vec<u8> {
    emit_holonomy_key_material_with_key_id(wrapped_dek, dataset_name, column_name, None)
}

/// Encodes Holonomy v2 native key metadata JSON (`wrapped_dek` + `aad` + optional `master_key_id`).
pub fn emit_holonomy_key_material_with_key_id(
    wrapped_dek: &[u8],
    dataset_name: &str,
    column_name: &str,
    master_key_id: Option<&str>,
) -> Vec<u8> {
    let b64_wrapped = base64::engine::general_purpose::STANDARD.encode(wrapped_dek);
    let mut obj = serde_json::json!({
        "wrapped_dek": b64_wrapped,
        "aad": {
            "tool": "holonomy",
            "dataset": dataset_name,
            "column": column_name
        }
    });
    if let Some(kid) = master_key_id.map(str::trim).filter(|s| !s.is_empty())
        && let Some(map) = obj.as_object_mut()
    {
        map.insert(
            "master_key_id".to_string(),
            serde_json::Value::String(kid.to_string()),
        );
    }
    obj.to_string().into_bytes()
}

/// Encodes standard Apache Parquet single-wrapped `PKMT1` internal-storage key metadata JSON.
pub fn emit_pkmt1_key_material(
    wrapped_dek: &[u8],
    master_key_id: &str,
    is_footer_key: bool,
) -> Vec<u8> {
    emit_pkmt1_key_material_with_encoding(wrapped_dek, master_key_id, is_footer_key, false)
}

/// Encodes `PKMT1` key metadata, preserving `wrapped_dek` verbatim when the KMS provider already
/// returns a UTF-8 wire string (e.g. GCP base64 ciphertext or Vault `vault:v1:...` ciphertext)
/// so `wrappedDEK` is never double-encoded.
pub fn emit_pkmt1_key_material_with_encoding(
    wrapped_dek: &[u8],
    master_key_id: &str,
    is_footer_key: bool,
    already_utf8_wire_string: bool,
) -> Vec<u8> {
    let wrapped_dek_str = if already_utf8_wire_string {
        match std::str::from_utf8(wrapped_dek) {
            Ok(s) => s.to_string(),
            Err(_) => base64::engine::general_purpose::STANDARD.encode(wrapped_dek),
        }
    } else {
        base64::engine::general_purpose::STANDARD.encode(wrapped_dek)
    };
    if is_footer_key {
        serde_json::json!({
            "keyMaterialType": "PKMT1",
            "internalStorage": true,
            "isFooterKey": true,
            "doubleWrapping": false,
            "kmsInstanceID": "DEFAULT",
            "kmsInstanceURL": "DEFAULT",
            "masterKeyID": master_key_id,
            "wrappedDEK": wrapped_dek_str
        })
        .to_string()
        .into_bytes()
    } else {
        serde_json::json!({
            "keyMaterialType": "PKMT1",
            "internalStorage": true,
            "isFooterKey": false,
            "doubleWrapping": false,
            "masterKeyID": master_key_id,
            "wrappedDEK": wrapped_dek_str
        })
        .to_string()
        .into_bytes()
    }
}
