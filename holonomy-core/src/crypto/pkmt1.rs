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
        "Unsupported PKMT1 keyMaterialInternalStorage=false: only internal key material storage is supported"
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

            if let Some(internal_val) = obj.get("keyMaterialInternalStorage") {
                let is_internal = internal_val.as_bool().ok_or_else(|| {
                    KeyMaterialError::InvalidJson(
                        "keyMaterialInternalStorage must be a boolean".to_string(),
                    )
                })?;
                if !is_internal {
                    return Err(KeyMaterialError::UnsupportedExternalStorage);
                }
            }

            if let Some(dw_val) = obj.get("doubleWrapping") {
                let is_double_wrapped = dw_val.as_bool().ok_or_else(|| {
                    KeyMaterialError::InvalidJson("doubleWrapping must be a boolean".to_string())
                })?;
                if is_double_wrapped {
                    return Err(KeyMaterialError::UnsupportedDoubleWrapping);
                }
            }

            let wrapped_dek_b64 = obj
                .get("wrappedDEK")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or(KeyMaterialError::MissingField("wrappedDEK"))?
                .to_string();

            let master_key_id = obj
                .get("masterKeyID")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let is_footer_key = obj.get("isFooterKey").and_then(|v| v.as_bool());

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

        return Ok(ParsedKeyMaterial {
            format: KeyMaterialFormat::Holonomy,
            wrapped_dek_b64,
            master_key_id: None,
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
    let b64_wrapped = base64::engine::general_purpose::STANDARD.encode(wrapped_dek);
    serde_json::json!({
        "wrapped_dek": b64_wrapped,
        "aad": {
            "tool": "holonomy",
            "dataset": dataset_name,
            "column": column_name
        }
    })
    .to_string()
    .into_bytes()
}

/// Encodes standard Apache Parquet single-wrapped `PKMT1` internal-storage key metadata JSON.
pub fn emit_pkmt1_key_material(
    wrapped_dek: &[u8],
    master_key_id: &str,
    is_footer_key: bool,
) -> Vec<u8> {
    let b64_wrapped = base64::engine::general_purpose::STANDARD.encode(wrapped_dek);
    if is_footer_key {
        serde_json::json!({
            "keyMaterialType": "PKMT1",
            "keyMaterialInternalStorage": true,
            "isFooterKey": true,
            "doubleWrapping": false,
            "kmsInstanceID": "DEFAULT",
            "kmsInstanceURL": "DEFAULT",
            "masterKeyID": master_key_id,
            "wrappedDEK": b64_wrapped
        })
        .to_string()
        .into_bytes()
    } else {
        serde_json::json!({
            "keyMaterialType": "PKMT1",
            "keyMaterialInternalStorage": true,
            "isFooterKey": false,
            "doubleWrapping": false,
            "masterKeyID": master_key_id,
            "wrappedDEK": b64_wrapped
        })
        .to_string()
        .into_bytes()
    }
}
