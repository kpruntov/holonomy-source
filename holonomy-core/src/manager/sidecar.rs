// @trace TASK-122
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SidecarKeyEntry {
    pub purpose: String,
    pub column: String,
    pub wrapped_dek: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aad: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SidecarMetadata {
    pub version: String,
    pub keys: Vec<SidecarKeyEntry>,
}

impl Default for SidecarMetadata {
    fn default() -> Self {
        Self {
            version: "1.0".to_string(),
            keys: Vec::new(),
        }
    }
}
