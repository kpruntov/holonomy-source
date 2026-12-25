use crate::local_kms::{canonical_aad_bytes, expand_tilde, read_keyfile_checked};
use crate::manager::crypto_manager::{CryptoError, KmsProvider, check_not_mock_kms_ciphertext};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

const AGE_FRAME_MAGIC: &[u8; 4] = b"HLA1";
const MAX_HLA1_PAYLOAD_BYTES: u64 = 65_536;

fn normalize_age_stem(key_id: &str) -> &str {
    key_id
        .trim()
        .strip_prefix("age://")
        .unwrap_or_else(|| key_id.trim())
}

#[allow(deprecated)]
fn extract_age_recipient(raw: &str) -> Result<String, CryptoError> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(after_comment) = trimmed.strip_prefix("# public key:") {
            let candidate = after_comment.trim();
            if candidate.starts_with("age1") {
                candidate.parse::<age::x25519::Recipient>().map_err(|e| {
                    CryptoError::KmsFailed(format!("Invalid age recipient public key: {}", e))
                })?;
                return Ok(candidate.to_string());
            }
        }
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            trimmed.parse::<age::x25519::Recipient>().map_err(|e| {
                CryptoError::KmsFailed(format!("Invalid age recipient public key: {}", e))
            })?;
            return Ok(trimmed.to_string());
        }
    }
    Err(CryptoError::KmsFailed(
        "No age1... recipient public key found".to_string(),
    ))
}

fn extract_all_age_identities(raw: &str) -> Result<Vec<Zeroizing<String>>, CryptoError> {
    let mut identities = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        trimmed.parse::<age::x25519::Identity>().map_err(|e| {
            CryptoError::KmsFailed(format!("Invalid age private identity key: {}", e))
        })?;
        identities.push(Zeroizing::new(trimmed.to_string()));
    }
    if identities.is_empty() {
        return Err(CryptoError::KmsFailed(
            "No AGE-SECRET-KEY-1... private identity key found".to_string(),
        ));
    }
    Ok(identities)
}

fn frame_payload(aad: &[u8], dek: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(AGE_FRAME_MAGIC.len() + 4 + aad.len() + dek.len());
    out.extend_from_slice(AGE_FRAME_MAGIC);
    out.extend_from_slice(&(aad.len() as u32).to_be_bytes());
    out.extend_from_slice(aad);
    out.extend_from_slice(dek);
    out
}

fn unframe_and_verify(framed: &[u8], expected_aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let header_len = AGE_FRAME_MAGIC.len() + 4;
    if framed.len() < header_len || &framed[..AGE_FRAME_MAGIC.len()] != AGE_FRAME_MAGIC {
        return Err(CryptoError::DecryptionFailed);
    }
    let aad_len = u32::from_be_bytes([
        framed[AGE_FRAME_MAGIC.len()],
        framed[AGE_FRAME_MAGIC.len() + 1],
        framed[AGE_FRAME_MAGIC.len() + 2],
        framed[AGE_FRAME_MAGIC.len() + 3],
    ]) as usize;
    let aad_end = header_len
        .checked_add(aad_len)
        .ok_or(CryptoError::DecryptionFailed)?;
    if framed.len() < aad_end {
        return Err(CryptoError::DecryptionFailed);
    }
    let stored_aad = &framed[header_len..aad_end];
    if stored_aad != expected_aad {
        return Err(CryptoError::DecryptionFailed);
    }
    Ok(framed[aad_end..].to_vec())
}

/// Write-only/asymmetric KMS adapter backed by externally generated `age` X25519 keys.
/// Canonical AAD is framed inside the encrypted `age` payload and verified on decrypt.
pub struct AgeSealKmsAdapter {
    default_key_id: String,
    recipients: HashMap<String, String>,
    identities: HashMap<String, Zeroizing<String>>,
}

impl AgeSealKmsAdapter {
    pub fn new(default_key_id: String) -> Self {
        Self {
            default_key_id,
            recipients: HashMap::new(),
            identities: HashMap::new(),
        }
    }

    pub fn with_recipient_str(
        mut self,
        key_id: impl Into<String>,
        pubkey: &str,
    ) -> Result<Self, CryptoError> {
        let recipient = extract_age_recipient(pubkey)?;
        let id = key_id.into();
        let trimmed = id.trim().to_string();
        let stem = normalize_age_stem(&trimmed).to_string();
        self.recipients.insert(stem, recipient.clone());
        self.recipients.insert(trimmed, recipient);
        Ok(self)
    }

    pub fn with_recipient_file(
        self,
        key_id: impl Into<String>,
        path: &Path,
    ) -> Result<Self, CryptoError> {
        let expanded = expand_tilde(&path.to_string_lossy());
        let raw = std::fs::read_to_string(&expanded).map_err(|e| {
            CryptoError::KmsFailed(format!(
                "Failed to read age recipient file {:?}: {}",
                expanded, e
            ))
        })?;
        self.with_recipient_str(key_id, &raw)
    }

    pub fn with_identity_str(
        mut self,
        key_id: impl Into<String>,
        secret: &str,
    ) -> Result<Self, CryptoError> {
        let identities = extract_all_age_identities(secret)?;
        let id = key_id.into();
        let trimmed = id.trim().to_string();
        let stem = normalize_age_stem(&trimmed).to_string();
        if let Some(first) = identities.first() {
            self.identities.insert(stem, first.clone());
            self.identities.insert(trimmed, first.clone());
        }
        for identity_str in identities {
            if let Ok(parsed) = identity_str.parse::<age::x25519::Identity>() {
                let pubkey = parsed.to_public().to_string();
                self.identities
                    .insert(format!("age://{}", pubkey), identity_str.clone());
                self.identities.insert(pubkey, identity_str);
            }
        }
        Ok(self)
    }

    pub fn with_identity_file(
        self,
        key_id: impl Into<String>,
        path: &Path,
    ) -> Result<Self, CryptoError> {
        let expanded = expand_tilde(&path.to_string_lossy());
        let raw = read_keyfile_checked(&expanded)?;
        self.with_identity_str(key_id, &raw)
    }

    /// Reads an `age` key file once via an open file descriptor without resetting existing entries.
    /// Files containing `AGE-SECRET-KEY-1` must have owner-only (`0600`/`0400`) permissions on Unix;
    /// public recipient-only files may have standard readable permissions (e.g. `0644`).
    pub fn with_key_file_auto(
        mut self,
        key_id: impl Into<String>,
        path: &Path,
    ) -> Result<Self, CryptoError> {
        let expanded = expand_tilde(&path.to_string_lossy());
        let mut file = std::fs::File::open(&expanded).map_err(|e| {
            CryptoError::KmsFailed(format!("Failed to open age key file {:?}: {}", expanded, e))
        })?;
        let meta = file.metadata().map_err(|e| {
            CryptoError::KmsFailed(format!("Failed to stat age key file {:?}: {}", expanded, e))
        })?;
        if !meta.is_file() {
            return Err(CryptoError::KmsFailed(format!(
                "Age key path {:?} is not a regular file",
                expanded
            )));
        }
        let mut raw = Zeroizing::new(String::new());
        file.read_to_string(&mut raw).map_err(|e| {
            CryptoError::KmsFailed(format!("Failed to read age key file {:?}: {}", expanded, e))
        })?;
        let key_id_str = key_id.into();
        if raw.contains("AGE-SECRET-KEY-1") {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    return Err(CryptoError::KmsFailed(format!(
                        "Insecure permissions {:o} on age identity file {:?}; expected owner-only (0600 or 0400)",
                        mode, expanded
                    )));
                }
            }
            let identities = extract_all_age_identities(&raw)?;
            let trimmed = key_id_str.trim().to_string();
            let stem = normalize_age_stem(&trimmed).to_string();
            if let Some(first) = identities.first() {
                self.identities.insert(stem.clone(), first.clone());
                self.identities.insert(trimmed.clone(), first.clone());
                if let Ok(parsed) = first.parse::<age::x25519::Identity>() {
                    let pubkey = parsed.to_public().to_string();
                    self.recipients
                        .entry(stem)
                        .or_insert_with(|| pubkey.clone());
                    self.recipients
                        .entry(trimmed)
                        .or_insert_with(|| pubkey.clone());
                }
            }
            for identity_str in identities {
                if let Ok(parsed) = identity_str.parse::<age::x25519::Identity>() {
                    let pubkey = parsed.to_public().to_string();
                    let prefixed = format!("age://{}", pubkey);
                    self.identities
                        .insert(prefixed.clone(), identity_str.clone());
                    self.identities.insert(pubkey.clone(), identity_str);
                    self.recipients
                        .entry(prefixed)
                        .or_insert_with(|| pubkey.clone());
                    self.recipients.entry(pubkey.clone()).or_insert(pubkey);
                }
            }
            Ok(self)
        } else {
            self.with_recipient_str(key_id_str, &raw)
        }
    }

    #[allow(deprecated)]
    fn resolve_recipient(
        &self,
        master_key_id: Option<&str>,
    ) -> Result<(String, age::x25519::Recipient), CryptoError> {
        let effective_id = master_key_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.default_key_id);
        let raw = self
            .recipients
            .get(effective_id)
            .or_else(|| self.recipients.get(normalize_age_stem(effective_id)))
            .ok_or_else(|| {
                CryptoError::KmsFailed(format!(
                    "No age recipient public key configured for '{}'",
                    effective_id
                ))
            })?;
        let recipient = raw.parse::<age::x25519::Recipient>().map_err(|e| {
            CryptoError::KmsFailed(format!("Invalid configured age recipient: {}", e))
        })?;
        Ok((effective_id.to_string(), recipient))
    }

    fn resolve_identity(
        &self,
        master_key_id: Option<&str>,
    ) -> Result<(String, age::x25519::Identity), CryptoError> {
        let effective_id = master_key_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.default_key_id);
        let raw = self
            .identities
            .get(effective_id)
            .or_else(|| self.identities.get(normalize_age_stem(effective_id)))
            .ok_or_else(|| {
                CryptoError::KmsFailed(format!(
                    "No age private identity key configured for '{}' (write-only credential cannot decrypt)",
                    effective_id
                ))
            })?;
        let identity = raw.parse::<age::x25519::Identity>().map_err(|e| {
            CryptoError::KmsFailed(format!("Invalid configured age identity: {}", e))
        })?;
        Ok((effective_id.to_string(), identity))
    }
}

#[async_trait::async_trait]
impl KmsProvider for AgeSealKmsAdapter {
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
        check_not_mock_kms_ciphertext(wrapped_dek_ciphertext, "Local Age KMS")?;
        let (resolved_id, identity) = self.resolve_identity(master_key_id)?;

        let decryptor = age::Decryptor::new(wrapped_dek_ciphertext)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let reader = decryptor
            .decrypt(std::iter::once(&identity as &dyn age::Identity))
            .map_err(|_| CryptoError::DecryptionFailed)?;

        let mut framed = Zeroizing::new(Vec::new());
        reader
            .take(MAX_HLA1_PAYLOAD_BYTES + 1)
            .read_to_end(&mut framed)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        if framed.len() as u64 > MAX_HLA1_PAYLOAD_BYTES {
            return Err(CryptoError::DecryptionFailed);
        }

        let expected_aad = canonical_aad_bytes(Some(&resolved_id), context);
        unframe_and_verify(&framed, &expected_aad)
    }

    async fn wrap_key_with_key_id(
        &self,
        key: &[u8],
        context: Option<&BTreeMap<String, String>>,
        master_key_id: Option<&str>,
    ) -> Result<Vec<u8>, CryptoError> {
        let (resolved_id, recipient) = self.resolve_recipient(master_key_id)?;
        let aad = canonical_aad_bytes(Some(&resolved_id), context);
        let framed = Zeroizing::new(frame_payload(&aad, key));

        let encryptor =
            age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .map_err(|e| CryptoError::KmsFailed(format!("Age encryptor error: {}", e)))?;

        let mut encrypted = Vec::new();
        let mut writer = encryptor
            .wrap_output(&mut encrypted)
            .map_err(|e| CryptoError::KmsFailed(format!("Age wrap_output error: {}", e)))?;
        writer
            .write_all(&framed)
            .map_err(|e| CryptoError::KmsFailed(format!("Age write error: {}", e)))?;
        writer
            .finish()
            .map_err(|e| CryptoError::KmsFailed(format!("Age finish error: {}", e)))?;

        Ok(encrypted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[allow(deprecated)]
    async fn test_write_only_age_adapter_returns_kms_failed_not_unavailable() {
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public().to_string();
        let adapter = AgeSealKmsAdapter::new("age://team".to_string())
            .with_recipient_str("age://team", &recipient)
            .unwrap();

        let wrapped = adapter.wrap_key(b"0123456789abcdef", None).await.unwrap();
        let err = adapter.decrypt_dek(&wrapped, None).await.unwrap_err();
        assert!(matches!(err, CryptoError::KmsFailed(_)));
    }
}
