pub mod age_seal;
pub mod keyfile;
pub mod mock_guard;

use crate::manager::crypto_manager::CryptoError;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Zeroizing 32-byte key wrapper shared across local KMS and CLI signing key loaders.
pub type ZeroizingKey = Zeroizing<[u8; 32]>;

/// Expands a leading `~/` or `~` using the user's home directory.
pub fn expand_tilde(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    if trimmed == "~"
        && let Some(home) = dirs::home_dir()
    {
        return home;
    }
    PathBuf::from(trimmed)
}

fn check_unix_keyfile_mode(mode: u32, path: &Path) -> Result<(), CryptoError> {
    let perms = mode & 0o777;
    if perms != 0o600 && perms != 0o400 {
        return Err(CryptoError::KmsFailed(format!(
            "Key file {:?} has disallowed mode {:o}; expected owner-only 0600 or 0400",
            path, perms
        )));
    }
    Ok(())
}

/// Validates that a local secret key file grants strictly owner-only `0600` or `0400` permissions on Unix.
pub fn validate_keyfile_permissions(path: &Path) -> Result<(), CryptoError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).map_err(|e| {
            CryptoError::KmsFailed(format!("Failed to stat key file {:?}: {}", path, e))
        })?;
        check_unix_keyfile_mode(meta.permissions().mode(), path)
    }
    #[cfg(not(unix))]
    {
        eprintln!(
            "WARNING: Cannot enforce POSIX 0600/0400 permissions on {:?} on this platform",
            path
        );
        Ok(())
    }
}

/// Opens a secret key file, validates `0600`/`0400` on the open descriptor (eliminating TOCTOU),
/// and reads its raw bytes into a `Zeroizing<Vec<u8>>`.
pub fn read_keyfile_bytes_checked(path: &Path) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut file = std::fs::File::open(path).map_err(|e| {
        CryptoError::KmsFailed(format!("Failed to open key file {:?}: {}", path, e))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = file.metadata().map_err(|e| {
            CryptoError::KmsFailed(format!("Failed to stat open key file {:?}: {}", path, e))
        })?;
        if !meta.is_file() {
            return Err(CryptoError::KmsFailed(format!(
                "Key path {:?} is not a regular file",
                path
            )));
        }
        check_unix_keyfile_mode(meta.permissions().mode(), path)?;
    }
    #[cfg(not(unix))]
    {
        eprintln!(
            "WARNING: Cannot enforce POSIX 0600/0400 permissions on {:?} on this platform",
            path
        );
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.read_to_end(&mut buf).map_err(|e| {
        CryptoError::KmsFailed(format!("Failed to read key file {:?}: {}", path, e))
    })?;
    Ok(buf)
}

/// Opens a secret key file, validates `0600`/`0400` on the open descriptor, and decodes UTF-8 into `Zeroizing<String>`.
pub fn read_keyfile_checked(path: &Path) -> Result<Zeroizing<String>, CryptoError> {
    let raw = read_keyfile_bytes_checked(path)?;
    let s = std::str::from_utf8(raw.as_slice()).map_err(|e| {
        CryptoError::KmsFailed(format!("Key file {:?} is not valid UTF-8: {}", path, e))
    })?;
    Ok(Zeroizing::new(s.to_string()))
}

/// Encodes `master_key_id` and sorted context key-value pairs into deterministic length-prefixed AAD bytes.
pub fn canonical_aad_bytes(
    master_key_id: Option<&str>,
    context: Option<&BTreeMap<String, String>>,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"holonomy-aad-v1");

    let kid = master_key_id.map(str::trim).unwrap_or("");
    out.extend_from_slice(&(kid.len() as u32).to_be_bytes());
    out.extend_from_slice(kid.as_bytes());

    let ctx_len = context.map(|c| c.len()).unwrap_or(0) as u32;
    out.extend_from_slice(&ctx_len.to_be_bytes());

    if let Some(ctx) = context {
        for (k, v) in ctx {
            out.extend_from_slice(&(k.len() as u32).to_be_bytes());
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(&(v.len() as u32).to_be_bytes());
            out.extend_from_slice(v.as_bytes());
        }
    }

    out
}
