use holonomy_core::auth::offline_token::{
    DEFAULT_OFFLINE_TOKEN_TTL_SECS, MAX_OFFLINE_TOKEN_TTL_SECS, OfflineTokenClaims,
    issue_offline_token,
};
use holonomy_core::local_kms::expand_tilde;
use std::fs;
use std::path::PathBuf;

/// Options for `holonomy auth issue`.
#[derive(Debug, Clone)]
pub struct AuthIssueOptions {
    pub sub: String,
    pub roles: Vec<String>,
    pub allowed_purposes: Option<Vec<String>>,
    pub ttl: Option<String>,
    pub signing_key: String,
    pub output: Option<PathBuf>,
}

/// Parses a duration string (`<N>s`, `<N>m`, `<N>h`, `<N>d`, or bare seconds) within `1..=90d`.
pub fn parse_ttl_duration(raw: &str) -> Result<i64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("TTL duration must not be empty".to_string());
    }

    let lower = trimmed.to_ascii_lowercase();
    let (num_str, multiplier) = if let Some(n) = lower.strip_suffix('d') {
        (n, 86_400_i64)
    } else if let Some(n) = lower.strip_suffix('h') {
        (n, 3_600_i64)
    } else if let Some(n) = lower.strip_suffix('m') {
        (n, 60_i64)
    } else if let Some(n) = lower.strip_suffix('s') {
        (n, 1_i64)
    } else {
        (lower.as_str(), 1_i64)
    };

    let amount: i64 = num_str.trim().parse().map_err(|_| {
        format!(
            "Invalid TTL duration '{}'; expected e.g. '7d', '24h', or seconds",
            raw
        )
    })?;
    if amount <= 0 {
        return Err(format!("TTL duration '{}' must be positive", raw));
    }

    let secs = amount
        .checked_mul(multiplier)
        .ok_or_else(|| format!("TTL duration '{}' overflows integer bounds", raw))?;
    if secs > MAX_OFFLINE_TOKEN_TTL_SECS {
        return Err(format!(
            "TTL duration '{}' ({}s) exceeds maximum allowed {}s (90d)",
            raw, secs, MAX_OFFLINE_TOKEN_TTL_SECS
        ));
    }
    Ok(secs)
}

/// Loads a 32-byte Ed25519 signing seed from either a 64-char hex string or a `0600`/`0400` file.
pub fn load_signing_key_bytes(
    key_arg: &str,
) -> Result<holonomy_core::local_kms::ZeroizingKey, String> {
    struct ScrubVec(Vec<u8>);
    impl Drop for ScrubVec {
        fn drop(&mut self) {
            for b in &mut self.0 {
                unsafe {
                    std::ptr::write_volatile(b, 0);
                }
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        }
    }

    let trimmed = key_arg.trim();
    if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        let decoded = ScrubVec(
            hex::decode(trimmed).map_err(|e| format!("Failed to decode hex signing key: {}", e))?,
        );
        let arr: [u8; 32] = decoded
            .0
            .as_slice()
            .try_into()
            .map_err(|_| "Hex signing key must decode to exactly 32 bytes".to_string())?;
        return Ok(holonomy_core::local_kms::ZeroizingKey::new(arr));
    }

    let path = expand_tilde(trimmed);
    let raw_text =
        holonomy_core::local_kms::read_keyfile_bytes_checked(&path).map_err(|e| e.to_string())?;
    let raw_bytes = raw_text.as_slice();

    if let Ok(text) = std::str::from_utf8(raw_bytes) {
        let text_trimmed = text.trim();
        if text_trimmed.len() == 64 && text_trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            let decoded =
                ScrubVec(hex::decode(text_trimmed).map_err(|e| {
                    format!("Failed to decode hex signing key file {:?}: {}", path, e)
                })?);
            let arr: [u8; 32] =
                decoded.0.as_slice().try_into().map_err(|_| {
                    "Hex signing key file must decode to exactly 32 bytes".to_string()
                })?;
            return Ok(holonomy_core::local_kms::ZeroizingKey::new(arr));
        }
    }

    if raw_bytes.len() == 32 {
        let arr: [u8; 32] = raw_bytes
            .try_into()
            .map_err(|_| "Failed to convert 32-byte signing key".to_string())?;
        return Ok(holonomy_core::local_kms::ZeroizingKey::new(arr));
    }

    Err(format!(
        "Signing key file {:?} must contain either 32 raw bytes or 64 hex characters",
        path
    ))
}

/// Atomically writes bytes to `output_path` with `0600` permissions on Unix, creating parent directories.
pub fn write_atomic_0600(output_path: &std::path::Path, content: &[u8]) -> Result<(), String> {
    let parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    fs::create_dir_all(parent).map_err(|e| {
        format!(
            "Failed to create parent directory {:?} for output file: {}",
            parent, e
        )
    })?;

    static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nonce = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let file_name = output_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let tmp_path = parent.join(format!(
        ".{}.tmp.{}.{}.{}",
        file_name,
        std::process::id(),
        nonce,
        ts
    ));

    let write_result = (|| -> Result<(), String> {
        use std::io::Write;
        let mut opts_open = fs::OpenOptions::new();
        opts_open.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts_open.mode(0o600);
        }
        let mut file = opts_open
            .open(&tmp_path)
            .map_err(|e| format!("Failed to create temp file {:?}: {}", tmp_path, e))?;
        file.write_all(content)
            .map_err(|e| format!("Failed to write temp file {:?}: {}", tmp_path, e))?;
        file.sync_all()
            .map_err(|e| format!("Failed to sync temp file {:?}: {}", tmp_path, e))?;
        drop(file);
        fs::rename(&tmp_path, output_path).map_err(|e| {
            format!(
                "Failed to atomically move temp file {:?} -> {:?}: {}",
                tmp_path, output_path, e
            )
        })?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Issues an offline EdDSA passport credential and optionally saves it with `0600` permissions.
pub fn perform_auth_issue(opts: &AuthIssueOptions) -> Result<String, String> {
    let ttl_secs = match opts.ttl.as_deref() {
        Some(raw) => parse_ttl_duration(raw)?,
        None => DEFAULT_OFFLINE_TOKEN_TTL_SECS,
    };

    let signing_key = load_signing_key_bytes(&opts.signing_key)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("System clock error: {}", e))?
        .as_secs() as i64;
    let exp = now
        .checked_add(ttl_secs)
        .ok_or_else(|| "Timestamp overflow computing credential expiry".to_string())?;

    let claims = OfflineTokenClaims {
        sub: opts.sub.trim().to_string(),
        roles: opts
            .roles
            .iter()
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect(),
        allowed_purposes: opts.allowed_purposes.as_ref().map(|list| {
            list.iter()
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect()
        }),
        iat: now,
        exp,
    };

    let token = issue_offline_token(&claims, &signing_key)?;

    if let Some(ref output_path) = opts.output {
        write_atomic_0600(output_path, token.as_bytes())?;
    }

    Ok(token)
}
