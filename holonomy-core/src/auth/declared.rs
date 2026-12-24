use crate::auth::jwt_validator::{IdentityTrustLevel, UserContext};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

/// Parses `[user] email = ...` from git config content without spawning a `git` subprocess.
/// Follows git precedence by returning the last matching `[user] email` entry.
pub fn parse_git_config_email(content: &str) -> Option<String> {
    let mut in_user_section = false;
    let mut last_email = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            in_user_section = section.eq_ignore_ascii_case("user");
            continue;
        }
        if !in_user_section {
            continue;
        }

        let Some((key, rest)) = line.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("email") {
            continue;
        }

        let stripped = strip_inline_comment(rest).trim();
        let unquoted = stripped
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| {
                stripped
                    .strip_prefix('\'')
                    .and_then(|s| s.strip_suffix('\''))
            })
            .unwrap_or(stripped)
            .trim();

        if !unquoted.is_empty() {
            last_email = Some(unquoted.to_string());
        }
    }

    last_email
}

fn strip_inline_comment(raw: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    for (idx, ch) in raw.char_indices() {
        match ch {
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' | ';' if !in_double && !in_single => return &raw[..idx],
            _ => {}
        }
    }
    raw
}

fn read_git_email_from_file(path: &Path) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    parse_git_config_email(&content)
}

fn read_git_email_from_files() -> Option<String> {
    if let Ok(mut dir) = std::env::current_dir() {
        for _ in 0..6 {
            let candidate = dir.join(".git").join("config");
            if candidate.is_file()
                && let Some(email) = read_git_email_from_file(&candidate)
            {
                return Some(email);
            }
            if !dir.pop() {
                break;
            }
        }
    }

    if let Some(home) = dirs::home_dir() {
        let global_cfg = home.join(".gitconfig");
        if global_cfg.is_file() {
            return read_git_email_from_file(&global_cfg);
        }
    }

    None
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Returns `true` when `raw` looks like a compact 3-segment JWT (with optional `Bearer ` prefix).
pub fn looks_like_jwt(raw: &str) -> bool {
    let trimmed = raw.trim();
    let token = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
        trimmed[7..].trim()
    } else {
        trimmed
    };
    let mut parts = token.split('.');
    let (Some(p0), Some(p1), Some(p2), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let valid_b64url = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'=')
    };
    p0.len() >= 8
        && p1.len() >= 8
        && p2.len() >= 16
        && valid_b64url(p0)
        && valid_b64url(p1)
        && valid_b64url(p2)
}

/// Resolves an unverified declared caller identity from explicit context, environment variables,
/// or git config files (never spawning `git`), tagged `IdentityTrustLevel::Declared`.
/// Any JWT-shaped value is scrubbed to `[redacted-token]` so raw tokens never leak into logs.
pub fn resolve_declared_identity(explicit_ctx: Option<&str>) -> UserContext {
    let ambient = non_empty_env("HOLONOMY_DECLARED_USER")
        .or_else(|| non_empty_env("USER"))
        .or_else(|| non_empty_env("USERNAME"))
        .or_else(|| non_empty_env("GIT_AUTHOR_EMAIL"))
        .or_else(read_git_email_from_files);

    let explicit_items: Vec<String> = explicit_ctx
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    if looks_like_jwt(s) {
                        "[redacted-token]".to_string()
                    } else {
                        s.to_string()
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    let mut principal_set = HashSet::new();
    let sub = if !explicit_items.is_empty() {
        // When explicit principals/roles are requested, do NOT inject ambient $USER or
        // .git/config email into `principals` (prevents unintended ambient grants or ambiguity).
        for item in &explicit_items {
            principal_set.insert(item.clone());
        }
        ambient.unwrap_or_else(|| explicit_items[0].clone())
    } else {
        let chosen = ambient.unwrap_or_else(|| "anonymous-local".to_string());
        principal_set.insert(chosen.clone());
        chosen
    };

    let mut principals: Vec<String> = principal_set.into_iter().collect();
    principals.sort();

    UserContext {
        sub: Some(sub),
        client_id: None,
        email: None,
        principals,
        trust_level: IdentityTrustLevel::Declared,
        allowed_purposes: None,
        token_lifetime_secs: None,
        extra: HashMap::new(),
    }
}
