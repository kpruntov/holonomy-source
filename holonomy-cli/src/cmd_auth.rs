// @trace TASK-085
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use holonomy_core::auth::jwt_validator::{JwtValidator, UserContext, decode_unverified_claims};
use holonomy_core::auth::oidc::{
    ResolvedOidcEndpoints, StoredCredentials, compute_expires_at, discover_jwks_uri,
    fetch_client_credentials_token, parse_credentials_content, read_credentials_file,
    refresh_credentials_file, resolve_oidc_endpoints, validate_oidc_url, write_credentials_file,
};
use holonomy_core::config::AuthConfig;
use holonomy_core::config::resolver::{
    ResolvedAuthConfig, ResolvedConfiguration, default_user_config_path, get_config,
    save_user_auth_config,
};
use rand::Rng;
use reqwest::Client;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[derive(Error, Debug)]
pub enum AuthError {
    #[error("Configuration Error: {0}")]
    Config(String),
    #[error("I/O Error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP Error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Protocol Error: {0}")]
    Protocol(String),
    #[error("Verification Failed: {0}")]
    VerificationFailed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthFlow {
    #[default]
    Auto,
    Browser,
    Device,
}

#[derive(Debug, Clone, Default)]
pub struct LoginOptions {
    pub issuer: Option<String>,
    pub client_id: Option<String>,
    pub audience: Option<String>,
    pub jwks_url: Option<String>,
    pub scope: Option<String>,
    pub flow: AuthFlow,
    pub no_browser: bool,
    pub redirect_port: u16,
    pub save_config: bool,
    pub config_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Default)]
pub struct TokenOptions {
    pub issuer: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub scope: Option<String>,
    pub save: bool,
}

pub fn get_credentials_path(config: &ResolvedConfiguration) -> Result<PathBuf, AuthError> {
    if let Some(cred_file) = &config.auth.credential_file
        && !cred_file.is_empty()
    {
        return Ok(PathBuf::from(cred_file));
    }

    let home_dir = dirs::home_dir()
        .ok_or_else(|| AuthError::Config("Could not determine HOME directory".to_string()))?;

    Ok(home_dir.join(".holonomy").join("credentials"))
}

pub fn is_headless_environment() -> bool {
    for var in ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "CI"] {
        if std::env::var_os(var).is_some_and(|v| !v.is_empty()) {
            return true;
        }
    }

    #[cfg(target_os = "linux")]
    {
        let has_display = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
        let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        let has_wsl = std::env::var_os("WSL_DISTRO_NAME").is_some_and(|v| !v.is_empty());
        if !has_display && !has_wayland && !has_wsl {
            return true;
        }
    }

    false
}

/// Attempts to open a URL in the user's local browser; returns `false` if unavailable.
pub fn try_open_browser(url: &str) -> bool {
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return false;
    }

    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    }

    #[cfg(target_os = "windows")]
    {
        Command::new("cmd")
            .args(["/C", "start", "", url])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        if std::env::var_os("WSL_DISTRO_NAME").is_some()
            && Command::new("wslview")
                .arg(url)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .is_ok()
        {
            return true;
        }

        Command::new("xdg-open")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    }
}

fn generate_random_b64() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn generate_pkce_pair() -> (String, String) {
    let code_verifier = generate_random_b64();
    let mut hasher = Sha256::new();
    hasher.update(code_verifier.as_bytes());
    let code_challenge = URL_SAFE_NO_PAD.encode(hasher.finalize());
    (code_verifier, code_challenge)
}

fn select_default_scope(
    explicit_scope: Option<&str>,
    config_scope: Option<&str>,
    endpoints: &ResolvedOidcEndpoints,
) -> (String, bool) {
    if let Some(s) = explicit_scope.map(str::trim).filter(|s| !s.is_empty()) {
        return (s.to_string(), true);
    }
    if let Some(s) = config_scope.map(str::trim).filter(|s| !s.is_empty()) {
        return (s.to_string(), true);
    }

    let supports_offline = endpoints
        .scopes_supported
        .as_ref()
        .map(|scopes| scopes.iter().any(|s| s == "offline_access"))
        .unwrap_or(true);

    if supports_offline {
        ("openid profile email offline_access".to_string(), false)
    } else {
        ("openid profile email".to_string(), false)
    }
}

fn persist_auth_onboarding(
    options: &LoginOptions,
    issuer: &str,
    client_id: &str,
    endpoints: &ResolvedOidcEndpoints,
) -> Result<(), AuthError> {
    let Some(target_path) = options
        .config_path
        .clone()
        .or_else(default_user_config_path)
    else {
        return Err(AuthError::Config(
            "Could not determine user configuration path".to_string(),
        ));
    };

    let jwks_url = options
        .jwks_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| endpoints.jwks_uri.clone());

    let audience = options
        .audience
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let scope = options
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let update = AuthConfig {
        provider: None,
        jwks_url,
        audience,
        issuer: Some(issuer.to_string()),
        client_id: Some(client_id.to_string()),
        credential_file: None,
        client_secret: None,
        scope,
        public_key: None,
    };

    save_user_auth_config(&target_path, update).map_err(AuthError::Config)?;
    println!("Saved authentication configuration to {:?}", target_path);
    Ok(())
}

async fn write_http_html(
    stream: &mut tokio::net::TcpStream,
    status_line: &str,
    body_html: &str,
) -> Result<(), std::io::Error> {
    let resp = format!(
        "{}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status_line,
        body_html.len(),
        body_html
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

async fn await_loopback_callback(
    listener: TcpListener,
    expected_state: &str,
) -> Result<String, AuthError> {
    let accept_loop = async {
        loop {
            let (mut stream, _) = listener.accept().await?;
            let mut buf = [0u8; 16384];
            let bytes_read = stream.read(&mut buf).await?;
            if bytes_read == 0 {
                continue;
            }

            let raw_req = String::from_utf8_lossy(&buf[..bytes_read]);
            let Some(first_line) = raw_req.lines().next() else {
                continue;
            };
            let mut parts = first_line.split_whitespace();
            let _method = parts.next();
            let Some(target) = parts.next() else {
                continue;
            };

            let parsed = reqwest::Url::parse(&format!("http://127.0.0.1{}", target))
                .map_err(|e| AuthError::Protocol(format!("Invalid callback request URL: {}", e)))?;

            if parsed.path() != "/callback" {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                continue;
            }

            let mut code: Option<String> = None;
            let mut state: Option<String> = None;
            let mut error: Option<String> = None;
            let mut error_description: Option<String> = None;

            for (k, v) in parsed.query_pairs() {
                match k.as_ref() {
                    "code" => code = Some(v.into_owned()),
                    "state" => state = Some(v.into_owned()),
                    "error" => error = Some(v.into_owned()),
                    "error_description" => error_description = Some(v.into_owned()),
                    _ => {}
                }
            }

            if let Some(err) = error {
                let _ = write_http_html(
                    &mut stream,
                    "HTTP/1.1 400 Bad Request",
                    "<html><body><h1>Authentication failed</h1><p>You may return to the terminal.</p></body></html>",
                )
                .await;
                return Err(AuthError::Protocol(match error_description {
                    Some(desc) if !desc.is_empty() => {
                        format!("Authorization failed: {} ({})", err, desc)
                    }
                    _ => format!("Authorization failed: {}", err),
                }));
            }

            if state.as_deref() != Some(expected_state) {
                let _ = write_http_html(
                    &mut stream,
                    "HTTP/1.1 400 Bad Request",
                    "<html><body><h1>Invalid OIDC state</h1><p>Please retry login from the terminal.</p></body></html>",
                )
                .await;
                return Err(AuthError::Protocol(
                    "OIDC state mismatch on loopback callback".to_string(),
                ));
            }

            let Some(auth_code) = code.filter(|c| !c.is_empty()) else {
                let _ = write_http_html(
                    &mut stream,
                    "HTTP/1.1 400 Bad Request",
                    "<html><body><h1>Missing authorization code</h1></body></html>",
                )
                .await;
                return Err(AuthError::Protocol(
                    "Loopback callback missing 'code' parameter".to_string(),
                ));
            };

            let _ = write_http_html(
                &mut stream,
                "HTTP/1.1 200 OK",
                "<html><body><h1>Authentication successful</h1><p>You may close this browser tab and return to Holonomy.</p></body></html>",
            )
            .await;

            return Ok(auth_code);
        }
    };

    tokio::time::timeout(Duration::from_secs(300), accept_loop)
        .await
        .map_err(|_| {
            AuthError::Protocol("Timed out waiting for browser OIDC callback".to_string())
        })?
}

fn save_token_response(
    credentials_path: &PathBuf,
    token_data: &Value,
    token_endpoint: &str,
    client_id: &str,
    issuer: &str,
) -> Result<(), AuthError> {
    let access_token = token_data
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthError::Protocol("Token response missing access_token".to_string()))?
        .to_string();

    let refresh_token = token_data
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let expires_at = compute_expires_at(token_data, &access_token);

    let creds = StoredCredentials {
        access_token,
        refresh_token,
        expires_at,
        token_endpoint: Some(token_endpoint.to_string()),
        client_id: Some(client_id.to_string()),
        issuer: Some(issuer.to_string()),
    };

    write_credentials_file(credentials_path, &creds)?;
    println!(
        "Successfully logged in. Credentials saved to {:?}",
        credentials_path
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn perform_browser_login(
    client: &Client,
    credentials_path: &PathBuf,
    issuer: &str,
    client_id: &str,
    endpoints: &ResolvedOidcEndpoints,
    scope: &str,
    options: &LoginOptions,
    listener: TcpListener,
    url_notifier: Option<oneshot::Sender<String>>,
) -> Result<(), AuthError> {
    validate_oidc_url(&endpoints.authorization_endpoint).map_err(AuthError::Protocol)?;
    validate_oidc_url(&endpoints.token_endpoint).map_err(AuthError::Protocol)?;

    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{}/callback", port);
    let state = generate_random_b64();
    let (code_verifier, code_challenge) = generate_pkce_pair();

    let auth_url = reqwest::Url::parse_with_params(
        &endpoints.authorization_endpoint,
        &[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri.as_str()),
            ("scope", scope),
            ("state", state.as_str()),
            ("code_challenge", code_challenge.as_str()),
            ("code_challenge_method", "S256"),
        ],
    )
    .map_err(|e| AuthError::Protocol(format!("Invalid authorization_endpoint: {}", e)))?
    .to_string();

    println!("Initiating OIDC Browser Login (PKCE)...");
    if !options.no_browser && !is_headless_environment() {
        if try_open_browser(&auth_url) {
            println!("Opened browser for authentication.");
        } else {
            println!("Could not open browser automatically. Please visit:");
        }
    } else {
        println!("Please open the following URL in your browser:");
    }
    println!("{}", auth_url);

    if let Some(tx) = url_notifier {
        let _ = tx.send(auth_url);
    }

    let code = await_loopback_callback(listener, &state).await?;

    let token_res = client
        .post(&endpoints.token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("code_verifier", code_verifier.as_str()),
        ])
        .send()
        .await?;

    let status = token_res.status();
    let token_data: Value = token_res
        .json()
        .await
        .unwrap_or_else(|_| serde_json::json!({}));
    if !status.is_success() {
        let err = token_data
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("token_exchange_failed");
        return Err(AuthError::Protocol(format!(
            "Authorization code exchange failed ({}): {}",
            status, err
        )));
    }

    save_token_response(
        credentials_path,
        &token_data,
        &endpoints.token_endpoint,
        client_id,
        issuer,
    )
}

#[allow(clippy::too_many_arguments)]
async fn perform_device_login(
    client: &Client,
    credentials_path: &PathBuf,
    issuer: &str,
    client_id: &str,
    endpoints: &ResolvedOidcEndpoints,
    initial_scope: &str,
    explicit_scope: bool,
    no_browser: bool,
) -> Result<(), AuthError> {
    validate_oidc_url(&endpoints.device_authorization_endpoint).map_err(AuthError::Protocol)?;
    validate_oidc_url(&endpoints.token_endpoint).map_err(AuthError::Protocol)?;

    let (code_verifier, code_challenge) = generate_pkce_pair();
    let mut active_scope = initial_scope.to_string();

    let device_auth: Value = loop {
        let res = client
            .post(&endpoints.device_authorization_endpoint)
            .form(&[
                ("client_id", client_id),
                ("scope", active_scope.as_str()),
                ("code_challenge", code_challenge.as_str()),
                ("code_challenge_method", "S256"),
            ])
            .send()
            .await?;

        let status = res.status();
        if status.is_success() {
            break res.json().await?;
        }

        let body: Value = res.json().await.unwrap_or_else(|_| serde_json::json!({}));
        let err_code = body.get("error").and_then(|v| v.as_str()).unwrap_or("");
        if !explicit_scope && err_code == "invalid_scope" && active_scope.contains("offline_access")
        {
            active_scope = "openid profile email".to_string();
            continue;
        }

        return Err(AuthError::Protocol(format!(
            "Device authorization failed: {}",
            status
        )));
    };

    let device_code = device_auth
        .get("device_code")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AuthError::Protocol("Missing device_code".to_string()))?;
    let user_code = device_auth
        .get("user_code")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AuthError::Protocol("Missing user_code".to_string()))?;
    let verification_uri = device_auth
        .get("verification_uri_complete")
        .or_else(|| device_auth.get("verification_uri"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| AuthError::Protocol("Missing verification_uri".to_string()))?;
    let mut interval = device_auth
        .get("interval")
        .and_then(|v| v.as_u64())
        .unwrap_or(5);

    println!("Initiating OIDC Device Authorization Flow...");
    if !no_browser && !is_headless_environment() {
        let _ = try_open_browser(verification_uri);
    }
    println!("Please visit: {}", verification_uri);
    println!("Enter code if prompted: {}", user_code);
    println!("Waiting for authorization...");

    loop {
        tokio::time::sleep(Duration::from_secs(interval)).await;

        let token_res = client
            .post(&endpoints.token_endpoint)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("client_id", client_id),
                ("device_code", device_code),
                ("code_verifier", code_verifier.as_str()),
            ])
            .send()
            .await;

        match token_res {
            Ok(response) => {
                let status = response.status();
                let token_data: Value = response.json().await.unwrap_or(serde_json::json!({}));

                if status.is_success() {
                    return save_token_response(
                        credentials_path,
                        &token_data,
                        &endpoints.token_endpoint,
                        client_id,
                        issuer,
                    );
                } else if let Some(err) = token_data.get("error").and_then(|v| v.as_str()) {
                    if err == "authorization_pending" {
                        continue;
                    } else if err == "slow_down" {
                        interval += 5;
                        continue;
                    } else {
                        return Err(AuthError::Protocol(format!(
                            "Authorization failed: {}",
                            err
                        )));
                    }
                } else {
                    return Err(AuthError::Protocol(format!(
                        "Token fetch failed with status: {}",
                        status
                    )));
                }
            }
            Err(e) => {
                println!("Error polling for token: {}. Retrying...", e);
            }
        }
    }
}

pub async fn perform_login() -> Result<(), AuthError> {
    perform_login_with_options(LoginOptions::default()).await
}

pub async fn perform_login_with_options(options: LoginOptions) -> Result<(), AuthError> {
    let config = get_config();
    perform_login_with_config_and_notifier(config, options, None).await
}

pub async fn perform_login_with_config(config: &ResolvedConfiguration) -> Result<(), AuthError> {
    let options = LoginOptions {
        flow: AuthFlow::Device,
        no_browser: true,
        ..Default::default()
    };
    perform_login_with_config_and_notifier(config, options, None).await
}

pub(crate) async fn perform_login_with_config_and_notifier(
    config: &ResolvedConfiguration,
    options: LoginOptions,
    url_notifier: Option<oneshot::Sender<String>>,
) -> Result<(), AuthError> {
    let credentials_path = get_credentials_path(config)?;

    if options.issuer.is_none() {
        match holonomy_core::auth::cloud_iam::normalize_identity_provider(&config.auth.provider) {
            Ok("aws_iam") => {
                return Err(AuthError::Config(
                    "Active identity provider is 'aws_iam' (zero-OIDC mode). Authenticate with 'aws sso login' or IAM roles instead of 'holonomy auth login', or pass --issuer / set provider = 'oidc'.".to_string(),
                ));
            }
            Ok("gcp_iam") => {
                return Err(AuthError::Config(
                    "Active identity provider is 'gcp_iam' (zero-OIDC mode). Authenticate with 'gcloud auth application-default login' (ADC) instead of 'holonomy auth login', or pass --issuer / set provider = 'oidc'.".to_string(),
                ));
            }
            Ok("mock") => {
                return Err(AuthError::Config(
                    "Active identity provider is 'mock' (local dev mode). No login is needed; set provider = 'oidc' or pass --issuer to log in via OIDC.".to_string(),
                ));
            }
            Ok("declared") => {
                return Err(AuthError::Config(
                    "Active identity provider is 'declared' (local unverified mode). No login is needed; pass user_context or set HOLONOMY_DECLARED_USER.".to_string(),
                ));
            }
            Ok("signed_token") => {
                return Err(AuthError::Config(
                    "Active identity provider is 'signed_token' (offline EdDSA passport mode). Use 'holonomy auth issue' to mint a credential instead of 'holonomy auth login'.".to_string(),
                ));
            }
            Ok(_) => {}
            Err(msg) => return Err(AuthError::Config(msg)),
        }
    }

    if credentials_path.exists()
        && config.auth.credential_file.is_some()
        && options.issuer.is_none()
    {
        println!(
            "Non-interactive auth using configured credential file: {:?}",
            credentials_path
        );
        return Ok(());
    }

    let issuer = options
        .issuer
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| config.auth.issuer.trim())
        .trim_end_matches('/')
        .to_string();

    if issuer.is_empty() {
        return Err(AuthError::Config(
            "HOLONOMY_ISSUER must be set (or pass --issuer <URL>)".to_string(),
        ));
    }

    let client_id = options
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let cfg_id = config.auth.client_id.trim();
            if cfg_id.is_empty() {
                None
            } else {
                Some(cfg_id)
            }
        })
        .unwrap_or("holonomy-cli")
        .to_string();

    let client = Client::builder().timeout(Duration::from_secs(10)).build()?;
    let endpoints = resolve_oidc_endpoints(&client, &issuer).await;
    let (scope, explicit_scope) = select_default_scope(
        options.scope.as_deref(),
        config.auth.scope.as_deref(),
        &endpoints,
    );

    let login_result = match options.flow {
        AuthFlow::Browser => {
            let listener = TcpListener::bind(("127.0.0.1", options.redirect_port)).await?;
            perform_browser_login(
                &client,
                &credentials_path,
                &issuer,
                &client_id,
                &endpoints,
                &scope,
                &options,
                listener,
                url_notifier,
            )
            .await
        }
        AuthFlow::Device => {
            perform_device_login(
                &client,
                &credentials_path,
                &issuer,
                &client_id,
                &endpoints,
                &scope,
                explicit_scope,
                options.no_browser,
            )
            .await
        }
        AuthFlow::Auto => {
            if !options.no_browser && !is_headless_environment() {
                match TcpListener::bind(("127.0.0.1", options.redirect_port)).await {
                    Ok(listener) => {
                        perform_browser_login(
                            &client,
                            &credentials_path,
                            &issuer,
                            &client_id,
                            &endpoints,
                            &scope,
                            &options,
                            listener,
                            url_notifier,
                        )
                        .await
                    }
                    Err(_) => {
                        perform_device_login(
                            &client,
                            &credentials_path,
                            &issuer,
                            &client_id,
                            &endpoints,
                            &scope,
                            explicit_scope,
                            options.no_browser,
                        )
                        .await
                    }
                }
            } else {
                perform_device_login(
                    &client,
                    &credentials_path,
                    &issuer,
                    &client_id,
                    &endpoints,
                    &scope,
                    explicit_scope,
                    options.no_browser,
                )
                .await
            }
        }
    };

    login_result?;

    if options.save_config {
        persist_auth_onboarding(&options, &issuer, &client_id, &endpoints)?;
    }

    Ok(())
}

async fn revoke_token_if_present(
    client: &Client,
    revocation_endpoint: &str,
    client_id: &str,
    token: &str,
    token_type_hint: &str,
) {
    match client
        .post(revocation_endpoint)
        .form(&[
            ("token", token),
            ("client_id", client_id),
            ("token_type_hint", token_type_hint),
        ])
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            println!("Remote OIDC {} revoked via RFC 7009.", token_type_hint);
        }
        Ok(resp) => {
            eprintln!(
                "Warning: Remote OIDC {} revocation returned status {}; clearing local credentials.",
                token_type_hint,
                resp.status()
            );
        }
        Err(e) => {
            eprintln!(
                "Warning: Remote OIDC {} revocation request failed ({}); clearing local credentials.",
                token_type_hint, e
            );
        }
    }
}

pub async fn perform_logout() -> Result<(), AuthError> {
    let config = get_config();
    perform_logout_with_config(config).await
}

pub async fn perform_logout_with_config(config: &ResolvedConfiguration) -> Result<(), AuthError> {
    let credentials_path = get_credentials_path(config)?;

    if credentials_path.exists() {
        let raw_content = fs::read_to_string(&credentials_path)?;
        if let Ok(creds) = parse_credentials_content(&raw_content) {
            let issuer = creds
                .issuer
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| config.auth.issuer.trim());

            if !issuer.is_empty() {
                let client_id = creds
                    .client_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        let cfg_id = config.auth.client_id.trim();
                        if cfg_id.is_empty() {
                            None
                        } else {
                            Some(cfg_id)
                        }
                    })
                    .unwrap_or("holonomy-cli");

                if let Ok(client) = Client::builder().timeout(Duration::from_secs(5)).build() {
                    let endpoints = resolve_oidc_endpoints(&client, issuer).await;
                    if let Some(rt) = creds
                        .refresh_token
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        revoke_token_if_present(
                            &client,
                            &endpoints.revocation_endpoint,
                            client_id,
                            rt,
                            "refresh_token",
                        )
                        .await;
                    }
                    revoke_token_if_present(
                        &client,
                        &endpoints.revocation_endpoint,
                        client_id,
                        &creds.access_token,
                        "access_token",
                    )
                    .await;
                }
            }
        }

        fs::remove_file(&credentials_path)?;
        println!("Successfully logged out. Credentials removed.");
    } else {
        println!("Not logged in (no credentials file found).");
    }

    Ok(())
}

pub async fn perform_token(options: TokenOptions) -> Result<String, AuthError> {
    let config = get_config();
    perform_token_with_config(config, options).await
}

pub async fn perform_token_with_config(
    config: &ResolvedConfiguration,
    options: TokenOptions,
) -> Result<String, AuthError> {
    let mut effective_auth: ResolvedAuthConfig = config.auth.clone();
    if let Some(issuer) = options
        .issuer
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        effective_auth.issuer = issuer.to_string();
    }
    if let Some(client_id) = options
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        effective_auth.client_id = client_id.to_string();
    }
    if let Some(secret) = options
        .client_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        effective_auth.client_secret = Some(secret.to_string());
    }
    if let Some(scope) = options
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        effective_auth.scope = Some(scope.to_string());
    }

    let has_secret = effective_auth
        .client_secret
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());

    if has_secret {
        let creds = fetch_client_credentials_token(&effective_auth)
            .await
            .map_err(AuthError::Protocol)?;
        if options.save {
            let credentials_path = get_credentials_path(config)?;
            write_credentials_file(&credentials_path, &creds)?;
        }
        return Ok(creds.access_token.clone());
    }

    let credentials_path = get_credentials_path(config)?;
    if !credentials_path.exists() {
        return Err(AuthError::Config(format!(
            "No credentials found at {:?}. Run `holonomy auth login` or set HOLONOMY_CLIENT_SECRET.",
            credentials_path
        )));
    }

    let creds = refresh_credentials_file(&credentials_path, &effective_auth)
        .await
        .map_err(AuthError::Protocol)?;
    Ok(creds.access_token.clone())
}

#[derive(Debug, Clone, Default)]
pub struct AuthStatusReport {
    pub provider: String,
    pub trust_level: Option<String>,
    pub source: Option<String>,
    pub issuer: String,
    pub jwks_url: String,
    pub client_id: String,
    pub audience: String,
    pub sub: Option<String>,
    pub email: Option<String>,
    pub token_iss: Option<String>,
    pub token_aud: Option<String>,
    pub expires_in_secs: Option<i64>,
    pub has_refresh_token: bool,
    pub allowed_purposes: Option<Vec<String>>,
    pub principals: Vec<String>,
    pub validation_status: String,
}

fn current_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn resolve_status_candidate_token(
    config: &ResolvedConfiguration,
    provider: &str,
) -> Option<(String, StoredCredentials)> {
    // Precedence aligned with holonomy_core::runtime::load_token_from_env_or_file:
    // 1. HOLONOMY_JWT, 2. [auth] credential_file (tilde-expanded),
    // 3. workload identity files (OIDC only), 4. ~/.holonomy/credentials.
    if let Ok(jwt) = std::env::var("HOLONOMY_JWT")
        && !jwt.trim().is_empty()
        && let Ok(creds) = parse_credentials_content(&jwt)
    {
        return Some(("env:HOLONOMY_JWT".to_string(), creds));
    }

    if let Some(cred_file) = config
        .auth
        .credential_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let path = holonomy_core::local_kms::expand_tilde(cred_file);
        if path.is_file()
            && let Ok(creds) = read_credentials_file(&path)
        {
            return Some((format!("credential_file ({})", cred_file), creds));
        }
    }

    if provider == "oidc" {
        for (label, env_key) in [
            ("aws_web_identity", "AWS_WEB_IDENTITY_TOKEN_FILE"),
            ("azure_federated_identity", "AZURE_FEDERATED_TOKEN_FILE"),
        ] {
            if let Ok(p) = std::env::var(env_key)
                && !p.trim().is_empty()
            {
                let path = std::path::Path::new(&p);
                if path.is_file()
                    && let Ok(creds) = read_credentials_file(path)
                {
                    return Some((format!("{} ({})", label, p), creds));
                }
            }
        }

        let k8s_path = std::path::Path::new("/var/run/secrets/kubernetes.io/serviceaccount/token");
        if k8s_path.is_file()
            && let Ok(creds) = read_credentials_file(k8s_path)
        {
            return Some((
                "kubernetes_service_account (/var/run/secrets/kubernetes.io/serviceaccount/token)"
                    .to_string(),
                creds,
            ));
        }
    }

    if let Some(home_dir) = dirs::home_dir() {
        let default_creds = home_dir.join(".holonomy").join("credentials");
        if default_creds.is_file()
            && let Ok(creds) = read_credentials_file(&default_creds)
        {
            return Some((
                format!("cli_credentials ({})", default_creds.display()),
                creds,
            ));
        }
    }

    None
}

pub async fn inspect_auth_status_with_config(config: &ResolvedConfiguration) -> AuthStatusReport {
    let client_id = if config.auth.client_id.trim().is_empty() {
        "holonomy-cli".to_string()
    } else {
        config.auth.client_id.clone()
    };

    let provider =
        match holonomy_core::auth::cloud_iam::normalize_identity_provider(&config.auth.provider) {
            Ok(p) => p.to_string(),
            Err(msg) => {
                return AuthStatusReport {
                    provider: config.auth.provider.trim().to_lowercase(),
                    issuer: config.auth.issuer.clone(),
                    jwks_url: config.auth.jwks_url.clone(),
                    client_id,
                    audience: config.auth.audience.clone(),
                    validation_status: format!("FAILED: {}", msg),
                    ..Default::default()
                };
            }
        };

    let mut report = AuthStatusReport {
        provider: provider.clone(),
        issuer: config.auth.issuer.clone(),
        jwks_url: config.auth.jwks_url.clone(),
        client_id,
        audience: config.auth.audience.clone(),
        ..Default::default()
    };

    if provider == "mock" {
        report.trust_level = Some("mock".to_string());
        report.source = Some("mock (local development)".to_string());
        report.principals = vec!["mock-user".to_string()];
        report.validation_status =
            "MOCK MODE: OIDC/Cloud IAM bypassed (localhost/file:// targets only); pass explicit user_context or use 'mock-user'"
                .to_string();
        return report;
    }

    if provider == "declared" {
        let ctx = holonomy_core::auth::declared::resolve_declared_identity(None);
        report.trust_level = Some("declared".to_string());
        report.source = Some("declared (local env / git config)".to_string());
        report.sub = ctx.sub;
        report.principals = ctx.principals;
        report.validation_status =
            "OK (declared local identity — unverified, audit attribution only)".to_string();
        return report;
    }

    if provider == "signed_token" {
        report.trust_level = Some("offline_signed".to_string());
        if let Err(e) = holonomy_core::runtime::validate_key_domain_separation(config) {
            report.validation_status = format!("FAILED: {}", e);
            return report;
        }
        if config.auth.public_key.trim().is_empty() {
            report.validation_status =
                "FAILED: [auth] public_key (HOLONOMY_AUTH_PUBLIC_KEY) is required for signed_token mode"
                    .to_string();
            return report;
        }
        let Some((source, creds)) = resolve_status_candidate_token(config, &provider) else {
            report.validation_status =
                "NO TOKEN: run 'holonomy auth issue', set HOLONOMY_JWT, or configure [auth] credential_file"
                    .to_string();
            return report;
        };
        report.source = Some(source);
        let now = current_unix_secs();
        if let Some(claims) = decode_unverified_claims(&creds.access_token)
            && let Some(exp) = claims.get("exp").and_then(|v| v.as_i64())
        {
            report.expires_in_secs = Some(exp - now);
        }
        match holonomy_core::auth::offline_token::verify_offline_token(
            &creds.access_token,
            &config.auth.public_key,
        ) {
            Ok(ctx) => {
                report.sub = ctx.sub;
                report.principals = ctx.principals;
                report.allowed_purposes = ctx.allowed_purposes;
                report.validation_status =
                    "OK (offline EdDSA signature & claims verified)".to_string();
            }
            Err(e) => {
                report.validation_status = format!("FAILED: {}", e);
            }
        }
        return report;
    }

    if provider == "aws_iam" || provider == "gcp_iam" {
        report.trust_level = Some("cloud_iam".to_string());
        report.source = Some(format!("cloud_iam ({})", provider));
        match holonomy_core::auth::cloud_iam::resolve_cloud_iam_identity(&provider, &config.kms)
            .await
        {
            Ok(ctx) => {
                report.sub = ctx.sub;
                report.email = ctx.email;
                report.principals = ctx.principals;
                report.validation_status = "OK (Cloud IAM caller identity verified)".to_string();
            }
            Err(e) => {
                report.validation_status = format!("FAILED: {}", e);
            }
        }
        return report;
    }

    report.trust_level = Some("verified_idp".to_string());

    let has_client_secret = config
        .auth
        .client_secret
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());

    let candidate = if let Some((src, creds)) = resolve_status_candidate_token(config, &provider) {
        Some((src, creds))
    } else if has_client_secret {
        match fetch_client_credentials_token(&config.auth).await {
            Ok(creds) => Some((
                "client_credentials (HOLONOMY_CLIENT_SECRET)".to_string(),
                creds,
            )),
            Err(e) => {
                report.source = Some("client_credentials (HOLONOMY_CLIENT_SECRET)".to_string());
                report.validation_status = format!("FAILED: {}", e);
                return report;
            }
        }
    } else {
        None
    };

    let Some((source, creds)) = candidate else {
        report.validation_status =
            "NO TOKEN: run 'holonomy auth login', set HOLONOMY_JWT, or configure HOLONOMY_CLIENT_SECRET"
                .to_string();
        return report;
    };

    report.source = Some(source);
    report.has_refresh_token = creds
        .refresh_token
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());

    if report.issuer.trim().is_empty()
        && let Some(ref cred_issuer) = creds.issuer
    {
        report.issuer = cred_issuer.clone();
    }
    if config.auth.client_id.trim().is_empty()
        && let Some(ref cred_client) = creds.client_id
        && !cred_client.trim().is_empty()
    {
        report.client_id = cred_client.clone();
    }

    let now = current_unix_secs();
    if let Some(exp) = creds.expires_at {
        report.expires_in_secs = Some(exp - now);
    }

    if let Some(claims) = decode_unverified_claims(&creds.access_token) {
        report.sub = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        report.email = claims
            .get("email")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        report.token_iss = claims
            .get("iss")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        report.token_aud = claims.get("aud").map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        });
        if report.expires_in_secs.is_none()
            && let Some(exp) = claims.get("exp").and_then(|v| v.as_i64())
        {
            report.expires_in_secs = Some(exp - now);
        }
        if let Ok(ctx) = serde_json::from_value::<UserContext>(claims) {
            report.principals = ctx.principals;
        }
    }

    if report.issuer.trim().is_empty() {
        report.validation_status =
            "SKIPPED: issuer not configured (set auth.issuer / HOLONOMY_ISSUER)".to_string();
        return report;
    }

    let resolved_jwks = if !report.jwks_url.trim().is_empty() {
        report.jwks_url.clone()
    } else {
        match discover_jwks_uri(&report.issuer).await {
            Ok(uri) => {
                report.jwks_url = format!("{} (discovered)", uri);
                uri
            }
            Err(e) => {
                report.validation_status = format!("FAILED (OIDC discovery): {}", e);
                return report;
            }
        }
    };

    let validator = JwtValidator::new(
        resolved_jwks,
        report.audience.clone(),
        report.issuer.clone(),
    );
    match validator.validate_token(&creds.access_token).await {
        Ok(ctx) => {
            report.principals = ctx.principals;
            report.validation_status = "OK (signature & claims verified)".to_string();
        }
        Err(e) => {
            report.validation_status = format!("FAILED: {}", e);
        }
    }

    report
}

pub fn format_auth_status(report: &AuthStatusReport) -> String {
    let provider = if report.provider.is_empty() {
        "oidc"
    } else {
        &report.provider
    };
    let mut lines = Vec::new();
    lines.push("Holonomy Auth Status".to_string());
    lines.push("--------------------".to_string());
    lines.push(format!("Identity Provider : {}", provider));
    if let Some(ref tl) = report.trust_level {
        lines.push(format!("Trust Level       : {}", tl));
    }
    lines.push(format!(
        "Credential Source : {}",
        report.source.as_deref().unwrap_or("<none>")
    ));
    if provider == "oidc" {
        lines.push(format!(
            "Configured Issuer : {}",
            if report.issuer.is_empty() {
                "<unset>"
            } else {
                &report.issuer
            }
        ));
        lines.push(format!(
            "JWKS Endpoint     : {}",
            if report.jwks_url.is_empty() {
                "<auto-discover on demand>"
            } else {
                &report.jwks_url
            }
        ));
        lines.push(format!("Client ID         : {}", report.client_id));
        lines.push(format!(
            "Audience          : {}",
            if report.audience.is_empty() {
                "<none enforced>"
            } else {
                &report.audience
            }
        ));
        lines.push(format!(
            "Refresh Token     : {}",
            if report.has_refresh_token {
                "present (silent renewal enabled)"
            } else {
                "none"
            }
        ));
    }

    if let Some(secs) = report.expires_in_secs {
        let exp_desc = if secs > 0 {
            format!("valid ({}s remaining)", secs)
        } else {
            format!("EXPIRED ({}s ago)", -secs)
        };
        lines.push(format!("Token Expiry      : {}", exp_desc));
    }

    if let Some(ref sub) = report.sub {
        lines.push(format!("Token sub         : {}", sub));
    }
    if let Some(ref email) = report.email {
        lines.push(format!("Token email       : {}", email));
    }
    if let Some(ref iss) = report.token_iss {
        lines.push(format!("Token iss         : {}", iss));
    }
    if let Some(ref aud) = report.token_aud {
        lines.push(format!("Token aud         : {}", aud));
    }
    if let Some(ref purposes) = report.allowed_purposes {
        lines.push(format!(
            "Allowed Purposes  : {}",
            if purposes.is_empty() {
                "<none — deny all>".to_string()
            } else {
                purposes.join(", ")
            }
        ));
    }
    lines.push(format!(
        "Policy Principals : {}",
        if report.principals.is_empty() {
            "<none>".to_string()
        } else {
            report.principals.join(", ")
        }
    ));
    lines.push(format!("Verification      : {}", report.validation_status));
    lines.join("\n")
}

pub async fn perform_status() -> Result<(), AuthError> {
    let config = get_config();
    let report = inspect_auth_status_with_config(config).await;
    println!("{}", format_auth_status(&report));
    if report.validation_status.starts_with("FAILED:") {
        return Err(AuthError::VerificationFailed(report.validation_status));
    }
    Ok(())
}
