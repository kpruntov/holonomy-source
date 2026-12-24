// @trace TASK-114
// @trace TASK-005
// @trace TASK-072
// @trace TASK-021
// @trace TASK-043
// @trace TASK-045
// @trace TASK-046
// @trace TASK-051
// @trace TASK-048
// @trace TASK-049
// @trace TASK-079
// @trace TASK-085
// Command Line Interface for Holonomy

use crate::formatter::{extract_columns, format_ascii_table};
use clap::{Parser, Subcommand};
use holonomy_core::policy::manifest::{
    EncryptionBlock, PolicyEnvelope, PolicyManifest, PrincipalPolicy,
};
use holonomy_core::policy::signer::{get_public_key_hex, sign_manifest, verify_manifest};
use holonomy_core::schema::drift::{
    check_drift_for_uris, check_local_directory_drift, get_first_parquet_file,
};
use holonomy_core::schema::footer::fetch_parquet_metadata;
use holonomy_core::schema::s3_list::list_s3_objects;
use std::collections::HashMap;
use std::fs;
use std::process;

const STORAGE_ENV_HELP: &str = "\
Storage environment variables (S3 / R2 / MinIO):
  HOLONOMY_STORAGE_ENDPOINT  Custom S3-compatible endpoint URL (e.g., https://<account>.r2.cloudflarestorage.com)
  HOLONOMY_STORAGE_REGION    Storage region (defaults to 'auto' for r2:// URIs)
  AWS_ENDPOINT_URL           Standard AWS SDK endpoint override
  AWS_REGION                 Standard AWS SDK region override (or AWS_DEFAULT_REGION)";

#[derive(Parser)]
#[command(name = "holonomy")]
#[command(bin_name = "holonomy")]
#[command(about = "Command Line Interface for Holonomy", long_about = None, after_long_help = STORAGE_ENV_HELP)]
pub struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthFlowArg {
    Auto,
    Browser,
    Device,
}

#[derive(Subcommand)]
pub enum AuthCommands {
    /// Authenticate via OIDC (browser PKCE or Device Flow) and save credentials
    Login {
        /// OIDC Issuer URL (e.g., https://sso.company.com/realms/data)
        #[arg(long = "issuer")]
        issuer: Option<String>,
        /// OIDC Client ID (defaults to config or "holonomy-cli")
        #[arg(long = "client-id")]
        client_id: Option<String>,
        /// Expected JWT audience
        #[arg(long = "audience")]
        audience: Option<String>,
        /// Explicit JWKS URL (optional; auto-discovered from issuer when omitted)
        #[arg(long = "jwks-url")]
        jwks_url: Option<String>,
        /// OAuth2 scope (defaults to "openid profile email offline_access" when supported)
        #[arg(long = "scope")]
        scope: Option<String>,
        /// Authentication flow ('auto' uses browser locally, device flow when headless)
        #[arg(long = "flow", value_enum, default_value_t = AuthFlowArg::Auto)]
        flow: AuthFlowArg,
        /// Do not automatically open a web browser
        #[arg(long = "no-browser")]
        no_browser: bool,
        /// Loopback callback port for browser flow (0 picks an ephemeral port)
        #[arg(long = "redirect-port", default_value_t = 0)]
        redirect_port: u16,
        /// Save non-secret [auth] settings to the user config file
        #[arg(long = "save-config", conflicts_with = "no_save_config")]
        save_config: bool,
        /// Do not write onboarding flags to the user config file
        #[arg(long = "no-save-config", conflicts_with = "save_config")]
        no_save_config: bool,
    },
    /// Remove cached credentials and revoke active tokens
    Logout,
    /// Show active OIDC configuration, credential source, principals, and live verification
    Status,
    /// Print a valid access token (refreshes cached credentials or uses client_credentials)
    Token {
        /// OIDC Issuer URL override
        #[arg(long = "issuer")]
        issuer: Option<String>,
        /// OIDC Client ID override
        #[arg(long = "client-id")]
        client_id: Option<String>,
        /// OAuth2 Client Secret override for headless client_credentials flow
        #[arg(long = "client-secret")]
        client_secret: Option<String>,
        /// OAuth2 scope override
        #[arg(long = "scope")]
        scope: Option<String>,
        /// Persist the fetched token to the local credentials file
        #[arg(long = "save")]
        save: bool,
    },
    /// Issue an offline EdDSA passport credential (holonomy-passport+jwt)
    Issue {
        /// Subject identifier (e.g., alice@example.com)
        #[arg(long = "sub")]
        sub: String,
        /// Role(s) to bind into the credential (repeatable or comma-separated)
        #[arg(long = "role", value_delimiter = ',')]
        roles: Vec<String>,
        /// Optional allowed business purposes (repeatable or comma-separated)
        #[arg(long = "purpose", alias = "allowed-purpose", value_delimiter = ',')]
        allowed_purposes: Option<Vec<String>>,
        /// Credential lifetime (default: 7d, max: 90d; e.g. 24h, 7d, 30d)
        #[arg(long = "ttl")]
        ttl: Option<String>,
        /// Ed25519 32-byte signing key (64-char hex or path to 0600/0400 key file)
        #[arg(short = 'k', long = "key", alias = "signing-key")]
        signing_key: String,
        /// Optional output file path (written with 0600 permissions on Unix)
        #[arg(short = 'o', long = "out", alias = "output")]
        output: Option<std::path::PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum Commands {
    /// Authentication commands
    Auth {
        #[command(subcommand)]
        command: AuthCommands,
    },
    /// Cryptographically signs a Policy Manifest JSON file using an Ed25519 Private Key
    Sign {
        /// Path to the JSON policy manifest to be signed
        manifest_path: String,
        /// Optional: The 32-byte Ed25519 private key in hex format. If omitted, a secure random key will be generated.
        #[arg(short = 'k', long = "key")]
        private_key_hex: Option<String>,
        /// Optional: Output path for a newly generated private key (written atomically with 0600 permissions, omitted from stdout).
        #[arg(long = "key-out")]
        key_output_path: Option<std::path::PathBuf>,
        /// Optional: Output path for the signed PolicyEnvelope. Defaults to "holonomy_master_policy.json".
        #[arg(short = 'o', long = "out")]
        output_path: Option<String>,
    },
    /// Verifies the Ed25519 signature of a Policy Manifest
    Verify {
        /// Path to the JSON policy manifest (or PolicyEnvelope) to verify
        manifest_path: String,
        /// The 32-byte Ed25519 public key in hex format
        public_key_hex: String,
        /// Optional: The hex-encoded signature (required if verifying a bare manifest payload)
        #[arg(short = 's', long = "signature")]
        signature_hex: Option<String>,
    },
    /// Inspects the schema of a Parquet dataset without downloading row-level data
    #[command(after_long_help = STORAGE_ENV_HELP)]
    Inspect {
        /// Target URI for inspection (e.g., local path or s3://...)
        target_uri: String,

        /// Generate a baseline policy JSON instead of an ASCII table
        #[arg(short = 'g', long = "generate-contract")]
        generate_contract: bool,

        /// Write the generated policy JSON to the specified file
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
    },
    /// Manage master policies
    Policy {
        #[command(subcommand)]
        command: Option<PolicyCommands>,

        /// Generate a dummy signed policy for testing
        #[arg(long = "create-dummy")]
        create_dummy: bool,

        /// Generate an unsigned policy template (payload only)
        #[arg(long = "create-template")]
        create_template: bool,

        /// Write the generated policy JSON to the specified file
        #[arg(short = 'o', long = "output")]
        output: Option<String>,
    },

    /// Manage data contracts
    Contract {
        #[command(subcommand)]
        command: ContractCommands,
    },
}

#[derive(Subcommand, Debug)]
pub enum PolicyCommands {
    /// Validate and publish a signed PolicyEnvelope JSON file to a local directory or S3/R2 bucket
    #[command(after_long_help = STORAGE_ENV_HELP)]
    Publish {
        /// Path to the signed PolicyEnvelope JSON file
        file: String,

        /// Relative object key within the bucket (defaults to "holonomy_master_policy.json")
        #[arg(short = 'k', long = "key")]
        key: Option<String>,

        /// Explicit target URI (file:///..., s3://bucket/key, or r2://bucket/key); conflicts with --bucket/--key
        #[arg(short = 't', long = "target", conflicts_with_all = ["bucket", "key"])]
        target: Option<String>,

        /// Policy bucket or local directory URI (defaults to policy.central_bucket / HOLONOMY_POLICY_BUCKET)
        #[arg(short = 'b', long = "bucket")]
        bucket: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum ContractCommands {
    /// Publish a local data contract JSON file to the S3 schema registry
    #[command(after_long_help = STORAGE_ENV_HELP)]
    Publish {
        /// Target dataset URI (e.g. s3://bucket/path/data.parquet)
        target_uri: String,

        /// Path to the local data contract JSON file
        #[arg(short = 'f', long = "file")]
        file: String,

        /// Schema registry bucket (defaults to policy.central_bucket)
        #[arg(short = 'b', long = "bucket")]
        bucket: Option<String>,
    },
}

fn read_manifest_and_key(manifest_path: &str, key_hex: &str) -> Result<(String, [u8; 32]), String> {
    let manifest_content = fs::read_to_string(manifest_path)
        .map_err(|e| format!("Failed to read manifest file '{}': {}", manifest_path, e))?;

    let key_bytes =
        hex::decode(key_hex).map_err(|e| format!("Invalid hex format for key: {}", e))?;

    if key_bytes.len() != 32 {
        return Err(format!(
            "Invalid key length: expected 32 bytes, got {}",
            key_bytes.len()
        ));
    }

    let mut key_array = [0u8; 32];
    key_array.copy_from_slice(&key_bytes);

    Ok((manifest_content, key_array))
}

pub async fn run_cli_with_args<I, T>(args: I)
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let _ = dotenvy::dotenv();
    let cli = Cli::parse_from(args);

    match cli.command {
        Commands::Auth { command } => match command {
            AuthCommands::Login {
                issuer,
                client_id,
                audience,
                jwks_url,
                scope,
                flow,
                no_browser,
                redirect_port,
                save_config,
                no_save_config,
            } => {
                let should_save_config = if save_config {
                    true
                } else if no_save_config {
                    false
                } else {
                    issuer.is_some()
                        || client_id.is_some()
                        || audience.is_some()
                        || jwks_url.is_some()
                };
                let mapped_flow = match flow {
                    AuthFlowArg::Auto => crate::cmd_auth::AuthFlow::Auto,
                    AuthFlowArg::Browser => crate::cmd_auth::AuthFlow::Browser,
                    AuthFlowArg::Device => crate::cmd_auth::AuthFlow::Device,
                };
                let options = crate::cmd_auth::LoginOptions {
                    issuer,
                    client_id,
                    audience,
                    jwks_url,
                    scope,
                    flow: mapped_flow,
                    no_browser,
                    redirect_port,
                    save_config: should_save_config,
                    config_path: None,
                };
                if let Err(e) = crate::cmd_auth::perform_login_with_options(options).await {
                    eprintln!("Auth Error: {}", e);
                    process::exit(1);
                }
            }
            AuthCommands::Logout => {
                if let Err(e) = crate::cmd_auth::perform_logout().await {
                    eprintln!("Logout Error: {}", e);
                    process::exit(1);
                }
            }
            AuthCommands::Status => {
                if let Err(e) = crate::cmd_auth::perform_status().await {
                    eprintln!("Status Error: {}", e);
                    process::exit(1);
                }
            }
            AuthCommands::Token {
                issuer,
                client_id,
                client_secret,
                scope,
                save,
            } => {
                let options = crate::cmd_auth::TokenOptions {
                    issuer,
                    client_id,
                    client_secret,
                    scope,
                    save,
                };
                match crate::cmd_auth::perform_token(options).await {
                    Ok(token) => println!("{}", token),
                    Err(e) => {
                        eprintln!("Token Error: {}", e);
                        process::exit(1);
                    }
                }
            }
            AuthCommands::Issue {
                sub,
                roles,
                allowed_purposes,
                ttl,
                signing_key,
                output,
            } => {
                let has_output = output.is_some();
                let out_display = output.clone();
                let options = crate::cmd_auth_issue::AuthIssueOptions {
                    sub,
                    roles,
                    allowed_purposes,
                    ttl,
                    signing_key,
                    output,
                };
                match crate::cmd_auth_issue::perform_auth_issue(&options) {
                    Ok(token) => {
                        if has_output {
                            println!(
                                "Issued offline passport credential and wrote to {:?}",
                                out_display.unwrap()
                            );
                        } else {
                            println!("{}", token);
                        }
                    }
                    Err(e) => {
                        eprintln!("Auth Issue Error: {}", e);
                        process::exit(1);
                    }
                }
            }
        },
        Commands::Sign {
            manifest_path,
            private_key_hex,
            key_output_path,
            output_path,
        } => {
            if key_output_path.is_some() && private_key_hex.is_some() {
                eprintln!(
                    "Error: --key-out can only be used when generating a new key (omit --key)."
                );
                process::exit(1);
            }

            let manifest_content = std::fs::read_to_string(&manifest_path).unwrap_or_else(|e| {
                eprintln!("Failed to read manifest file: {}", e);
                process::exit(1);
            });

            let (key_array, is_generated) = match private_key_hex {
                Some(hex_str) => {
                    let bytes = hex::decode(hex_str).unwrap_or_else(|_| {
                        eprintln!("Error: Invalid hex string for private key.");
                        process::exit(1);
                    });
                    if bytes.len() != 32 {
                        eprintln!(
                            "Error: Private key must be exactly 32 bytes (64 hex characters)."
                        );
                        process::exit(1);
                    }
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&bytes);
                    (arr, false)
                }
                None => {
                    let arr: [u8; 32] = rand::random();
                    (arr, true)
                }
            };

            let signature = sign_manifest(&manifest_content, &key_array).unwrap_or_else(|e| {
                eprintln!("Failed to sign manifest: {:?}", e);
                process::exit(1);
            });

            let public_key_hex = get_public_key_hex(&key_array);

            let envelope = PolicyEnvelope {
                signature: signature.clone(),
                payload: manifest_content,
            };

            let out_json = serde_json::to_string_pretty(&envelope).unwrap();
            let out_path = output_path.unwrap_or_else(|| "holonomy_master_policy.json".to_string());
            let out_path_ref = std::path::Path::new(&out_path);
            if let Some(parent) = out_path_ref.parent().filter(|p| !p.as_os_str().is_empty())
                && let Err(e) = std::fs::create_dir_all(parent)
            {
                eprintln!("Failed to create output directory {:?}: {}", parent, e);
                process::exit(1);
            }

            if let Err(e) = std::fs::write(&out_path, out_json) {
                eprintln!("Failed to write signed envelope: {}", e);
                process::exit(1);
            }

            if is_generated {
                println!("Generated new secure Ed25519 key pair.");
                if let Some(key_out) = key_output_path {
                    let key_hex = hex::encode(key_array);
                    if let Err(e) =
                        crate::cmd_auth_issue::write_atomic_0600(&key_out, key_hex.as_bytes())
                    {
                        eprintln!("Failed to write private key to {:?}: {}", key_out, e);
                        process::exit(1);
                    }
                    println!("Private Key saved with 0600 permissions to: {:?}", key_out);
                } else {
                    println!(
                        "Private Key (keep secret! Use --key-out to avoid printing to stdout): {}",
                        hex::encode(key_array)
                    );
                }
            }
            println!("Public Key (HOLONOMY_PUBLIC_KEY): {}", public_key_hex);
            println!("Signature: {}", signature);
            println!("Successfully created signed envelope at: {}", out_path);
        }
        Commands::Verify {
            manifest_path,
            public_key_hex,
            signature_hex,
        } => {
            let (file_content, key_array) =
                match read_manifest_and_key(&manifest_path, &public_key_hex) {
                    Ok(res) => res,
                    Err(e) => {
                        eprintln!("Error: {}", e);
                        process::exit(1);
                    }
                };

            let (payload_to_verify, sig_to_verify) = if let Ok(envelope) =
                serde_json::from_str::<PolicyEnvelope>(&file_content)
            {
                let sig = signature_hex.unwrap_or(envelope.signature);
                (envelope.payload, sig)
            } else {
                let sig = match signature_hex {
                    Some(s) => s,
                    None => {
                        eprintln!(
                            "Error: Provided file is not a PolicyEnvelope. You must provide --signature to verify a raw manifest."
                        );
                        process::exit(1);
                    }
                };
                (file_content, sig)
            };

            match verify_manifest(&payload_to_verify, &sig_to_verify, &key_array) {
                Ok(_) => {
                    println!("Signature valid");
                    process::exit(0);
                }
                Err(e) => {
                    eprintln!("Signature invalid: {:?}", e);
                    process::exit(1);
                }
            }
        }
        Commands::Policy {
            command,
            create_dummy,
            create_template,
            output,
        } => {
            if let Some(PolicyCommands::Publish {
                file,
                key,
                target,
                bucket,
            }) = command
            {
                match perform_policy_publish(&file, key, target, bucket).await {
                    Ok(msg) => println!("{}", msg),
                    Err(e) => {
                        eprintln!("Error publishing policy: {}", e);
                        process::exit(1);
                    }
                }
            } else if create_dummy || create_template {
                let mut principals = HashMap::new();
                let mut column_masks = HashMap::new();
                column_masks.insert("salary".to_string(), "REDACT".to_string());
                let mut tag_masks = HashMap::new();
                tag_masks.insert("pii".to_string(), "REDACT".to_string());
                principals.insert(
                    "analyst".to_string(),
                    PrincipalPolicy {
                        global_row_filters: vec!["department == 'sales'".to_string()],
                        selective_row_filters: vec![],
                        column_masks,
                        tag_masks,
                        sampling_cap: Some(1000),
                    },
                );

                let manifest = PolicyManifest {
                    version: "1.0".to_string(),
                    expires_at: None,
                    principals,
                    encryption: Some(EncryptionBlock {
                        required_tags: vec![
                            "pii".to_string(),
                            "pci".to_string(),
                            "phi".to_string(),
                        ],
                        required_columns: vec![
                            "ssn".to_string(),
                            "password".to_string(),
                            "secret".to_string(),
                            "salary".to_string(),
                            "credit_card".to_string(),
                            "dob".to_string(),
                            "email".to_string(),
                            "phone".to_string(),
                        ],
                        excluded_columns: vec![],
                        ..Default::default()
                    }),
                    purpose_bindings: Some({
                        let mut pb = std::collections::HashMap::new();
                        pb.insert("marketing_campaign".to_string(), "analyst".to_string());
                        pb
                    }),
                    ..Default::default()
                };

                let manifest_json = serde_json::to_string_pretty(&manifest).unwrap();

                let out_content = if create_template {
                    manifest_json
                } else {
                    let dummy_key = [1u8; 32];
                    let signature = sign_manifest(&manifest_json, &dummy_key).unwrap();
                    let public_key_hex = get_public_key_hex(&dummy_key);

                    let envelope = PolicyEnvelope {
                        signature,
                        payload: manifest_json,
                    };

                    let envelope_json = serde_json::to_string_pretty(&envelope).unwrap();

                    eprintln!("============================================================");
                    eprintln!("Dummy Policy Generated!");
                    eprintln!("Verifying Public Key (Hex): {}", public_key_hex);
                    eprintln!(
                        "You can use this key with 'holonomy verify <MANIFEST> <PUBLIC_KEY_HEX>'"
                    );
                    eprintln!("============================================================");

                    envelope_json
                };

                if let Some(out_file) = output {
                    if let Err(e) = std::fs::write(&out_file, &out_content) {
                        eprintln!("Error writing policy to file: {}", e);
                        process::exit(1);
                    } else {
                        println!("Policy successfully written to {}", out_file);
                    }
                } else {
                    println!("{}", out_content);
                }
            } else {
                eprintln!("Error: specify an action like --create-dummy or --create-template");
                process::exit(1);
            }
        }
        Commands::Inspect {
            target_uri,
            generate_contract,
            output,
        } => {
            let mut target = target_uri.clone();
            let reqwest_client = reqwest::Client::new();
            let config = holonomy_core::config::resolver::get_config();

            let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest());
            if !config.storage.endpoint.is_empty() {
                loader = loader.endpoint_url(&config.storage.endpoint);
            }
            if !config.storage.region.is_empty() {
                loader = loader.region(aws_config::Region::new(config.storage.region.clone()));
            } else if target.starts_with("r2://") {
                loader = loader.region(aws_config::Region::new("auto"));
            }
            let aws_config = loader.load().await;
            let s3_config = aws_sdk_s3::config::Builder::from(&aws_config)
                .force_path_style(true)
                .build();
            let s3_client = aws_sdk_s3::Client::from_conf(s3_config);

            let endpoint_override = if !config.storage.endpoint.is_empty() {
                Some(config.storage.endpoint.as_str())
            } else {
                None
            };

            if !target.starts_with("http")
                && !target.starts_with("s3://")
                && !target.starts_with("r2://")
            {
                if target.len() >= 7 && target[..7].eq_ignore_ascii_case("file://") {
                    match holonomy_core::ingestion::local_file_provider::file_uri_to_local_path(
                        &target,
                    ) {
                        Ok(local_path) => target = local_path.to_string_lossy().to_string(),
                        Err(e) => {
                            eprintln!("Error: Invalid file:// URI '{}': {}", target, e);
                            process::exit(1);
                        }
                    }
                }
                if let Ok(metadata) = std::fs::metadata(&target)
                    && metadata.is_dir()
                {
                    let _ = check_local_directory_drift(&target).await;
                    if let Some(first_file) = get_first_parquet_file(&target) {
                        target = first_file;
                    } else {
                        eprintln!("Error: No parquet files found in directory");
                        process::exit(1);
                    }
                }
            } else if (target.starts_with("s3://") || target.starts_with("r2://"))
                && !target.ends_with(".parquet")
                && let Ok(uris) =
                    list_s3_objects(&reqwest_client, &target, 51, endpoint_override).await
            {
                let drift_detected = check_drift_for_uris(&uris).await.unwrap_or(false);
                if drift_detected {
                    eprintln!(
                        "WARNING: Structural mutations (schema drift) detected within remote directory {}",
                        target
                    );
                }
                if !uris.is_empty() {
                    target = uris[0].clone();
                } else {
                    eprintln!("Error: No parquet files found in remote directory");
                    process::exit(1);
                }
            }

            match fetch_parquet_metadata(Some(&s3_client), Some(&reqwest_client), &target).await {
                Ok(metadata) => {
                    let columns = extract_columns(&metadata);

                    if generate_contract {
                        use crate::contract_gen::generate_contract;
                        let policy_json = generate_contract(&target_uri, &columns);

                        if let Some(out_file) = output {
                            if let Err(e) = std::fs::write(&out_file, &policy_json) {
                                eprintln!("Error writing policy to file: {}", e);
                                process::exit(1);
                            } else {
                                println!("Policy successfully written to {}", out_file);
                            }
                        } else {
                            println!("{}", policy_json);
                        }
                    } else {
                        let table = format_ascii_table(&columns);
                        println!("{}", table);
                    }
                }
                Err(e) => {
                    eprintln!("Error inspecting schema: {:?}", e);
                    process::exit(1);
                }
            }
        }
        Commands::Contract { command } => match command {
            ContractCommands::Publish {
                target_uri,
                file,
                bucket,
            } => match perform_contract_publish(&target_uri, &file, bucket).await {
                Ok(msg) => println!("{}", msg),
                Err(e) => {
                    eprintln!("Error publishing contract: {}", e);
                    process::exit(1);
                }
            },
        },
    }
}

fn extract_object_scheme(uri: &str) -> Option<&'static str> {
    let trimmed = uri.trim();
    if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("r2://") {
        Some("r2://")
    } else if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("s3a://") {
        Some("s3a://")
    } else if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("s3://") {
        Some("s3://")
    } else {
        None
    }
}

fn validate_relative_key(raw_key: &str) -> Result<String, String> {
    let cleaned = raw_key.trim().trim_start_matches('/');
    if cleaned.is_empty() {
        return Err("Policy object key must not be empty".to_string());
    }
    if cleaned.contains('\\') {
        return Err(format!(
            "Policy object key '{}' must not contain backslashes",
            raw_key
        ));
    }
    for segment in cleaned.split('/') {
        if segment == ".." || segment.is_empty() {
            return Err(format!(
                "Invalid policy object key '{}': path traversal or empty segment is not permitted",
                raw_key
            ));
        }
    }
    Ok(cleaned.to_string())
}

/// Validates a signed `PolicyEnvelope` + embedded `PolicyManifest` and publishes it
/// to either a local `file://` directory or an S3/R2 bucket while preserving URI schemes.
pub async fn perform_policy_publish(
    file: &str,
    key: Option<String>,
    target: Option<String>,
    bucket: Option<String>,
) -> Result<String, String> {
    let raw_content = std::fs::read_to_string(file)
        .map_err(|e| format!("Error reading policy file '{}': {}", file, e))?;

    let envelope: PolicyEnvelope = serde_json::from_str(&raw_content).map_err(|e| {
        format!(
            "File '{}' is not a valid signed PolicyEnvelope JSON (run 'holonomy sign' first): {}",
            file, e
        )
    })?;
    if envelope.signature.trim().is_empty() {
        return Err(format!(
            "PolicyEnvelope in '{}' has an empty signature",
            file
        ));
    }
    let _: PolicyManifest = serde_json::from_str(&envelope.payload).map_err(|e| {
        format!(
            "Embedded policy payload in '{}' is not a valid PolicyManifest JSON: {}",
            file, e
        )
    })?;

    let config = holonomy_core::config::resolver::get_config();

    let (scheme, resolved_bucket, object_key, local_dest) = if let Some(target_uri) = target {
        let trimmed = target_uri.trim().to_string();
        if holonomy_core::runtime::is_local_uri_or_path(&trimmed) {
            let local_path = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("file://") {
                holonomy_core::ingestion::local_file_provider::file_uri_to_local_path(&trimmed)?
            } else {
                std::path::PathBuf::from(&trimmed)
            };
            (None, String::new(), String::new(), Some(local_path))
        } else if let Some(sch) = extract_object_scheme(&trimmed) {
            let without_scheme = &trimmed[sch.len()..];
            let (bkt, obj_key) = without_scheme.split_once('/').ok_or_else(|| {
                format!(
                    "Target URI '{}' must include both bucket and object key",
                    target_uri
                )
            })?;
            let valid_key = validate_relative_key(obj_key)?;
            if bkt.trim().is_empty() {
                return Err(format!(
                    "Target URI '{}' has an empty bucket name",
                    target_uri
                ));
            }
            (Some(sch), bkt.trim().to_string(), valid_key, None)
        } else {
            return Err(format!(
                "Unsupported policy target URI '{}': expected file://, s3://, r2://, s3a://, or local path",
                target_uri
            ));
        }
    } else {
        let raw_bucket = bucket
            .filter(|b| !b.trim().is_empty())
            .unwrap_or_else(|| config.policy.central_bucket.clone());
        let resolved_bucket = holonomy_core::config::resolver::normalize_bucket_name(&raw_bucket);
        if resolved_bucket.is_empty() {
            return Err(
                "Policy bucket not configured. Pass --bucket, --target, or set policy.central_bucket (HOLONOMY_POLICY_BUCKET)."
                    .to_string(),
            );
        }
        let rel_key =
            validate_relative_key(key.as_deref().unwrap_or("holonomy_master_policy.json"))?;

        if holonomy_core::runtime::is_local_uri_or_path(&resolved_bucket) {
            let base_dir = if resolved_bucket.len() >= 7
                && resolved_bucket[..7].eq_ignore_ascii_case("file://")
            {
                holonomy_core::ingestion::local_file_provider::file_uri_to_local_path(
                    &resolved_bucket,
                )?
            } else {
                std::path::PathBuf::from(&resolved_bucket)
            };
            (
                None,
                String::new(),
                String::new(),
                Some(base_dir.join(&rel_key)),
            )
        } else {
            let sch = extract_object_scheme(&raw_bucket).unwrap_or("s3://");
            (Some(sch), resolved_bucket, rel_key, None)
        }
    };

    if let Some(dest) = local_dest {
        if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create policy directory {:?}: {}", parent, e))?;
        }
        crate::cmd_auth_issue::write_atomic_0600(&dest, raw_content.as_bytes())?;
        return Ok(format!(
            "Successfully published signed policy to file://{}",
            dest.display()
        ));
    }

    let scheme = scheme.unwrap_or("s3://");
    let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest());
    if !config.storage.endpoint.is_empty() {
        loader = loader.endpoint_url(&config.storage.endpoint);
    }
    if !config.storage.region.is_empty() {
        loader = loader.region(aws_config::Region::new(config.storage.region.clone()));
    } else if scheme == "r2://" {
        loader = loader.region(aws_config::Region::new("auto"));
    }
    let aws_cfg = loader.load().await;
    let s3_cfg = aws_sdk_s3::config::Builder::from(&aws_cfg)
        .force_path_style(true)
        .build();
    let client = aws_sdk_s3::Client::from_conf(s3_cfg);

    client
        .put_object()
        .bucket(&resolved_bucket)
        .key(&object_key)
        .content_type("application/json")
        .body(aws_sdk_s3::primitives::ByteStream::from(
            raw_content.into_bytes(),
        ))
        .send()
        .await
        .map_err(|e| {
            format!(
                "Failed to upload policy to {}{}/{}: {}",
                scheme, resolved_bucket, object_key, e
            )
        })?;

    Ok(format!(
        "Successfully published signed policy to {}{}/{}",
        scheme, resolved_bucket, object_key
    ))
}

/// Publishes a local JSON data contract to either a `file://` local registry or an S3/R2 registry.
pub async fn perform_contract_publish(
    target_uri: &str,
    file: &str,
    bucket: Option<String>,
) -> Result<String, String> {
    let contract_json = std::fs::read_to_string(file)
        .map_err(|e| format!("Error reading contract file '{}': {}", file, e))?;

    let config = holonomy_core::config::resolver::get_config();
    let raw_bucket = bucket
        .filter(|b| !b.is_empty())
        .unwrap_or_else(|| config.policy.central_bucket.clone());
    let output_scheme = extract_object_scheme(&raw_bucket)
        .or_else(|| extract_object_scheme(target_uri))
        .unwrap_or("s3://");
    let resolved_bucket = holonomy_core::config::resolver::normalize_bucket_name(&raw_bucket);

    if resolved_bucket.is_empty() {
        return Err(
            "Schema registry bucket not configured. Pass --bucket or set policy.central_bucket (HOLONOMY_POLICY_BUCKET)."
                .to_string(),
        );
    }

    if holonomy_core::runtime::is_local_uri_or_path(&resolved_bucket) {
        let local_registry =
            holonomy_core::schema::local_registry::LocalSchemaRegistryProvider::from_uri(
                &resolved_bucket,
            )?;
        let written_path = local_registry.publish_contract(target_uri, &contract_json)?;
        return Ok(format!(
            "Successfully published contract for '{}' to {:?}",
            target_uri, written_path
        ));
    }

    let endpoint = if !config.storage.endpoint.is_empty() {
        Some(config.storage.endpoint.clone())
    } else {
        None
    };
    let region = if !config.storage.region.is_empty() {
        Some(config.storage.region.clone())
    } else if output_scheme == "r2://" || target_uri.starts_with("r2://") {
        Some("auto".to_string())
    } else {
        None
    };

    let provider = holonomy_core::schema::s3_registry::S3SchemaRegistryProvider::new(
        resolved_bucket.clone(),
        endpoint,
        region,
    );

    let key = provider
        .publish_contract(target_uri, &contract_json)
        .await
        .map_err(|e| e.to_string())?;
    Ok(format!(
        "Successfully published contract for '{}' to {}{}/{}",
        target_uri, output_scheme, resolved_bucket, key
    ))
}
