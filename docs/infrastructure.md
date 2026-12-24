# Infrastructure & Security Integrations

## Key Management Systems (KMS)
Holonomy relies on external Key Management Systems to perform cryptographic "Envelope Unwrapping" of the Data Encryption Keys (DEKs). The core encryption logic is agnostic to the provider, using adapters located in `holonomy-core/src/adapters/`.

**Supported Adapters:**

- **AWS KMS**: Supported natively using standard AWS credential chains for unwrapping symmetric keys.
- **GCP KMS**: Supported natively using Application Default Credentials (ADC) or an explicit service-account credential/token file (`kms.credential`, `kms.token_file_path`, `HOLONOMY_KMS_CREDENTIAL`, `HOLONOMY_KMS_TOKEN_FILE_PATH`).
- **HashiCorp Vault**: Experimental. Connects via Transit Secrets Engine endpoints, resolving the Vault token from `kms.credential`, `kms.token_file_path`, or the `VAULT_TOKEN` environment variable.
- **Self-Managed Local Keys (`keyfile` / `env`)**: Uses externally generated 32-byte symmetric keys (64-char hex or base64) stored in `0600`/`0400` owner-only files (`kms.key_file`, `kms.key_dir`, `HOLONOMY_KMS_KEY_FILE`, `HOLONOMY_KMS_KEY_DIR`) or `env://<VAR>` with versioned AES-256-GCM + AAD wrapping. Holonomy does not generate or store team keyrings.
- **Write-Only Asymmetric Sealing (`age`)**: Consumes externally generated `age1...` public recipient keys (for write-only producers) and `AGE-SECRET-KEY-1...` identity keys (for readers, `0600`/`0400` on Unix) with canonical AAD framed inside the sealed payload.
- **Guardrail-Only (`none`)**: Disables encryption at rest; permitted **only** when signed policy explicitly declares `encryption.mode = "guardrail_only"`. Omitted or empty encryption blocks fail closed.
- **Guarded Test Mode (`mock`)**: Strictly for local tests; emits a stderr warning and refuses non-localhost/non-`file://` targets.

> **Multi-Key & Migration Config (`[kms]`):** Map policy logical key aliases via `[kms.key_aliases]` (e.g., `pii = "local://pii-v1"`). When migrating writes to cloud KMS while keeping historical local datasets readable, add read-only entries under `[[kms.fallback_providers]]` routed by canonical key-ID prefix (`local://`, `env://`, `age://`, `arn:aws:kms:`, `alias/`, `projects/`, `vault://`). Fallback providers reject `"mock"` and `"none"`. Set `HOLONOMY_KMS_REGION` to override `[kms] region`.

### Key Creation Guidelines & Nuances

Holonomy uses **Envelope Encryption**. This means Holonomy generates a random 128-bit AES Data Encryption Key (DEK) locally, uses the DEK to encrypt the Parquet data, and then asks your KMS to encrypt (wrap) that DEK. Because the DEK is a small, symmetric AES key, your KMS keys **must** be configured specifically for symmetric encryption.

**Crucial Key Nuances:**

* **Must be Symmetric:** You *cannot* use Asymmetric (RSA/ECC) keys. Asymmetric keys are for signing or encrypting tiny payloads directly, not for high-speed DEK wrapping.
* **AWS KMS:** When creating a key in AWS KMS, you must select **Symmetric** as the Key type and **Encrypt and decrypt** as the Key usage. (The default `SYMMETRIC_DEFAULT` spec is correct).
* **GCP Cloud KMS:** When creating a Key Ring and Key in GCP, the Purpose must be set to **Symmetric encrypt/decrypt**. You cannot use MAC or Asymmetric sign/decrypt keys.
* **HashiCorp Vault:** When creating a key in the Transit engine (e.g., `vault write -f transit/keys/my-key`), the default type (`aes256-gcm96`) works perfectly. Do not use types like `rsa-2048` or `ecdsa-p256`.
* **Hardware Security Modules (HSM):** HSM-backed symmetric keys are fully supported across all providers (e.g., AWS CloudHSM backend) as long as the KMS exposes them as standard symmetric endpoints.

## Authentication & Identity Providers

Holonomy resolves caller identity cryptographically at the FFI boundary before evaluating any access policy. Instead of forcing every team into a single Identity Provider (IdP) setup, Holonomy supports **six explicit identity modes** via `[auth] provider` (or `HOLONOMY_IDENTITY_PROVIDER` / `holonomy.init(identity_provider=...)`):

### Authentication Mode Decision Matrix

| Mode (`[auth] provider`) | Best For | External IdP Setup Needed | How Identity Is Verified | Policy `principals` Keys | Credential Setup / Login |
|---|---|---|---|---|---|
| `mock` | Local dev, unit tests, offline prototypes | None | Literal `user_context` string (defaults to `"mock-user"`; warns and rejects non-localhost targets; `trust_level = mock`) | Exact `user_context` string | None |
| `declared` | Solo practitioners, local AI-agent sandboxes | None | Explicit role/context or local env/`.git/config` fallback (no `git` subprocess; `trust_level = declared`). Passing `user_context="analyst"` scopes `principals=["analyst"]` while audit `user_hash` remains attributed to the ambient local user (e.g., `$USER` / `LOGNAME` / `.git/config` email). | Declared role / user string | None |
| `signed_token` | Small teams without Okta/Entra/Keycloak | None (dedicated `[auth] public_key`) | Offline EdDSA JWT (`alg: EdDSA`, `typ: holonomy-passport+jwt`, `exp` required, 7d default / 90d cap; `trust_level = offline_signed`) | JWT `sub`, `roles`, enforced `allowed_purposes` | `holonomy auth issue` (`0600` credential file) |
| `aws_iam` | AWS-native teams (EC2, ECS, EKS IRSA, AWS SSO laptops) | None (uses AWS IAM / STS) | Live AWS STS `GetCallerIdentity` call (300s volatile cache; fail-closed; `trust_level = cloud_iam`) | Role/user name (`DataScientistRole`), canonical IAM role ARN, full STS caller ARN, session email | `aws sso login`, `AWS_PROFILE`, IAM instance/task role |
| `gcp_iam` | GCP-native teams (GKE, GCE, Cloud Run, `gcloud` laptops) | None (uses GCP IAM) | Live Google OAuth2 `tokeninfo` check requiring verified email (300s volatile cache; fail-closed; `trust_level = cloud_iam`) | Verified GCP `email` (`etl@proj.iam.gserviceaccount.com`), numeric `sub` | `gcloud auth application-default login` (ADC), SA JSON, or token file |
| `oidc` *(default)* | Multi-cloud SSO, Keycloak, Okta, Azure Entra ID, Auth0 | One shared Public OIDC client | Offline JWKS RSA signature + `iss` / `aud` / `exp` claim checks (`trust_level = verified_idp`) | JWT `sub`, `client_id`, `groups`, `roles`, `realm_access.roles` | `holonomy auth login`, `HOLONOMY_CLIENT_SECRET`, or K8s/JWT cascade |

> **Dedicated Authentication Key (`[auth] public_key` / `HOLONOMY_AUTH_PUBLIC_KEY`):** For `signed_token` mode, configure a dedicated 64-hex-char Ed25519 verifying key separate from `[policy] public_key`. Startup rejects identical keys to preserve domain separation.

> **Local Policy Directories (`[policy]`):** Point `central_bucket = "file://./policies"` to load Git-tracked policies with `Global > Domain > Local` hierarchy and full Ed25519 verification whenever `public_key` is set. Unsigned local loading (`allow_unsigned_local = true` / `HOLONOMY_ALLOW_UNSIGNED_LOCAL=true`) is permitted **only** on `file://` directories with explicit `encryption.mode = "guardrail_only"` and no verifying key configured.

### Zero-OIDC Cloud IAM Authentication (`aws_iam` and `gcp_iam`)

If your analysts and compute jobs already authenticate with AWS IAM or GCP IAM, you do not need to deploy Keycloak or register OIDC applications. Setting `provider = "aws_iam"` or `provider = "gcp_iam"` resolves the active caller identity directly against the cloud provider, ignores `~/.holonomy/credentials`, `HOLONOMY_JWT`, and OIDC `issuer`/`jwks_url` settings, and fails closed if credentials are missing, expired, or rejected.

#### AWS IAM (`provider = "aws_iam"`)

Configure AWS IAM identity via `.holonomy.toml`, environment variables, or Python:

```toml
# .holonomy.toml
[auth]
provider = "aws_iam"
```

```bash
export HOLONOMY_IDENTITY_PROVIDER="aws_iam"
```

```python
import holonomy

holonomy.init(
    kms_provider="aws",
    kms_key_id="arn:aws:kms:us-east-1:123456789012:key/...",
    policy_bucket="s3://my-policy-bucket",
    public_key="<64-hex-char-ed25519-public-key>",
    identity_provider="aws_iam",
)

# Omit user_context: Holonomy verifies AWS STS GetCallerIdentity automatically
stream = holonomy.scan("s3://data-lake/users.parquet", purpose="analytics")
```

- **Credential Discovery:** Uses the standard AWS SDK credential chain (`AWS_PROFILE` / `aws sso login`, EKS IRSA, ECS task roles, EC2 IMDSv2, or `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`). Set `HOLONOMY_STS_ENDPOINT` only when routing through a custom VPC or test STS endpoint.
- **Principal Normalization:** For a caller ARN such as `arn:aws:sts::123456789012:assumed-role/DataScientistRole/alice@company.com`, Holonomy extracts all of the following principals:
  - `DataScientistRole` (role or IAM user short name)
  - `arn:aws:iam::123456789012:role/DataScientistRole` (canonical IAM role ARN)
  - `arn:aws:sts::123456789012:assumed-role/DataScientistRole/alice@company.com` (exact caller ARN)
  - `alice@company.com` (assumed-role session name, also populated as `email` when it contains `@`)
- **Matching Policy Example:**

```json
{
  "version": "1.0",
  "principals": {
    "DataScientistRole": {
      "column_masks": { "email": "REDACT" }
    },
    "arn:aws:iam::123456789012:role/DataAdminRole": {
      "column_masks": { "email": "PLAINTEXT" }
    }
  }
}
```

#### GCP IAM (`provider = "gcp_iam"`)

Configure GCP IAM identity via `.holonomy.toml`, environment variables, or Python:

```toml
# .holonomy.toml
[auth]
provider = "gcp_iam"
```

```bash
export HOLONOMY_IDENTITY_PROVIDER="gcp_iam"
```

```python
import holonomy

holonomy.init(
    kms_provider="gcp",
    kms_key_id="projects/<project>/locations/<loc>/keyRings/<ring>/cryptoKeys/<key>",
    policy_bucket="s3://my-policy-bucket",
    public_key="<64-hex-char-ed25519-public-key>",
    identity_provider="gcp_iam",
)

# Omit user_context: Holonomy verifies ADC / Service Account identity via Google tokeninfo
stream = holonomy.scan("s3://data-lake/users.parquet", purpose="analytics")
```

- **Credential Discovery:** Resolves an OAuth2 access token from explicit `kms.credential` (raw token or JSON file path), `kms.token_file_path` (service account JSON key or token file), or GCP Application Default Credentials (`gcloud auth application-default login`, GKE Workload Identity, or GCE metadata server). Set `HOLONOMY_GCP_TOKENINFO_URL` only to point at a custom/mock `tokeninfo` endpoint.
- **Verified Email Requirement:** Holonomy rejects unverified GCP accounts fail-closed and emits both the verified email address (e.g., `etl-worker@my-proj.iam.gserviceaccount.com`) and the numeric Google `sub` as policy principals:

```json
{
  "version": "1.0",
  "principals": {
    "etl-worker@my-proj.iam.gserviceaccount.com": {
      "column_masks": { "email": "HASH" }
    }
  }
}
```

### Switching Between Authentication Modes Safely

1. **Resolution Precedence (6-Tier Cascade):** `holonomy.init(identity_provider=...)` overrides `HOLONOMY_IDENTITY_PROVIDER` (or legacy `HOLONOMY_AUTH_PROVIDER`), which overrides `.holonomy.toml` (`[auth] provider`), `~/.config/holonomy/config.toml`, `/etc/holonomy/config.toml`, and finally the default `"oidc"` mode. When a higher-precedence tier sets a non-empty `auth.issuer` without setting `auth.jwks_url`, any inherited lower-tier `auth.jwks_url` is cleared so OIDC Discovery targets the active issuer. Pass `ignore_config_files=True` to `holonomy.init(...)` in tests or notebooks to suppress system/user/project TOML files completely, and call `holonomy.debug_config()` to inspect resolved non-secret values and their winning tier. Pass `telemetry_endpoint=""` to explicitly disable an inherited lower-tier telemetry sink.
2. **Quick Switch:** Export an override in your shell or update `[auth] provider` in `.holonomy.toml`:
   ```bash
   export HOLONOMY_IDENTITY_PROVIDER=aws_iam   # or gcp_iam | oidc | mock
   ```
3. **Automatic Credential Isolation:** When you switch to `mock`, `declared`, `aws_iam`, or `gcp_iam`, Holonomy never reads `~/.holonomy/credentials` or `HOLONOMY_JWT`—you do not need to log out or delete OIDC token files just to test locally or switch to Cloud IAM.
4. **Always Verify After Switching:** Run `holonomy auth status` before running pipelines to confirm the active `Identity Provider`, live verification result, and exact `Policy Principals` strings:
   ```bash
   holonomy auth status
   ```
5. **KMS Key Encryption Key Boundary:** `identity_provider` (`mock`, `declared`, `signed_token`, `aws_iam`, `gcp_iam`, or `oidc`) is independent of `kms_provider` (`none`, `keyfile`/`env`, `age`, `aws`, `gcp`, `vault`, or guarded `mock`), **but** files encrypted with one KMS provider (for example `mock` or `keyfile`) cannot be unwrapped by another unless configured as a read-only historical fallback in `[[kms.fallback_providers]]` with Holonomy v2 `master_key_id` metadata. Always re-encrypt Parquet/Iceberg datasets when permanently migrating off Mock KMS.

### Enterprise OIDC Authentication (`oidc` — Default)

Holonomy implements strict cryptographic OpenID Connect (OIDC) JWT validation directly at the FFI boundary whenever `provider` is `"oidc"` or unset.

#### Step 1: Infrastructure Team Configures the IdP
Your infrastructure or security team must first configure your Identity Provider (Keycloak, Azure Entra, Auth0, Okta) to support both human analysts and machine workloads:

1. **Create a Single Organization-Wide Public OIDC Client:** Create **one** client application for your organization in your IdP (e.g., `Client ID: holonomy-cli`) — you do **not** register individual analyst laptops or workstations.
2. **Set as a Public Client:** Configure the client to be a **Public Client** (Client Authentication = Off). Holonomy supports PKCE natively so it never requires a `client_secret` on analyst machines.
3. **Configure Local Browser Redirect & Device Flow:**
   - **Browser PKCE (default on desktop):** Add `http://127.0.0.1/*` (RFC 8252 loopback redirect URI matching `http://127.0.0.1:<port>/callback`, or `http://localhost/*`) to the client's Valid Redirect URIs.
   - **Device Authorization Grant (headless / SSH fallback):** Enable the OAuth 2.0 Device Authorization Grant (RFC 8628) so analysts on remote SSH/Jupyter terminals can approve login from another device.
4. **Enable Refresh Tokens (`offline_access`):** Allow `offline_access` / refresh tokens on the client so Holonomy can silently renew short-lived access tokens without prompting analysts to log in again.
5. **Define Audience (Optional but Recommended):** Define a custom audience (e.g., `api://holonomy-prod`) to prevent token reuse attacks.

#### Step 1b: Granting Access & Writing Policies (Principal Mapping)
Once the IdP is configured, the Security/Access team grants the user the appropriate groups or roles in the IdP, and the Data Owner writes a Policy Manifest (`holonomy_master_policy.json`) matching those principals.

Holonomy evaluates access by extracting strings from the JWT and flattening them into a single unified list of **"Principals"**. It supports multiple IdPs by extracting from all of the following JWT claims:

*   `sub` (The unique User ID)
*   `client_id` (The Machine/Service Account ID)
*   `groups` (Standard groups used by Okta and Azure Entra Groups)
*   `roles` (Standard roles used by Azure Entra App Roles and Okta custom claims)
*   `realm_access.roles` (The default role structure used by **Keycloak**)

**How it works in practice:**

1. **In the IdP:** The Security team assigns a user to a Group or Role (e.g., assigning a user the Keycloak Realm Role `"data-scientist"`, or an Entra Group `"data-scientist"`). 
2. **In the JWT:** When the user authenticates, the JWT contains that string in one of the claims above (e.g., `"realm_access": {"roles": ["data-scientist"]}`).
3. **In the Policy (`holonomy_master_policy.json`):** Use that exact string as the key in the `principals` block (see the [Policy Authoring Guide](policy_authoring.md)):
```json
{
  "version": "1.0",
  "principals": {
    "data-scientist": {
      "global_row_filters": ["department == 'analytics'"],
      "column_masks": {
        "email": "HASH"
      },
      "tag_masks": {
        "pii": "REDACT"
      }
    },
    "specific-user-uuid-1234": {
      "column_masks": {
        "email": "PLAINTEXT"
      }
    }
  }
}
```
If the user's JWT contains `"data-scientist"` in *any* of the supported claims, Holonomy matches it to the `"data-scientist"` block in the policy and applies those visibility rules.

#### Step 1c: Providing IdP Coordinates to Holonomy
Holonomy only requires your `issuer` URL (and `client_id` if different from `holonomy-cli`). Via standard OpenID Connect Discovery (`{issuer}/.well-known/openid-configuration`), Holonomy automatically resolves `jwks_uri`, authorization/device endpoints, token endpoints, and revocation endpoints—making manual `jwks_url` configuration optional across Keycloak, Okta, Entra ID, and Auth0.

You can onboard a machine in one command:
```bash
holonomy auth login --issuer https://sso.company.com/realms/data --client-id holonomy-cli
```
This automatically discovers your IdP endpoints, logs you in, and persists the non-secret `[auth]` block to your user config (`~/.config/holonomy/config.toml` on Linux).

Alternatively, platform teams can distribute settings via any tier of the hierarchical configuration resolver (highest priority first):

1. **Environment Variables** (Ideal for CI/CD and Docker containers)
2. **Project-level TOML** (`.holonomy.toml` in your project root or any parent directory)
3. **User-level TOML** (`~/.config/holonomy/config.toml` or `$XDG_CONFIG_HOME/holonomy/config.toml`)
4. **System-level TOML** (`/etc/holonomy/config.toml`)

**Example TOML Configuration:**
If you are using a `.holonomy.toml` or `/etc/holonomy/config.toml` file, configure the `[auth]` block like this:
```toml
[auth]
# Required for CLI login and automatic OIDC Discovery
issuer = "http://localhost:8080/realms/master"

# Optional: Explicit JWKS URL (auto-discovered from issuer when omitted)
# jwks_url = "http://localhost:8080/realms/master/protocol/openid-connect/certs"

# Must match the Public Client ID you created in Step 1 (defaults to "holonomy-cli")
client_id = "holonomy-cli"

# Optional: Enforce a strict Audience to prevent token reuse
# audience = "api://holonomy-prod"
```

**Example Environment Variables (.env or export):**
```bash
export HOLONOMY_ISSUER="http://localhost:8080/realms/master"
export HOLONOMY_CLIENT_ID="holonomy-cli"
# Optional overrides:
# export HOLONOMY_JWKS_URL="http://localhost:8080/realms/master/protocol/openid-connect/certs"
# export HOLONOMY_AUDIENCE="api://holonomy-prod"
```

#### Step 2a: Human Analysts Authenticate via CLI
Data Scientists and Analysts do not need to manage tokens manually. They simply use the Holonomy CLI:

1. The analyst runs `holonomy auth login` in their terminal (or `holonomy auth login --issuer <URL>` on first run).
2. Locally, Holonomy opens the browser directly for OIDC Authorization Code + PKCE on an ephemeral loopback port (`127.0.0.1`). In SSH/CI/headless environments, it automatically falls back to the OIDC Device Authorization Flow.
3. The analyst completes SSO/MFA in the browser.
4. The CLI stores the access token and refresh token in `~/.holonomy/credentials` with strict `0600` file permissions.
5. When the analyst runs Python/DuckDB/Polars scripts, the Holonomy SDK automatically reads `~/.holonomy/credentials` and **silently refreshes** expiring access tokens before they lapse.

#### Step 2b: CI/CD & Servers Authenticate via Environment or Client Credentials
For headless environments (Kubernetes, Airflow, GitHub Actions), Holonomy operates as an "Identity Consumer" and also supports native OAuth2 `client_credentials` exchange:

1. **Service Accounts (Dynamic Rotation):** For long-running pipelines in Kubernetes or Cloud Run, set the `HOLONOMY_CREDENTIAL_FILE` environment variable to point to your dynamically mounted Identity Token (e.g., `/var/run/secrets/kubernetes.io/serviceaccount/token`). Holonomy natively re-reads this file on every operation, seamlessly handling automatic infrastructure token rotations with zero downtime.
2. **Native OAuth2 Client Credentials:** For non-Kubernetes jobs (cron, Airflow, VMs) using an IdP service account, set `HOLONOMY_ISSUER`, `HOLONOMY_CLIENT_ID`, and `HOLONOMY_CLIENT_SECRET` (plus optional `HOLONOMY_AUTH_SCOPE`). The SDK and `holonomy auth token` natively fetch, cache, and renew tokens on demand without external scripts.
3. **Static Token Injection:** For simpler setups, pass the raw token string via `HOLONOMY_JWT`.

*Note: Holonomy automatically checks standard credential sources before giving up. The exact resolution order is:*

1. `holonomy.init(credential_file=...)` (Explicit programmatic override)
2. `HOLONOMY_CREDENTIAL_FILE` (Explicit env override)
3. `HOLONOMY_JWT` (Explicit env override)
4. `HOLONOMY_CLIENT_SECRET` (Native OAuth2 `client_credentials` exchange)
5. `AWS_WEB_IDENTITY_TOKEN_FILE` (AWS EKS / IAM)
6. `AZURE_FEDERATED_TOKEN_FILE` (Azure AKS / Workload Identity)
7. `/var/run/secrets/kubernetes.io/serviceaccount/token` (Kubernetes)
8. `~/.holonomy/credentials` (CLI Auth Login with silent refresh)


### Audience Enforcement (`aud`)
If your Infra team configured an Audience in Step 1, enforce it by setting `HOLONOMY_AUDIENCE=api://holonomy-prod`. Holonomy will strictly validate the `aud` claim. For internal tools where this is too restrictive, you can safely leave `HOLONOMY_AUDIENCE` unset; Holonomy will still cryptographically verify the RSA signature and Issuer.

## Apache Iceberg Catalogs & Vended Storage Credentials
Holonomy integrates with any `pyiceberg`-compatible catalog (`pip install "holonomy[iceberg]"`), including REST catalogs (Apache Polaris, Tabular, Lakekeeper, Databricks Unity REST, Cloudflare R2 Data Catalog), AWS Glue, PostgreSQL/SQLite SQL catalogs, Hive Metastore, and Nessie:

- **Catalog Metadata Plane vs. Encrypted Data Plane:** `pyiceberg` handles catalog authentication, snapshot/manifest planning, and vended credential retrieval, while Holonomy's Rust core owns storage I/O (`s3://`, `s3a://`, `r2://`, `file://`), envelope encryption (`PKMT1` / Holonomy), Merge-on-Read delete reconciliation, and RBAC masking.
- **Vended S3 STS Credential Isolation:** When a catalog supplies short-lived S3 credentials via `table.io.properties` (`s3.access-key-id`, `s3.secret-access-key`, `s3.session-token`, `s3.endpoint`, and `s3.region` / `client.region`), Holonomy pins those credentials exclusively to an isolated S3 client and multipart uploader. Persistent Iceberg `table.properties` are ignored for S3 credentials/endpoints, ambient host AWS SDK / IMDS discovery is skipped while vended tokens are active, and `s3.endpoint` must be a valid `http://` or `https://` URL.
- **Separation of Storage and KMS Boundaries:** Vended STS credentials only authorize object reads/writes in storage. Unwrapping encrypted column DEKs still requires independent KMS access (AWS IAM `kms:Decrypt`, GCP ADC/token, or Vault transit token) for the target KEK.

See [Cookbook: Apache Iceberg & Catalogs](cookbook_iceberg_catalogs.md) for catalog configuration recipes and production checklists.

## Audit Trails & Telemetry
Every cryptographic action (e.g., DEK unwrap request, Policy rejection, Successful decryption) generates a security event.

To ensure analytics performance is never blocked by security logging, Holonomy uses the `AuditRingBuffer` and `AuditBroadcaster` modules:

- Events are pushed onto an asynchronous, non-blocking lock-free ring buffer (`Overflow-Drop` under saturation so queries never stall).
- A background task drains this buffer and posts batches over HTTP/HTTPS to your configured `telemetry.endpoint` (see [Audit Telemetry API](api/audit_api.md)).

## Applying Commercial Licenses

Holonomy uses a cascade resolution system to discover and apply license envelopes. The engine checks the following locations in order, stopping at the first valid license it finds:

1. **Environment Variable:** Set `HOLONOMY_LICENSE_KEY` to the JSON payload of your license envelope.
   ```bash
   export HOLONOMY_LICENSE_KEY='{"signature": "...", "payload": "..."}'
   ```

2. **Configuration File (TOML):** Provide the license key via any of the standard 6-tier configuration TOML files (e.g., `.holonomy.toml`, `~/.config/holonomy/config.toml`, `/etc/holonomy/config.toml`).
   ```toml
   [license]
   key = '''{"signature": "...", "payload": "..."}'''
   ```

3. **S3 Central Policy Bucket Fallback:** If no license is found locally, Holonomy automatically attempts to download a file named `holonomy.lic` from the root of your configured central policy bucket (`policy.central_bucket`). This lets you deploy a license across your organization centrally without updating individual developer workstations.
