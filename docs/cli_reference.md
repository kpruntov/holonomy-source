# Holonomy CLI Reference

The `holonomy inspect` CLI is a powerful DevOps and Platform Engineering tool bundled automatically when you install the Holonomy Python wheel. It is designed to safely interact with massive remote datasets, perform structural schema extraction, detect drift, and scaffold JSON Data Contracts—without ever downloading full multi-gigabyte Parquet files.

## Remote Data Inspection
You can point the CLI directly at cloud storage URIs.
Holonomy natively supports both AWS S3 and Cloudflare R2 object storage routing.

```bash
# Inspecting an AWS S3 bucket
holonomy inspect s3://my-bucket/dataset-v1/

# Inspecting a Cloudflare R2 bucket
holonomy inspect r2://my-cloudflare-bucket/dataset-v1/
```

### S3 / R2 Listing Behavior
When pointing `holonomy inspect` at an S3/R2 prefix, directory listing uses unsigned `reqwest` `ListObjectsV2` HTTP requests (supporting public buckets or custom endpoints) in lexicographic order, sampling up to **50 Parquet files** for schema drift comparison. Footer metadata range reads use the configured storage endpoint (`AWS_ENDPOINT_URL`) and AWS SDK credentials for private Parquet files.

- `AWS_ACCESS_KEY_ID`: Your AWS or Cloudflare R2 Access Key (for private Parquet footer reads)
- `AWS_SECRET_ACCESS_KEY`: Your AWS or Cloudflare R2 Secret Key
- `HOLONOMY_STORAGE_ENDPOINT` / `AWS_ENDPOINT_URL`: For R2 or MinIO, set to your account's S3-compatible endpoint (e.g., `https://<ACCOUNT_ID>.r2.cloudflarestorage.com`)
- `HOLONOMY_STORAGE_REGION` / `AWS_REGION`: Defaults to `auto` for `r2://` URIs or `us-east-1` for AWS S3

### Automatic Directory Traversal & Schema Drift Detection
If you point `holonomy inspect` at a *directory* instead of a single file, the tool behaves as a drift detector:

1. It lists the directory contents (lexicographically for S3/R2 prefixes).
2. It checks up to **50 Parquet files** from the listing.
3. It downloads the Parquet metadata footers for each sampled file.
4. It compares the structural schema across all sampled files to detect drift.

If `part-001.parquet` contains a different column layout or type structure than `part-002.parquet`, the CLI will aggressively warn you of structural mutations (Schema Drift) before you attempt to ingest or rely on the data in a downstream pipeline.

## Generating Baseline Data Contracts (`--generate-contract` / `-g`)
Instead of manually mapping columns by hand to build a `DataContract` for the `holonomy.write()` validator, you can instruct the CLI to automatically build a baseline JSON Data Contract directly from the physical reality of the Parquet footers.

```bash
holonomy inspect s3://my-bucket/dataset/ --generate-contract --output contract.json
```
*(Aliases: `-g` for generate, `-o` for output)*

### What happens under the hood?
1. The CLI reads the physical and logical Arrow types from the remote metadata.
2. It maps the physical/logical types to their string equivalents required by the `Validator` struct (e.g., `INT32` -> `"int32"`, `BYTE_ARRAY` -> `"binary"`, or `"string"` when UTF-8 logical type is set).
3. It scaffolds a valid `DataContract` JSON document (containing `name`, `version`, and the `columns` array).

You can then pass this `contract.json` into the `holonomy.write()` API to guarantee your structural edge constraints perfectly match the shape of the existing data on S3.

## Policy Management (`holonomy policy`)
The CLI provides tooling for generating and verifying cryptographic Policy Manifests. Policies manage Data Governance, Role-Based Access Control (RBAC), and Data Masking.

### Creating Policy Templates & Dummy Policies
You can generate an unsigned policy template (the raw JSON payload) to serve as a starting point for authoring your own governance policies:
```bash
holonomy policy --create-template -o template.json
```

**Date & Timestamp Filtering Note:** When authoring row filters in your template (e.g., `join_date > '2025-01-01'`), the governance engine automatically supports standard ISO 8601 / RFC 3339 datetime strings, as well as custom format `dd-mm-yyyyThh:mm:ss:MMM`. It will dynamically parse these strings and evaluate them accurately against underlying Arrow `Date32`, `Date64`, or `Timestamp` columns.

For testing purposes, you can also generate a mock signed `PolicyEnvelope`:
```bash
holonomy policy --create-dummy
```
*Note: The `--create-dummy` command outputs both the signed `PolicyEnvelope` and the corresponding Public Key (Hex) needed to verify it.*

### Publishing a Signed Policy (`holonomy policy publish`)
Validate a signed `PolicyEnvelope` (and its embedded `PolicyManifest`) and upload it to a local `file://` directory or S3/R2 bucket while preserving URI schemes:
```bash
# Publish to central bucket (policy.central_bucket / HOLONOMY_POLICY_BUCKET) as holonomy_master_policy.json
holonomy policy publish signed_envelope.json

# Publish to a specific bucket and relative key (global/domain/local)
holonomy policy publish signed_envelope.json --bucket r2://my-policy-bucket --key domain/orders/holonomy_master_policy.json

# Publish to an explicit target URI (file://, s3://, r2://, or s3a://)
holonomy policy publish signed_envelope.json --target r2://my-policy-bucket/holonomy_master_policy.json
```

### Verifying a Policy
You can verify the cryptographic integrity of a generated Policy Envelope:
```bash
holonomy verify <path/to/policy.json> <public_key_hex> [--signature <signature_hex>]
```
If the policy file is a JSON `PolicyEnvelope` containing a `.signature` field, the `--signature` argument is entirely optional, drastically improving DX.

## Authentication (`holonomy auth`)
Inspect your resolved identity across **all six providers** (`mock`, `declared`, `signed_token`, `aws_iam`, `gcp_iam`, and `oidc`), issue offline EdDSA passport credentials, or authenticate interactively and fetch tokens in `oidc` mode:

### Checking Your Active Identity (`holonomy auth status`)
Run `holonomy auth status` after configuring or switching `[auth] provider` / `HOLONOMY_IDENTITY_PROVIDER`:
```bash
holonomy auth status
```

- **`declared` mode:** Resolves explicit context or local env / `.git/config` email (no `git` subprocess) and reports `Trust Level : declared` (unverified, audit attribution only).
- **`signed_token` mode:** Verifies your offline `holonomy-passport+jwt` credential (`[auth] credential_file`, `HOLONOMY_JWT`, or `~/.holonomy/credentials`) against `[auth] public_key` (distinct from `[policy] public_key`), reporting `Trust Level : offline_signed`, expiry, `Allowed Purposes`, and `Policy Principals`.
- **`aws_iam` mode:** Invokes AWS STS `GetCallerIdentity` live and prints `Trust Level : cloud_iam`, your verified caller ARN, email/session, and normalized `Policy Principals`.
- **`gcp_iam` mode:** Validates your active GCP Application Default Credentials against Google `tokeninfo` and prints `Trust Level : cloud_iam`, verified email, `sub`, and `Policy Principals`.
- **`oidc` mode *(default)*:** Inspects your active credential source, token expiry, refresh token status, decoded claims (`sub`, `email`, `iss`, `aud`), `Trust Level : verified_idp`, `Policy Principals`, and live JWKS verification.
- **`mock` mode:** Confirms `Trust Level : mock` and localhost/`file://`-only guard enforcement.

### Issuing Offline Passport Credentials (`signed_token` Mode)
Mint a compact EdDSA JWT (`alg: "EdDSA"`, `typ: "holonomy-passport+jwt"`) signed with your dedicated `[auth]` Ed25519 private key (keep separate from your `[policy]` signing key):
```bash
holonomy auth issue \
  --sub alice@example.com \
  --role analyst,reader \
  --purpose analytics \
  --ttl 7d \
  --key ~/.holonomy/auth_ed25519.key \
  --out ~/.holonomy/credentials
```
- **TTL bounds:** Defaults to `7d`, configurable up to `90d` (policies may enforce a stricter `max_credential_ttl_secs`).
- **Key & output safety:** Accepts a `0600`/`0400` key file (or 64-char hex seed) and writes `--out` atomically with `0600` permissions on Unix. When `--out` is provided, the token is not echoed to stdout.

### OIDC Login, Token Renewal, and Logout (`oidc` Mode)
*(In `aws_iam` mode use `aws sso login` or IAM roles; in `gcp_iam` mode use `gcloud auth application-default login` or ADC. The subcommands below apply to `oidc` mode using `{issuer}/.well-known/openid-configuration`:)*

```bash
# First-time OIDC onboarding (discovers endpoints and saves [auth] to user config)
holonomy auth login --issuer https://sso.company.com/realms/data --client-id holonomy-cli

# Subsequent logins using saved/project config
holonomy auth login

# Force device flow or skip auto-opening a browser (e.g., remote SSH sessions)
holonomy auth login --flow device --no-browser
```

- **Local desktop flow:** Uses Authorization Code + PKCE over an ephemeral loopback listener (`http://127.0.0.1:<port>/callback`) and opens your browser automatically.
- **Headless fallback:** Uses RFC 8628 Device Authorization Flow when running over SSH/CI or without a desktop display.
- **Credential persistence:** Saves access and refresh tokens in `~/.holonomy/credentials` (`0600` permissions on Unix) for automatic silent renewal.
- **Login flags:** `--issuer`, `--client-id`, `--audience`, `--jwks-url`, `--scope`, `--flow <auto|browser|device>`, `--no-browser`, `--redirect-port`, `--save-config`, `--no-save-config`.

To print a fresh OIDC access token (silently refreshing cached credentials or exchanging `client_credentials` when `HOLONOMY_CLIENT_SECRET` / `--client-secret` is supplied):
```bash
holonomy auth token
holonomy auth token --issuer https://sso.company.com/realms/data --client-id etl-job --client-secret "$SECRET" --save
```
*(Pass `--save` to persist the fetched token into the local credentials file.)*

To revoke cached OIDC access/refresh tokens via RFC 7009 and remove local credentials:
```bash
holonomy auth logout
```

## Cryptographic Signing (`holonomy sign`)
Before a Policy Manifest can be distributed or uploaded to the centralized Policy Bucket, it must be cryptographically signed using an Ed25519 Private Key.

```bash
# Sign a manifest with a specific private key
holonomy sign <path/to/manifest.json> -k <private_key_hex> -o signed_envelope.json

# Generate a new random keypair, save the private key securely (0600, omitted from stdout), and sign
holonomy sign <path/to/manifest.json> --key-out ~/.holonomy/policy_ed25519.key --out signed_envelope.json

# Generate a new random keypair and sign the manifest (defaults to holonomy_master_policy.json)
holonomy sign <path/to/manifest.json> --out signed_envelope.json
```
*(Short flags: `-k` / `--key`, `-o` / `--out`, `--key-out`.)*
Parent directories for `--out` and `--key-out` are created automatically. When you omit `--key`, the CLI generates a secure Ed25519 key pair; prefer `--key-out <path>` so the private key is written atomically with `0600` permissions on Unix and never printed to stdout.

## Contract Management (`holonomy contract`)

### Publishing Contracts
Push a local Data Contract JSON file to either a local `file://` registry directory or your remote S3/R2 schema registry bucket (`policy.central_bucket`, or override with `--bucket`):
```bash
# Publish to a local file:// registry directory (no cloud infra required)
holonomy contract publish file:///warehouse/sales/dataset.parquet --file local_contract.json -b file://./policies

# Publish to S3/R2
holonomy contract publish s3://data-lake/sales/dataset.parquet --file local_contract.json
holonomy contract publish s3://data-lake/sales/dataset.parquet -f local_contract.json -b r2://my-policy-bucket

# For Apache Iceberg tables, publish by table storage location or table identifier:
holonomy contract publish s3://warehouse/analytics/users --file users_contract.json
holonomy contract publish analytics.users --file users_contract.json
```
The CLI translates the target URI (or Iceberg table identifier) into the canonical URL-safe Base64 key (with SHA-256 fallback for long local paths `> 200` bytes) expected by `LocalSchemaRegistryProvider` and `S3SchemaRegistryProvider`. For Iceberg tables, `write_iceberg` checks `<table_location>`, `<table_location>/`, `<table_identifier>`, and `iceberg://<table_identifier>` in that order.
