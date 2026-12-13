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

### AWS / R2 Authentication (SigV4)
The `inspect` command uses the official `aws-sdk-s3` Rust crate, enabling full support for authenticated Range requests against private buckets.
To authenticate, you must set standard AWS environment variables (or load them from an `.env` file):

- `AWS_ACCESS_KEY_ID`: Your AWS or Cloudflare R2 Access Key
- `AWS_SECRET_ACCESS_KEY`: Your AWS or Cloudflare R2 Secret Key
- `AWS_ENDPOINT_URL`: For R2, this MUST be set to your account's R2 endpoint (e.g., `https://<ACCOUNT_ID>.r2.cloudflarestorage.com`)
- `AWS_REGION`: Defaults to `auto` or `us-east-1` depending on the provider

### Automatic Directory Traversal & Schema Drift Detection
If you point `holonomy inspect` at a *directory* instead of a single file, the tool intelligently behaves as a drift detector:

1. It lists the directory contents.
2. It randomly samples up to **50 Parquet files** from the partition tree.
3. It downloads the Parquet metadata footers for each of the 50 files.
4. It compares the structural schema across all sampled files to ensure absolute homogeneity.

If `part-001.parquet` contains a different column layout or type structure than `part-002.parquet`, the CLI will aggressively warn you of structural mutations (Schema Drift) before you attempt to ingest or rely on the data in a downstream pipeline.

## Generating Baseline Data Contracts (`--generate-contract` / `-g`)
Instead of manually mapping columns by hand to build a `DataContract` for the `holonomy.write()` validator, you can instruct the CLI to automatically build a baseline JSON Data Contract directly from the physical reality of the Parquet footers.

```bash
holonomy inspect s3://my-bucket/dataset/ --generate-contract --output contract.json
```
*(Aliases: `-g` for generate, `-o` for output)*

### What happens under the hood?
1. The CLI reads the physical and logical Arrow types from the remote metadata.
2. It maps the physical types to their string equivalents required by the `Validator` struct (e.g., `INT32` -> `"int32"`, `BYTE_ARRAY` -> `"string"`).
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

### Verifying a Policy
You can verify the cryptographic integrity of a generated Policy Envelope:
```bash
holonomy verify <path/to/policy.json> <public_key_hex> [--signature <signature_hex>]
```
If the policy file is a JSON `PolicyEnvelope` containing a `.signature` field, the `--signature` argument is entirely optional, drastically improving DX.

## Authentication (`holonomy auth`)
Inspect your resolved identity across **all four providers** (`mock`, `aws_iam`, `gcp_iam`, and `oidc`), or authenticate interactively and fetch tokens in `oidc` mode:

### Checking Your Active Identity (`holonomy auth status`)
Run `holonomy auth status` after configuring or switching `[auth] provider` / `HOLONOMY_IDENTITY_PROVIDER`:
```bash
holonomy auth status
```

- **`aws_iam` mode:** Invokes AWS STS `GetCallerIdentity` live and prints your verified caller ARN, email/session, and normalized `Policy Principals` (role name, IAM role ARN, full STS ARN, session email).
- **`gcp_iam` mode:** Validates your active GCP Application Default Credentials (`gcloud auth application-default login` or `kms.credential`/`kms.token_file_path`) against Google `tokeninfo` and prints your verified email, `sub`, and `Policy Principals`.
- **`oidc` mode *(default)*:** Inspects your active credential source, token expiry, refresh token status, decoded claims (`sub`, `email`, `iss`, `aud`), `Policy Principals`, and live JWKS verification.
- **`mock` mode:** Confirms that OIDC and Cloud IAM checks are bypassed for local development (`"mock-user"` / explicit `user_context`).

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
holonomy auth token --issuer https://sso.company.com/realms/data --client-id etl-job --client-secret "$SECRET"
```

To revoke cached OIDC access/refresh tokens via RFC 7009 and remove local credentials:
```bash
holonomy auth logout
```

## Cryptographic Signing (`holonomy sign`)
Before a Policy Manifest can be distributed or uploaded to the centralized Policy Bucket, it must be cryptographically signed using an Ed25519 Private Key.

```bash
# Sign a manifest with a specific private key
holonomy sign <path/to/manifest.json> --key <private_key_hex> --out signed_envelope.json

# Generate a new random keypair and sign the manifest
holonomy sign <path/to/manifest.json> --out signed_envelope.json
```
If you omit the `--key` argument, the CLI will automatically generate a secure Ed25519 key pair, use it to sign the manifest, and print the new private key to the console for you to save securely.

## Contract Management (`holonomy contract`)

### Publishing Contracts
Push a local Data Contract JSON file to your remote schema registry bucket (`policy.central_bucket`, or override with `--bucket`):
```bash
holonomy contract publish s3://data-lake/sales/dataset.parquet --file local_contract.json
# Or override the registry bucket explicitly:
holonomy contract publish s3://data-lake/sales/dataset.parquet -f local_contract.json -b r2://my-policy-bucket

# For Apache Iceberg tables, publish by table storage location or table identifier:
holonomy contract publish s3://warehouse/analytics/users --file users_contract.json
holonomy contract publish analytics.users --file users_contract.json
```
The CLI translates the target URI (or Iceberg table identifier) into the URL-safe Base64 key (`base64_url_safe(target_uri).json`) expected by `S3SchemaRegistryProvider`. For Iceberg tables, `write_iceberg` checks `<table_location>`, `<table_location>/`, `<table_identifier>`, and `iceberg://<table_identifier>` in that order.
