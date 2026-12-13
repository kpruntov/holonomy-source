# Getting Started & Installation

## System Requirements
Holonomy runs anywhere you can run Python, with precompiled wheels for primary platforms and source distribution (`sdist`) fallback elsewhere.

**Supported Platforms (Prebuilt Wheels):**

- Linux (`x86_64`, `aarch64`)
- macOS (`x86_64`, Apple Silicon / `aarch64`)
- Windows (`x86_64` / `AMD64`)

**Supported Environments:**

- Python 3.10+ (`requires-python >= 3.10`) via prebuilt `cp310-abi3` wheels (no local Rust toolchain required on supported platforms; `sdist` fallback elsewhere).
- Dependencies: Requires `pyarrow` for in-memory FFI handoffs. Optional Apache Iceberg support (`holonomy[iceberg]`) adds `pyiceberg>=0.8.0` without changing plain-Parquet installs.

## Installation Guide
Because Holonomy bundles its Rust-compiled `core` and its standalone `cli` directly into the Python wheel, installation is completely unified. 

**Using `pip`:**
```bash
pip install holonomy
# Optional Apache Iceberg gateway (CoW & MoR tables)
pip install "holonomy[iceberg]"
```

**Using `uv` (Recommended for Speed):**
```bash
uv add holonomy
uv add "holonomy[iceberg]"
```

**Verifying the Installation:**
To ensure both the Python API and the bundled CLI are functional, run:
```bash
# Check the Python module
python -c "import holonomy; print('Holonomy successfully loaded')"

# Check the bundled CLI (automatically injected into your environment's bin folder)
holonomy --help
```

## Local Dev Mode

To run Holonomy locally without cloud infrastructure, explicitly configure **Local Dev Mode** using `holonomy.init(kms_provider="mock", policy_bucket="local", identity_provider="mock")` (or the equivalent `HOLONOMY_*` environment variables). Note that omitting `policy_bucket` fails closed with an error rather than silently falling back:

- **KMS Provider (`mock`):** Uses an internal **Local Mock KMS** that wraps/unwraps DEKs in RAM without contacting AWS, GCP, or Vault.
- **Policy Storage (`local`):** Reads JSON/YAML policies from `./.holonomy/policies/` in the current working directory. Any raw policy files loaded in local mode are automatically signed in-memory using an ephemeral keypair during startup so the signature verification path still executes identically.
- **Identity Provider (`mock`):** Accepts local identity strings (such as `"data-sci-role"`) instead of requiring OIDC/JWKS token verification.
- **Audit Logs:** Asynchronous audit telemetry activates only when `telemetry.endpoint` (`HOLONOMY_TELEMETRY_ENDPOINT`) is configured.

This lets you test Parquet Modular Encryption (PME), schema contracts, and masking rules locally without AWS, GCP, Vault, or S3 credentials. Once you move to staging or production, point your configuration cascade at your real KMS, policy bucket, and IdP.

## Configuration Reference & 6-Tier Cascade

When you are ready to configure Holonomy for a real environment, you can supply configuration via a **6-Tier Hierarchical Cascade**. This deterministic resolution matrix ensures that infrastructure variables are abstracted away from primary query execution paths, allowing your code to remain 100% portable across environments.

The configuration engine resolves parameters implicitly and exactly once. The exact resolution order is:

1. **Programmatic Overrides:** Arguments explicitly passed into `holonomy.init(...)`.
2. **Environment Variables:** Standard `HOLONOMY_*` environment variables (e.g., via standard shell exports or `.env` files).
3. **Project Config:** Reading from `./.holonomy.toml` in the current working directory (crawling upward to find the project config).
4. **User Config:** Reading from `~/.config/holonomy/config.toml` (or the OS-specific user config directory).
5. **System Global Config:** Reading from `/etc/holonomy/config.toml` (or the OS-specific system config directory).
6. **System Fail-Safe Defaults:** Automatic fallbacks (e.g., `cache_ttl_hours = 24`).

### Where to Put Configuration vs. Credentials

It is vital to distinguish between **Configuration** (how Holonomy behaves) and **Credentials** (how Holonomy proves its identity to third-party services).

#### Core Configuration (Engine Settings)
Variables such as your KMS provider/key ID, policy bucket URI, storage routing, telemetry target, and IdP definitions belong in the Holonomy configuration cascade. We recommend keeping these in `.holonomy.toml` or `HOLONOMY_*` environment variables.

*Example `.holonomy.toml` structure (choose `[auth] provider` based on your environment):*
```toml
[kms]
provider = "gcp" # "aws", "gcp", "vault", or "mock"
key_id = "projects/<project-id>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>"

[storage]
endpoint = "https://<account-id>.r2.cloudflarestorage.com"
region = "auto"

[policy]
central_bucket = "r2://<your-policy-bucket>"
public_key = "<64-hex-char-ed25519-public-key>"

# Option A — Zero-OIDC Cloud IAM (recommended if already using AWS or GCP IAM):
[auth]
provider = "aws_iam" # "aws_iam", "gcp_iam", "oidc", or "mock"

# Option B — Enterprise OIDC (default when provider = "oidc" or omitted):
# [auth]
# provider = "oidc"
# issuer = "https://<idp-host>/realms/<realm>"
# client_id = "holonomy-cli"
# # jwks_url auto-discovers from issuer when omitted
```

#### Holonomy Authentication Credentials (`aws_iam`, `gcp_iam`, or `oidc`)
How Holonomy verifies *who you are* depends on `[auth] provider` (see [Authentication & Identity Providers](infrastructure.md#authentication--identity-providers) for the full decision matrix and switching guide):

- **AWS IAM (`provider = "aws_iam"`):** Calls AWS STS `GetCallerIdentity` live using your active AWS SDK credentials (`aws sso login`, `AWS_PROFILE`, EC2/ECS/EKS IRSA, or `AWS_*` env vars) with zero IdP/OIDC setup.
- **GCP IAM (`provider = "gcp_iam"`):** Validates your active GCP Application Default Credentials (`gcloud auth application-default login`, GKE Workload Identity, or `kms.token_file_path` / `kms.credential`) live against Google `tokeninfo` with zero IdP/OIDC setup.
- **OIDC / JWT (`provider = "oidc"`, default):** Resolves an OIDC token from `HOLONOMY_CREDENTIAL_FILE`, `HOLONOMY_JWT`, `HOLONOMY_CLIENT_SECRET`, cloud web-identity token files (`AWS_WEB_IDENTITY_TOKEN_FILE`, `AZURE_FEDERATED_TOKEN_FILE`, Kubernetes SA token), or `~/.holonomy/credentials` written by `holonomy auth login`.
- **Mock (`provider = "mock"`):** Accepts literal `user_context` strings locally and bypasses OIDC and Cloud IAM credential files.

#### Third-Party Infrastructure Credentials (AWS/GCP/Vault)
**Holonomy does NOT parse or store cloud storage access keys (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`) in its TOML files.**
Storage access is delegated directly to the native AWS SDK (`~/.aws/credentials`, environment variables, IAM roles), and GCP/AWS KMS use native cloud credential discovery (ADC / IAM) with optional KMS overrides (`kms.token_file_path` / `kms.credential` for GCP token files or Vault tokens).

For Apache Iceberg tables managed by REST or Polaris catalogs with vended S3 credentials, Holonomy reads short-lived STS tokens directly from runtime `table.io.properties` in memory without requiring static AWS keys on disk.

## Quick-Start Tutorial

### Step 1: Initialization

By default, Holonomy operates in **OIDC (`provider = "oidc"`)** mode and resolves tokens from your environment cascade, with opt-in support for zero-OIDC Cloud IAM (**`aws_iam`** / **`gcp_iam`**) and Local Dev (**`mock`**) modes via configuration discovery.

For this local development tutorial, we will explicitly configure it to use mock cryptographic keys and local policy files.

```python
import holonomy

# 1. Initialize your environment locally (explicit overrides)
holonomy.init(
    kms_provider="mock",
    policy_bucket="local",
    identity_provider="mock"
)
```

### Local Governance Policy
Holonomy's core strength is its Decoupled Governance Engine. In Local Dev Mode (`policy_bucket="local"`), Holonomy loads JSON/YAML policies from `./.holonomy/policies/` in the current working directory where your script runs.

Let's create a local policy that tells Holonomy to automatically redact the `email` column for anyone acting as the `data-sci-role`.

Create `./.holonomy/policies/demo_policy.json` (`mkdir -p .holonomy/policies`) and paste this in:
```json
{
  "version": "1.0",
  "encryption": {
    "required_columns": ["email"]
  },
  "principals": {
    "data-sci-role": {
      "column_masks": {
        "email": "REDACT"
      }
    }
  }
}
```
When you run the read operations in the later steps as `data-sci-role`, the engine will intercept the decrypted data and instantly replace the email addresses with `***` directly in memory!

> [!IMPORTANT]
> **Switching from Local Dev Mode (`mock`) to Cloud IAM or OIDC:** Each standalone Python script below includes `holonomy.init(kms_provider="mock", policy_bucket="local", identity_provider="mock")` so it runs out of the box even if a `.holonomy.toml` or `~/.holonomy/credentials` exists. When moving to **AWS IAM** (`aws_iam`), **GCP IAM** (`gcp_iam`), or **OIDC** (`oidc`), configure `[auth] provider` and `[kms]` in `.holonomy.toml`, remove both `holonomy.init(...)` and `user_context=...` from **both** `write.py` and `read.py`, re-encrypt test data under your real KMS key, and verify with `holonomy auth status`.

### Step 2: Writing Protected Data
Let's encrypt and write a batch of sensitive data. We define an inline JSON contract ensuring structural integrity before the data ever leaves memory.
```python
import holonomy
import pyarrow as pa

holonomy.init(
    kms_provider="mock",
    policy_bucket="local",
    identity_provider="mock",
)

# Create some dummy PyArrow data
schema = pa.schema([
    ('id', pa.int64()), 
    ('email', pa.string())
])
batch = pa.RecordBatch.from_arrays(
    [pa.array([1, 2]), pa.array(["user@test.com", "admin@test.com"])], 
    schema=schema
)

# 2. Write data with Parquet Modular Encryption (PME)
contract_json = '{"name": "Users", "version": "1.0", "columns": [{"name": "id", "type": "int64", "required": true}, {"name": "email", "type": "string", "required": true}]}'

holonomy.write(
    batch=batch, 
    target="file://users_encrypted.parquet",
    user_context="data-eng-role", # Mock role; omit user_context when using OIDC
    purpose="business-analysis",
    contract_json=contract_json
)
```

### Step 3: Reading Protected Data (Zero-Copy)

First, let's prove the data is actually encrypted at rest. If you try to read the file using standard tools like Polars, it will fail or return ciphertext because it lacks the cryptographic keys:

```python
import polars as pl
try:
    df_raw = pl.read_parquet("users_encrypted.parquet")
    print(df_raw)
except Exception as e:
    print(f"Standard reader failed: {e}")
```

Now, let's load that data securely directly into a Polars DataFrame. Holonomy handles the local file reads and decryption seamlessly.
```python
import holonomy
import polars as pl

holonomy.init(
    kms_provider="mock",
    policy_bucket="local",
    identity_provider="mock",
)

# 3. Read specific encrypted column directly into Arrow
# Omit user_context when using OIDC; pass user_context="..." only in mock mode
arrow_data = holonomy.read(
    target="file://users_encrypted.parquet",
    user_context="data-sci-role",
    columns_to_read=["email"], 
    purpose="data-science-analytics"
)

# 4. Zero-Copy transition into Polars
df = pl.from_arrow(arrow_data)
print(df)
```

### Step 4: Lazy Scanning (Zero-Copy Stream)
For massive datasets where eager `read()` would exceed memory limits, you can use `holonomy.scan()` to retrieve a deferred `pyarrow.RecordBatchReader`. This stream natively integrates with DuckDB's lazy query engine and Polars, deferring execution and allowing memory-bounded reads.

**Option A: Ingesting into Polars**
Note that an Arrow stream is a one-pass iterator that can only be consumed once.
```python
import holonomy
import polars as pl

holonomy.init(
    kms_provider="mock",
    policy_bucket="local",
    identity_provider="mock",
)

# 1. Open an encrypted stream via the Arrow C Stream interface
stream = holonomy.scan(
    target="file://users_encrypted.parquet",
    user_context="data-sci-role",
    columns_to_read=["id", "email"], 
    purpose="large-scale-analytics"
)

# 2. Consume the pre-filtered stream natively into Polars
df = pl.from_arrow(stream)
print(df)
```

**Option B: Querying robustly with DuckDB**
If you want to use DuckDB, you must open a fresh stream since the previous one was exhausted by Polars.
```python
import holonomy
import duckdb

holonomy.init(
    kms_provider="mock",
    policy_bucket="local",
    identity_provider="mock",
)

stream2 = holonomy.scan(
    target="file://users_encrypted.parquet",
    user_context="data-sci-role",
    columns_to_read=["id", "email"], 
    purpose="large-scale-analytics"
)

# Using from_arrow prevents scope resolution issues in production ETLs
res = duckdb.from_arrow(stream2).query("my_table", "SELECT * FROM my_table").df()
print(res)
```

### Step 5: Predicate Pruning (Pushdown)
To minimize network egress and decryption time, you can push AST filters down into Holonomy's Rust core. 

> [!IMPORTANT]
> Holonomy uses these user filters *strictly* for block-level I/O pruning (skipping Parquet chunks where the `min`/`max` statistics don't overlap with your filter). It does **not** evaluate these filters row-by-row! You must still apply the exact filter in your compute engine (e.g. Polars) to remove any remaining invalid rows from the fetched chunks.

*(Note: If you run this on our dummy dataset of 2 rows, both rows are written into the exact same chunk, so the entire chunk is fetched and you will see both rows until Polars filters them out!)*

```python
import holonomy
import pyarrow.compute as pc
import polars as pl

holonomy.init(
    kms_provider="mock",
    policy_bucket="local",
    identity_provider="mock",
)

# 1. Create a native PyArrow filter expression
filters = pc.field("id") == 1

# 2. Pass the filters to the scanner
# Holonomy translates this AST and bypasses downloading any Parquet 
# chunk where `id != 1` based on the chunk's footer statistics.
stream = holonomy.scan(
    target="file://users_encrypted.parquet",
    user_context="data-sci-role",
    columns_to_read=["id", "email"], 
    purpose="large-scale-analytics",
    filters=filters
)

# 3. Consume the stream and apply the EXACT row filter in Polars
df = pl.from_arrow(stream).filter(pl.col("id") == 1)
print(df)
```

### Step 6: Next Steps — Apache Iceberg Tables
If your data lives in a catalog-managed Apache Iceberg table (REST, Polaris, Glue, SQL, Hive, or Nessie), install the Iceberg extra (`pip install "holonomy[iceberg]"`) and pass any `pyiceberg` `Table` to `holonomy.scan_iceberg()` or `holonomy.write_iceberg()`:

```python
from pyiceberg.catalog import load_catalog
import polars as pl
import holonomy

catalog = load_catalog("prod")
table = catalog.load_table("analytics.users")

df = pl.from_arrow(
    holonomy.scan_iceberg(table, columns=["id", "email"], purpose="reporting")
)
```

See the [Cookbook: Apache Iceberg & Catalogs](cookbook_iceberg_catalogs.md) for an end-to-end runnable `SqlCatalog` example, REST vended-credential setups, contract publishing, and Merge-on-Read workflows.

## Configuring your Identity Provider (IdP) for the CLI

If you intend to use the interactive `holonomy auth login` command (which implements the OAuth 2.0 Device Authorization Grant - RFC 8628), you must configure your IdP (e.g., Keycloak, Auth0, Okta) as follows:

1. **Client Type / Authentication:** Set the client to be a **Public Client** (e.g., Client Authentication = Off). The CLI cannot securely store a `client_secret`, so it relies strictly on public flows.
2. **Device Authorization Grant:** You **must explicitly enable** the OAuth 2.0 Device Authorization Grant. 
3. **URL Settings:** Because the CLI is a native terminal application and not a web server:
   - **Root URL / Home URL:** Leave blank.
   - **Valid Redirect URIs:** Leave blank (there is no redirect callback).
   - **Web Origins / CORS:** Leave blank.
4. **Logout Settings:** No Front-Channel or Back-Channel logout URLs are required. Logout is managed locally by deleting the credentials file.

Once configured, ensure `HOLONOMY_ISSUER` and `HOLONOMY_CLIENT_ID` are set in your environment (e.g. `.env` file) to match your IdP settings.
