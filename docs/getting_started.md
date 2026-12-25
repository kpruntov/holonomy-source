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

## Progressive Zero-Infrastructure Quickstart

Holonomy lets you choose KMS, identity, policy storage, contract registry, and audit telemetry **independently** — no cloud account, OIDC IdP, or S3 bucket is required to start:

- **Tier 0 — Guardrail-Only (`kms_provider="none"`):** Enforce schema contracts, dynamic masking (`HASH`/`REDACT`), RLS row filters, `sampling_cap`, and caller-filter oracle blocking on unencrypted Parquet using an explicit `"encryption": {"mode": "guardrail_only"}` policy (signed on `file://`, or with narrow `allow_unsigned_local=True` on a `file://` dir with no `public_key`). Reading any physically encrypted Parquet file fails closed.
- **Tier 1 — Self-Managed Local Crypto & Offline Auth:** Pair `kms_provider="keyfile"` (`kms_key_file` / `kms_key_dir` + `kms_key_aliases`) or write-only `kms_provider="age"` (X25519 recipients + `kms_fallback_providers`) with `identity_provider="declared"` (audit attribution) or `identity_provider="signed_token"` (offline EdDSA passport issued via `holonomy auth issue` using a dedicated `auth_public_key` distinct from policy `public_key`), signed `file://` policies & local contract registry, and `telemetry_endpoint="file:///.../audit.jsonl"`. Short-lived Python scripts automatically flush local JSONL audit events on exit via `atexit` (or call `holonomy.flush_audit()` explicitly).
- **Tier 2 — Cloud / Enterprise:** Upgrade any single plane independently to AWS/GCP/Vault KMS, `aws_iam`/`gcp_iam`/`oidc`, S3/R2 signed policy & contract buckets, and SaaS telemetry.
- **Guarded Mock Mode (`kms_provider="mock"`, `identity_provider="mock"`):** Strictly for automated tests against local `file:///` paths or loopback (`localhost`, `127.0.0.1`, `[::1]`) endpoints. Non-localhost targets fail closed.

### Additional `holonomy.init(...)` Parameters (Zero-Infra & Routing)
- `kms_key_file`, `kms_key_dir`, `kms_key_aliases`, `kms_fallback_providers` (list of dicts with allowed keys: `provider`, `key_id`, `key_file`, `key_dir`, `endpoint`, `region`, `token_file_path`, `credential`)
- `allow_unsigned_local` (`bool`, permitted **only** on `file://` dirs with no `public_key` and explicit `encryption.mode = "guardrail_only"`)
- `auth_public_key` (64-hex Ed25519 key for `signed_token`; **must differ** from policy `public_key`)
- `credential_file` (optional path for `signed_token` / `oidc` tokens)
- `storage_endpoint`, `storage_region`

### Environment Variables & TOML Config Reference

| Setting | TOML Path | Env Var | Default / Notes |
|---|---|---|---|
| KMS Provider | `[kms] provider` | `HOLONOMY_KMS_PROVIDER` | `"gcp"` (`aws`, `gcp`, `vault`, `keyfile`, `env`, `age`, `none`, `mock`) |
| KMS Key ID | `[kms] key_id` | `HOLONOMY_KMS_KEY_ID` | `""` |
| KMS Endpoint | `[kms] endpoint` | `HOLONOMY_KMS_ENDPOINT` | `""` |
| KMS Region | `[kms] region` | `HOLONOMY_KMS_REGION` | `""` |
| KMS Key File | `[kms] key_file` | `HOLONOMY_KMS_KEY_FILE` | `""` (`0600`/`0400` on Unix) |
| KMS Key Dir | `[kms] key_dir` | `HOLONOMY_KMS_KEY_DIR` | `""` (`0700` dir, `0600`/`0400` files) |
| KMS Token File | `[kms] token_file_path` | `HOLONOMY_KMS_TOKEN_FILE_PATH` | `""` |
| KMS Credential | `[kms] credential` | `HOLONOMY_KMS_CREDENTIAL` | `""` |
| KMS Key Aliases | `[kms.key_aliases]` | *(TOML / `init()` only)* | `{}` |
| KMS Fallback Providers | `[[kms.fallback_providers]]` | *(TOML / `init()` only)* | `[]` (`mock`/`none` forbidden) |
| Storage Endpoint | `[storage] endpoint` | `HOLONOMY_STORAGE_ENDPOINT` | `""` |
| Storage Region | `[storage] region` | `HOLONOMY_STORAGE_REGION` | `""` |
| Policy Bucket / Dir | `[policy] central_bucket` | `HOLONOMY_POLICY_BUCKET` | `""` (required; `s3://`, `r2://`, or `file://`) |
| Policy Public Key | `[policy] public_key` | `HOLONOMY_PUBLIC_KEY` | `""` (64-hex Ed25519) |
| Unsigned Local Opt-In | `[policy] allow_unsigned_local` | `HOLONOMY_ALLOW_UNSIGNED_LOCAL` | `false` (`file://` + no `public_key` + `guardrail_only` only) |
| Policy Cache TTL | `[policy] cache_ttl_secs` | `HOLONOMY_POLICY_CACHE_TTL_SECS` | `900` (`0` disables; legacy `cache_ttl_hours` / `HOLONOMY_CACHE_TTL_HOURS` supported as fallback) |
| DEK Cache TTL | `[kms] dek_cache_ttl_secs` | `HOLONOMY_DEK_CACHE_TTL_SECS` | `900` (`0` disables both read `DekCache` and write `WriteDekCache`) |
| Mask Hash Salt | `[policy] hash_salt` | `HOLONOMY_HASH_SALT` | Default placeholder exists — **always override in production!** |
| Auth Provider | `[auth] provider` | `HOLONOMY_IDENTITY_PROVIDER` (alias `HOLONOMY_AUTH_PROVIDER`) | `"oidc"` (`oidc`, `aws_iam`, `gcp_iam`, `signed_token`, `declared`, `mock`) |
| Auth Public Key | `[auth] public_key` | `HOLONOMY_AUTH_PUBLIC_KEY` | `""` (must differ from `[policy] public_key`) |
| Auth Credential File | `[auth] credential_file` | `HOLONOMY_CREDENTIAL_FILE` | `""` |
| OIDC Issuer / Client | `[auth] issuer`, `client_id` | `HOLONOMY_ISSUER`, `HOLONOMY_CLIENT_ID` | `""` |
| OIDC JWKS / Audience | `[auth] jwks_url`, `audience` | `HOLONOMY_JWKS_URL`, `HOLONOMY_AUDIENCE` | Auto-discovered / optional |
| OIDC Client Secret / Scope | `[auth] client_secret`, `scope` | `HOLONOMY_CLIENT_SECRET`, `HOLONOMY_AUTH_SCOPE` | `""` |
| Telemetry Endpoint | `[telemetry] endpoint` | `HOLONOMY_TELEMETRY_ENDPOINT` | `""` (`stdout`, `file://.../audit.jsonl`, or `http(s)://...`) |
| Telemetry Auth Token | `[telemetry] auth_token` | `HOLONOMY_TELEMETRY_TOKEN` | `""` (Bearer token for HTTP sink) |

> **Local Policy Filenames (`LocalPolicyProvider`):** Mirror S3 hierarchy inside your `file://` policy directory: `holonomy_master_policy.json` (global, required), `<domain>/holonomy_policy.json` (first URI segment after bucket/root), and `<parent_dir>/holonomy_policy.json` (for nested paths with 3+ segments).

### Runnable Tier 0 Example (Guardrail-Only, Zero Keys, Zero Cloud)

```python
import json
import tempfile
from pathlib import Path

import holonomy
import polars as pl
import pyarrow as pa

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    policy_dir = root / "policies"
    policy_dir.mkdir()
    (policy_dir / "holonomy_master_policy.json").write_text(
        json.dumps(
            {
                "version": "1.0",
                "encryption": {"mode": "guardrail_only"},
                "principals": {
                    "analyst": {"column_masks": {"email": "REDACT"}},
                },
            }
        )
    )
    target_uri = (root / "users.parquet").resolve().as_uri()
    audit_uri = (root / "audit.jsonl").resolve().as_uri()

    holonomy.init(
        kms_provider="none",
        policy_bucket=policy_dir.as_uri(),
        allow_unsigned_local=True,
        identity_provider="declared",
        telemetry_endpoint=audit_uri,
    )

    batch = pa.record_batch(
        {"id": pa.array([1, 2], type=pa.int64()), "email": ["alice@test.com", "bob@test.com"]}
    )
    contract = json.dumps(
        {
            "name": "Users",
            "version": "1.0",
            "columns": [
                {"name": "id", "type": "int64", "required": True},
                {"name": "email", "type": "string", "required": True},
            ],
        }
    )
    holonomy.write(batch, target_uri, user_context="dev", purpose="etl", contract_json=contract)

    df = pl.from_arrow(
        holonomy.scan(target_uri, user_context="analyst", columns_to_read=["id", "email"], purpose="report")
    )
    assert df["email"].to_list() == ["***", "***"]
    holonomy.flush_audit()
```

### Runnable Tier 1 Setup (Self-Managed `keyfile` + Signed Policies + Offline `signed_token`)

Generate external keys once (Holonomy does not generate or store team keyrings):

```bash
mkdir -p keys policies
chmod 700 keys
openssl rand -hex 32 > keys/pii.key && chmod 600 keys/pii.key
openssl rand -hex 32 > keys/policy_ed25519.key && chmod 600 keys/policy_ed25519.key
openssl rand -hex 32 > keys/auth_ed25519.key && chmod 600 keys/auth_ed25519.key

# Sign policy manifest (prints the 64-hex POLICY_PUBLIC_KEY)
holonomy sign policy_src.json --key "$(cat keys/policy_ed25519.key)" --out policies/holonomy_master_policy.json

# Issue an offline EdDSA passport (uses SEPARATE auth key)
holonomy auth issue --sub alice@example.com --role analyst --purpose analytics --ttl 7d \
  --key keys/auth_ed25519.key --out keys/alice.jwt
```

Then run in Python with `kms_provider="keyfile"`, `kms_key_id="local://pii"`, `kms_key_dir="./keys"`, `policy_bucket="file:///abs/path/to/policies"`, `public_key=POLICY_PUBLIC_KEY`, `identity_provider="signed_token"`, `auth_public_key=AUTH_PUBLIC_KEY`, and `credential_file="/abs/path/to/keys/alice.jwt"`.

### Breaking Changes & Migration Notes
1. **Implicit empty-block `ExplicitSoftMigration` removed:** Omitted or empty `encryption` blocks now fail closed as `Required` everywhere (including Iceberg). To permit unencrypted governed datasets, explicitly add `"encryption": {"mode": "guardrail_only"}` to your policy manifest.
2. **`policy.central_bucket = "local"` / `"file://..."` decoupled from `MockKmsProvider`:** Local policy directories no longer switch KMS to `mock` or auto-sign raw JSON files with ephemeral keys. Sign local policies with `holonomy sign` and configure `[policy] public_key`, or opt in explicitly with `allow_unsigned_local = true` + `encryption.mode = "guardrail_only"`.
3. **Guarded `mock` mode & Holonomy key-material v2:** `mock` KMS/auth refuse non-localhost targets (including remote S3 without a loopback endpoint and vended credentials pointing off-loopback). Encrypted writes emit Holonomy v2 `master_key_id` metadata; legacy v1 files continue to decrypt via the configured primary KMS.

## Configuration Reference & 6-Tier Cascade

When you are ready to configure Holonomy for a real environment, you can supply configuration via a **6-Tier Hierarchical Cascade**. This deterministic resolution matrix ensures that infrastructure variables are abstracted away from primary query execution paths, allowing your code to remain 100% portable across environments.

The configuration engine resolves parameters implicitly and exactly once. The exact resolution order is:

1. **Programmatic Overrides:** Arguments explicitly passed into `holonomy.init(...)`.
2. **Environment Variables:** Standard `HOLONOMY_*` environment variables (e.g., via standard shell exports or `.env` files).
3. **Project Config:** Reading from `./.holonomy.toml` in the current working directory (crawling upward to find the project config).
4. **User Config:** Reading from `~/.config/holonomy/config.toml` (or the OS-specific user config directory).
5. **System Global Config:** Reading from `/etc/holonomy/config.toml` (or the OS-specific system config directory).
6. **System Fail-Safe Defaults:** Automatic fallbacks (e.g., `policy.cache_ttl_secs = 900`, `kms.dek_cache_ttl_secs = 900`).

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

## Quick-Start Tutorial (Guarded Mock Mode with Signed Local Policy)

For local development with mock encryption (`kms_provider="mock"`, `identity_provider="mock"`), create a signed `policies/holonomy_master_policy.json` first and pass its `file://` URI plus `public_key` to `holonomy.init(...)`.

### Step 1: Create & Sign a Local Governance Policy

Save the following policy manifest as `policy_src.json`:
```json
{
  "version": "1.0",
  "encryption": {
    "required_columns": ["email"]
  },
  "principals": {
    "data-eng-role": {
      "column_masks": {
        "email": "PLAINTEXT"
      }
    },
    "data-sci-role": {
      "column_masks": {
        "email": "REDACT"
      }
    }
  }
}
```
Sign it into `policies/holonomy_master_policy.json` (create the `policies/` directory first with `mkdir -p policies`):
```bash
mkdir -p policies
holonomy sign policy_src.json --out policies/holonomy_master_policy.json
# Copy the printed Public Key (HOLONOMY_PUBLIC_KEY) into HOLONOMY_PUBLIC_KEY
export HOLONOMY_PUBLIC_KEY="<64-hex-public-key-printed-above>"
```

When you run read operations as `data-sci-role`, Holonomy verifies the policy signature, decrypts the column via your configured KMS (`keyfile`, `age`, cloud KMS, or guarded `mock` on `file:///` targets), and replaces email addresses with `***` directly in memory.

> [!IMPORTANT]
> **Switching from Guarded Mock Mode (`mock`) to Cloud IAM or OIDC:** Each standalone script below uses `holonomy.init(kms_provider="mock", policy_bucket=..., public_key=..., identity_provider="mock")` and an absolute `file:///` target path. When moving to **AWS IAM** (`aws_iam`), **GCP IAM** (`gcp_iam`), or **OIDC** (`oidc`), configure `[auth] provider` and `[kms]` in `.holonomy.toml`, remove both `holonomy.init(...)` and `user_context=...` from **both** `write.py` and `read.py`, re-encrypt test data under your real KMS key, and verify with `holonomy auth status`.

### Step 2: Writing Protected Data
Let's encrypt and write a batch of sensitive data. We define an inline JSON contract ensuring structural integrity before the data ever leaves memory.
```python
import os
from pathlib import Path
import holonomy
import pyarrow as pa

policy_dir = Path("policies").resolve()
target_uri = Path("users_encrypted.parquet").resolve().as_uri()

holonomy.init(
    kms_provider="mock",
    policy_bucket=policy_dir.as_uri(),
    public_key=os.environ["HOLONOMY_PUBLIC_KEY"],
    identity_provider="mock",
)

# Create some dummy PyArrow data
schema = pa.schema([
    ("id", pa.int64()),
    ("email", pa.string()),
])
batch = pa.RecordBatch.from_arrays(
    [pa.array([1, 2], type=pa.int64()), pa.array(["user@test.com", "admin@test.com"])],
    schema=schema,
)

# Write data with Parquet Modular Encryption (PME)
contract_json = '{"name": "Users", "version": "1.0", "columns": [{"name": "id", "type": "int64", "required": true}, {"name": "email", "type": "string", "required": true}]}'

holonomy.write(
    batch=batch,
    target=target_uri,
    user_context="data-eng-role",  # Mock role; omit user_context when using OIDC/Cloud IAM
    purpose="business-analysis",
    contract_json=contract_json,
)
```

### Step 3: Reading Protected Data (Zero-Copy)

First, let's prove the data is actually encrypted at rest. If you try to read the file using standard tools like Polars, it will fail because it lacks the cryptographic keys:

```python
import polars as pl
try:
    df_raw = pl.read_parquet("users_encrypted.parquet")
    print(df_raw)
except Exception as e:
    print(f"Standard reader failed: {e}")
```

Now, let's load that data securely directly into Polars. `holonomy.read()` returns a single-column `pyarrow.Array`, so `pl.from_arrow()` returns a `polars.Series`:
```python
import os
from pathlib import Path
import holonomy
import polars as pl

policy_dir = Path("policies").resolve()
target_uri = Path("users_encrypted.parquet").resolve().as_uri()

holonomy.init(
    kms_provider="mock",
    policy_bucket=policy_dir.as_uri(),
    public_key=os.environ["HOLONOMY_PUBLIC_KEY"],
    identity_provider="mock",
)

# Read one encrypted column directly into Arrow (returns a pyarrow.Array)
arrow_array = holonomy.read(
    target=target_uri,
    user_context="data-sci-role",
    columns_to_read=["email"],
    purpose="data-science-analytics",
)

# Zero-Copy transition into a Polars Series
series = pl.from_arrow(arrow_array)
print(series)
```

### Step 4: Lazy Scanning (Zero-Copy Stream)
For multi-column tables and massive datasets where eager `read()` would exceed memory limits, use `holonomy.scan()` to retrieve a deferred `pyarrow.RecordBatchReader`. This stream natively integrates with Polars and DuckDB, deferring execution and allowing memory-bounded reads.

**Option A: Ingesting into Polars**
Note that an Arrow stream is a one-pass iterator that can only be consumed once.
```python
import os
from pathlib import Path
import holonomy
import polars as pl

policy_dir = Path("policies").resolve()
target_uri = Path("users_encrypted.parquet").resolve().as_uri()

holonomy.init(
    kms_provider="mock",
    policy_bucket=policy_dir.as_uri(),
    public_key=os.environ["HOLONOMY_PUBLIC_KEY"],
    identity_provider="mock",
)

# Open an encrypted stream via the Arrow C Stream interface
stream = holonomy.scan(
    target=target_uri,
    user_context="data-sci-role",
    columns_to_read=["id", "email"],
    purpose="large-scale-analytics",
)

# Consume the pre-filtered stream natively into a Polars DataFrame
df = pl.from_arrow(stream)
print(df)
```

**Option B: Querying robustly with DuckDB**
If you want to use DuckDB, open a fresh stream since the previous one was exhausted by Polars.
```python
import os
from pathlib import Path
import holonomy
import duckdb

policy_dir = Path("policies").resolve()
target_uri = Path("users_encrypted.parquet").resolve().as_uri()

holonomy.init(
    kms_provider="mock",
    policy_bucket=policy_dir.as_uri(),
    public_key=os.environ["HOLONOMY_PUBLIC_KEY"],
    identity_provider="mock",
)

stream2 = holonomy.scan(
    target=target_uri,
    user_context="data-sci-role",
    columns_to_read=["id", "email"],
    purpose="large-scale-analytics",
)

# Using from_arrow prevents scope resolution issues in production ETLs
res = duckdb.from_arrow(stream2).query("my_table", "SELECT * FROM my_table").fetchall()
print(res)
```

### Step 5: Predicate Pruning (Pushdown)
To minimize network egress and decryption time, you can push AST filters down into Holonomy's Rust core.

> [!IMPORTANT]
> Holonomy uses these user filters *strictly* for block-level I/O pruning (skipping Parquet chunks where the `min`/`max` statistics don't overlap with your filter). It does **not** evaluate these filters row-by-row! You must still apply the exact filter in your compute engine (e.g. Polars) to remove any remaining invalid rows from the fetched chunks. Supported filter operators are `==`, `!=`, `>`, `<`, and `and` (`&`) over string and signed 64-bit integer literals; unsupported expressions fail closed with `NotImplementedError`.

*(Note: If you run this on our dummy dataset of 2 rows, both rows are written into the exact same chunk, so the entire chunk is fetched and you will see both rows until Polars filters them out!)*

```python
import os
from pathlib import Path
import holonomy
import pyarrow.compute as pc
import polars as pl

policy_dir = Path("policies").resolve()
target_uri = Path("users_encrypted.parquet").resolve().as_uri()

holonomy.init(
    kms_provider="mock",
    policy_bucket=policy_dir.as_uri(),
    public_key=os.environ["HOLONOMY_PUBLIC_KEY"],
    identity_provider="mock",
)

# 1. Create a native PyArrow filter expression
filters = pc.field("id") == 1

# 2. Pass the filters to the scanner
stream = holonomy.scan(
    target=target_uri,
    user_context="data-sci-role",
    columns_to_read=["id", "email"],
    purpose="large-scale-analytics",
    filters=filters,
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

`holonomy auth login` supports both **Authorization Code + PKCE** on desktop (loopback redirect `http://127.0.0.1:<port>/callback`, default when a browser is available) and **OAuth 2.0 Device Authorization Grant (RFC 8628)** for headless / SSH / CI environments (`--flow device`). Configure your IdP (e.g., Keycloak, Auth0, Okta) as follows:

1. **Client Type / Authentication:** Set the client to be a **Public Client** (e.g., Client Authentication = Off). The CLI stores no `client_secret` on analyst machines.
2. **Valid Redirect URIs (Browser PKCE):** Add `http://127.0.0.1/*` (or `http://localhost/*`) to allow RFC 8252 ephemeral loopback callbacks.
3. **Device Authorization Grant (Headless Fallback):** Enable the OAuth 2.0 Device Authorization Grant (RFC 8628) for SSH/CI logins.
4. **Refresh Tokens:** Allow `offline_access` / refresh tokens so the SDK can renew tokens silently.
5. **Logout Settings:** No Front-Channel or Back-Channel logout URLs are required (`holonomy auth logout` revokes tokens via RFC 7009 and deletes `~/.holonomy/credentials`).

Once configured, run `holonomy auth login --issuer <URL> --client-id <ID>` or set `HOLONOMY_ISSUER` and `HOLONOMY_CLIENT_ID` in your environment.
