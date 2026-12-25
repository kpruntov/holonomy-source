# Cookbook: Apache Iceberg & Catalogs

Holonomy brings column-level Parquet Modular Encryption (PME), client-side masking, and purpose-based governance to catalog-managed Apache Iceberg tables without requiring a central SQL proxy. Because `holonomy[iceberg]` cleanly separates catalog planning from encrypted data execution, the same workflows run across REST catalogs (Polaris, Tabular, Lakekeeper, Unity REST, Cloudflare R2 Data Catalog), AWS Glue, SQL catalogs, Hive Metastore, and Nessie.

## Overview & Architecture

Holonomy splits Apache Iceberg access into two strictly separated planes:

1. **Catalog Metadata Plane (`pyiceberg`):** Resolves table identifiers, snapshots, schema evolution metadata, ManifestLists/manifests, Copy-on-Write or Merge-on-Read delete files, and optional short-lived catalog-vended S3 STS credentials (`table.io.properties`).
2. **Encrypted Data Plane (Holonomy Rust Core):** Executes concurrent S3/R2/local range reads and multipart uploads, enforces fail-closed contracts and policy signatures, unwraps DEKs through your KMS (AWS KMS, GCP KMS, HashiCorp Vault, or `mock`), reconciles positional deletes, Puffin deletion vectors, and equality deletes, and applies RLS filters and masking (`PLAINTEXT`, `REDACT`, `HASH`) before handing zero-copy Apache Arrow batches to Polars, DuckDB, or PyArrow.

```mermaid
flowchart LR
    app["Python App (Polars / DuckDB / PyArrow)"] -->|"scan_iceberg / write_iceberg"| cat["PyIceberg Catalog (REST / Polaris / Glue / SQL / Nessie)"]
    cat -->|"IcebergScanPlan + Vended S3 STS (table.io.properties)"| core["Holonomy Rust Core (ScanOrchestrator / WriteOrchestrator)"]
    core <-->|"Encrypted Parquet (PKMT1) + MoR Deletes"| store["Object Storage (S3 / R2 / Local)"]
    core <-->|"Envelope Wrap / Unwrap DEK"| kms["KMS (AWS / GCP / Vault)"]
    core -->|"Contracts & Signed Policies"| reg["Policy & Schema Registry"]
    core -->|"Zero-Copy Arrow RecordBatchReader / Table"| app
```

---

## Prerequisites & Installation

Install the optional Iceberg extra (`pyiceberg>=0.8.0`, Python `>=3.10`):

```bash
pip install "holonomy[iceberg]"
# or with uv
uv add "holonomy[iceberg]"
```

Depending on your catalog backend and object store, include the corresponding `pyiceberg` extras (for example, `pyiceberg[sql-sqlite]`, `pyiceberg[glue]`, `pyiceberg[pyarrow]`, or `pyiceberg[s3fs]`). Plain-Parquet APIs (`holonomy.read`, `holonomy.scan`, `holonomy.write`, `holonomy.Writer`) remain independent of `pyiceberg`.

---

## Recipe 1: End-to-End Local Quickstart (`SqlCatalog` + Local Dev Mode)

This self-contained script uses SQLite (`SqlCatalog`) and Holonomy's signed local policy + guarded mock mode (`kms_provider="mock"`, `identity_provider="mock"`, `file:///` paths) with zero extra dependencies beyond `holonomy[iceberg]` and `polars` to demonstrate policy-enforced `PKMT1` writes, schema evolution, RBAC masking in Polars, `snapshot_id` time travel, and atomic `overwrite`:

```python
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

import polars as pl
import pyarrow as pa
from pyiceberg.catalog.sql import SqlCatalog
from pyiceberg.schema import Schema
from pyiceberg.types import LongType, NestedField, StringType

import holonomy

with tempfile.TemporaryDirectory() as tmp_dir:
    root_path = Path(tmp_dir)
    orig_cwd = os.getcwd()
    os.chdir(root_path)
    try:
        # 1. Write & sign a local governance policy using the bundled `holonomy sign` CLI
        policy_dir = root_path / "policies"
        policy_dir.mkdir(parents=True)
        policy_src = root_path / "policy_src.json"
        policy_src.write_text(
            json.dumps(
                {
                    "version": "1.0",
                    "principals": {
                        "analyst": {"tag_masks": {"pii": "REDACT"}},
                        "admin": {"tag_masks": {"pii": "PLAINTEXT"}},
                    },
                    "encryption": {"required_tags": ["pii"]},
                }
            )
        )
        sign_out = subprocess.check_output(
            [
                "holonomy",
                "sign",
                str(policy_src),
                "--out",
                str(policy_dir / "holonomy_master_policy.json"),
            ],
            text=True,
        )
        match = re.search(r"Public Key \(HOLONOMY_PUBLIC_KEY\):\s*([0-9a-fA-F]{64})", sign_out)
        assert match, f"Could not parse public key from holonomy sign output:\n{sign_out}"
        policy_pk_hex = match.group(1)

        # 2. Initialize Holonomy once (local signed file:// policy + guarded mock KMS on file:/// URIs)
        holonomy.init(
            kms_provider="mock",
            kms_key_id="iceberg-demo-key",
            policy_bucket=policy_dir.as_uri(),
            public_key=policy_pk_hex,
            identity_provider="mock",
        )

        # 3. Create an Iceberg SqlCatalog and table
        warehouse_dir = root_path / "warehouse"
        warehouse_dir.mkdir(parents=True)
        catalog_db = root_path / "catalog.db"
        catalog = SqlCatalog(
            "local",
            uri=f"sqlite:///{catalog_db}",
            warehouse=str(warehouse_dir),
        )
        catalog.create_namespace("analytics")

        v1_schema = Schema(
            NestedField(field_id=1, name="id", field_type=LongType(), required=True),
            NestedField(field_id=2, name="cust_email", field_type=StringType(), required=False),
        )
        table = catalog.create_table("analytics.users", schema=v1_schema)

        contract_json = json.dumps(
            {
                "name": "analytics.users",
                "version": "1.0",
                "columns": [
                    {"name": "id", "type": "int64", "required": True},
                    {"name": "cust_email", "type": "string", "required": False, "tags": ["pii"]},
                    {"name": "email", "type": "string", "required": False, "tags": ["pii"]},
                    {"name": "tier", "type": "string", "required": False},
                ],
            }
        )

        # 4. Append encrypted PKMT1 Parquet data files and commit an Iceberg snapshot
        batch_v1 = pa.record_batch(
            {"id": [1, 2], "cust_email": ["alice@example.com", "bob@example.com"]}
        )
        append_result = holonomy.write_iceberg(
            table,
            batch=batch_v1,
            mode="append",
            purpose="etl",
            user_context="admin",
            contract_json=contract_json,
            key_material_format="pkmt1",
            master_key_id="iceberg-demo-key",
        )
        snap_v1_id = append_result["snapshot_id"]
        assert append_result["total_records"] == 2 and snap_v1_id is not None

        # 5. Evolve the Iceberg schema: rename column (preserving field_id=2) and add optional column
        table = catalog.load_table("analytics.users")
        with table.update_schema() as schema_update:
            schema_update.rename_column("cust_email", "email")
            schema_update.add_column("tier", StringType())
        table = catalog.load_table("analytics.users")

        # 6. Scan lazily into Polars as analyst (pii masked, new column null-filled)
        analyst_stream = holonomy.scan_iceberg(
            table,
            purpose="reporting",
            user_context="analyst",
            contract_json=contract_json,
        )
        analyst_df = pl.from_arrow(analyst_stream)
        assert analyst_df["email"].to_list() == ["***", "***"]
        assert analyst_df["tier"].to_list() == [None, None]

        # 7. Read eagerly as admin (plaintext) and time-travel to the historical snapshot
        admin_table = holonomy.read_iceberg(
            table,
            purpose="audit",
            user_context="admin",
            contract_json=contract_json,
        )
        assert admin_table.column("email").to_pylist() == ["alice@example.com", "bob@example.com"]

        historical_table = holonomy.read_iceberg(
            table,
            snapshot_id=snap_v1_id,
            purpose="audit",
            user_context="admin",
            contract_json=contract_json,
        )
        assert historical_table.schema.names == ["id", "cust_email"]

        # 8. Atomically overwrite table contents in a single Iceberg OVERWRITE snapshot
        batch_v2 = pa.record_batch(
            {"id": [10], "email": ["carol@example.com"], "tier": ["gold"]}
        )
        overwrite_result = holonomy.write_iceberg(
            table,
            batch=batch_v2,
            mode="overwrite",
            purpose="etl",
            user_context="admin",
            contract_json=contract_json,
            key_material_format="pkmt1",
            master_key_id="iceberg-demo-key",
        )
        assert overwrite_result["operation"] == "overwrite"
        print("Iceberg catalog quickstart succeeded!")
    finally:
        os.chdir(orig_cwd)
```

---

## Recipe 2: Connecting Production Iceberg Catalogs

Because Holonomy accepts any `pyiceberg` `Table`, catalog connection details live in `~/.pyiceberg.yaml` or `pyiceberg.catalog.load_catalog(...)`, while KMS, policy bucket, and OIDC settings live in Holonomy's configuration cascade (`.holonomy.toml`, `~/.config/holonomy/config.toml`, or `HOLONOMY_*` environment variables).

### REST Catalogs with Vended Credentials (Polaris, Tabular, Lakekeeper, Unity REST, Cloudflare R2)

REST catalogs commonly issue short-lived S3 STS credentials per table via Iceberg access delegation. Configure PyIceberg to request vended credentials in `~/.pyiceberg.yaml`:

```yaml
catalog:
  prod_rest:
    type: rest
    uri: https://catalog.example.com/api/catalog
    warehouse: analytics_warehouse
    credential: "${CATALOG_CLIENT_ID}:${CATALOG_CLIENT_SECRET}"
    header.X-Iceberg-Access-Delegation: vended-credentials
```

Load the table and query or write as usual:

```python
from pyiceberg.catalog import load_catalog
import holonomy

catalog = load_catalog("prod_rest")
table = catalog.load_table("analytics.users")

# Inspect vended credentials extracted from table.io.properties (returns None if not vended)
vended_cfg = holonomy.iceberg.extract_vended_s3_config(table)

stream = holonomy.scan_iceberg(
    table,
    columns=["id", "email"],
    purpose="reporting",
)
```

**How Holonomy handles catalog-vended S3 STS credentials:**

- Reads `s3.access-key-id`, `s3.secret-access-key`, `s3.session-token`, `s3.endpoint`, and `s3.region` (or `client.region`) **strictly from runtime `table.io.properties`** — persistent Iceberg `table.properties` are never trusted for S3 endpoints or credentials.
- Pins active vended STS tokens exclusively to an isolated S3 client/uploader without consulting ambient host AWS credentials or EC2/ECS IMDS.
- Validates any `s3.endpoint` URL to ensure it uses `http://` or `https://` with a valid host.
- Keeps KMS independent: even when a REST catalog vends broad S3 storage access to data files, protected columns remain unreadable without KMS `Decrypt` permissions.

### AWS Glue Data Catalog

When using AWS Glue, `pyiceberg` resolves table metadata through Glue and points at `s3://` URIs while Holonomy uses your ambient AWS credential chain (SSO, IAM role, IRSA) for S3 and AWS KMS:

```python
from pyiceberg.catalog import load_catalog
import holonomy

catalog = load_catalog(
    "glue_prod",
    type="glue",
    **{"s3.region": "us-east-1"},
)
table = catalog.load_table("prod_db.orders")

table_data = holonomy.read_iceberg(table, purpose="finance-audit")
```

### SQL (PostgreSQL), Hive Metastore & Project Nessie

Any `pyiceberg` catalog backed by `s3://`, `s3a://`, `r2://`, or `file://` storage works identically:

```python
from pyiceberg.catalog import load_catalog

# PostgreSQL SQL catalog
sql_catalog = load_catalog(
    "pg_catalog",
    type="sql",
    uri="postgresql+psycopg2://iceberg:***@db.internal:5432/iceberg_meta",
    warehouse="s3://company-warehouse/iceberg",
)

# Hive Metastore catalog
hive_catalog = load_catalog(
    "hive_prod",
    type="hive",
    uri="thrift://metastore.internal:9083",
    **{"s3.region": "us-east-1"},
)

# Project Nessie via its Iceberg REST endpoint
nessie_catalog = load_catalog(
    "nessie_prod",
    type="rest",
    uri="https://nessie.internal/iceberg",
    warehouse="s3://company-warehouse/nessie",
)
```

### S3-Compatible Object Stores (MinIO, Cloudflare R2, LocalStack)

For S3-compatible object stores without vended credentials, configure `s3.endpoint` and `s3.region` on the catalog (for PyIceberg catalog I/O) and configure the same endpoint/region in `.holonomy.toml` under `[storage]` (or `AWS_ENDPOINT_URL` / `AWS_REGION`):

```toml
# .holonomy.toml
[kms]
provider = "aws"
key_id = "alias/holonomy-prod"
region = "us-east-1"

[storage]
endpoint = "https://<account-id>.r2.cloudflarestorage.com"
region = "auto"
```

---

## Recipe 3: Registering Data Contracts & Table-Scoped Policies

For production Iceberg tables, publish canonical contracts and signed policy manifests into your central policy bucket rather than shipping inline `contract_json` strings in every script.

### Data Contract Lookup Order

During `write_iceberg` / `append` / `overwrite`, `S3SchemaRegistryProvider` (or `LocalSchemaRegistryProvider` when `policy.central_bucket` is a `file://` directory) resolves the contract in this deterministic order (`table_contract_candidates`):

1. `<table_location>` (trimmed, no trailing `/`, e.g., `s3://warehouse/analytics/users`)
2. `<table_location>/`
3. `<table_identifier>` (e.g., `analytics.users`)
4. `iceberg://<table_identifier>`
5. Explicit `contract_json=...` argument passed to the Python call
6. Local `.holonomy_contract.json` in the current working directory

Publish a table contract via the CLI (`holonomy contract publish`):

```bash
# Preferred: bind to the canonical table storage location
holonomy contract publish s3://warehouse/analytics/users --file users_contract.json

# Or bind by Iceberg table identifier (namespace.table)
holonomy contract publish analytics.users --file users_contract.json
```

### Table-Scoped Policy Discovery & Encryption Classification

At read and write time, Holonomy discovers signed policy manifests under `<table_location>` first and falls back to `<table_identifier>` only when `<table_location>` is empty, missing, or contains zero manifests. Signature, expiration, or parse failures always fail closed immediately, and zero discovered manifests never authorize an unencrypted fallback.

When a verified signed policy manifest contains `encryption.required_tags` or `encryption.required_columns`, Holonomy enforces column encryption (`Required` mode). Omitted or empty `encryption` blocks fail closed as `Required` (legacy implicit `ExplicitSoftMigration` was removed). To allow unencrypted governed Iceberg tables (including under `kms = none`), explicitly set `"encryption": {"mode": "guardrail_only"}`. Self-managed `keyfile` and write-only `age` KMS adapters are also supported on Iceberg tables.

---

## Recipe 4: Common Iceberg Workflows

### Schema Evolution & Snapshot Time Travel

Holonomy maps Parquet columns to Iceberg schema fields via embedded `PARQUET:field_id` metadata rather than relying purely on column names:

- **Renamed columns:** Historical data files still carrying the old column name resolve cleanly to the new name because the Iceberg `field_id` stays constant.
- **Added optional columns:** Older Parquet files missing newly added fields are automatically null-filled to match the active table schema.
- **Time travel:** Pass `snapshot_id=<int>` to `holonomy.scan_iceberg(...)` or `holonomy.read_iceberg(...)` to read an earlier snapshot under that snapshot's exact schema.

### Merge-on-Read (MoR) Tables

On every scan, Holonomy executes deletes deterministically **before** caller filters and RBAC masking:

1. Decodes v2 positional delete files (`file_path`, `pos`).
2. Decodes v3 Puffin deletion vectors (`deletion-vector-v1` with Roaring bitmaps and CRC32 verification).
3. Reads and applies equality delete files (`equality_ids`).

If an equality delete column is encrypted and the caller lacks KMS decrypt access, Holonomy fails closed with `UnreadableEncryptedDeleteColumn` (`Fail-closed: unreadable equality delete column '...'`) rather than risking leaked deleted rows.

### Safe Filtering & Caller Oracle Protection

Caller-supplied `row_filter` (PyIceberg expressions) and `filters` execute pre-masking, which could otherwise let an unauthorized caller infer hidden values ("existence oracle"). Holonomy blocks this fail closed:

- Both a pre-flight check across planned tasks and residual predicates (including when `plan_files()` prunes to `0` tasks) and a per-file physical metadata check reject any filter referencing a column where the caller lacks `PLAINTEXT` permission with `Access Denied`.
- Supported unpruned Iceberg `row_filter` residuals forwarded by `plan_files()` are `AlwaysTrue`, `AlwaysFalse`, `And`, and `EqualTo` / `NotEqualTo` / `GreaterThan` / `LessThan` over `str` and `int64` literals. Unsupported unpruned residuals fail closed with `NotImplementedError`; filter on public partition/index columns via `row_filter` and run richer predicates (`In`, `StartsWith`, floats, dates) downstream in Polars or DuckDB.

### Cross-Engine `PKMT1` Interoperability (Spark, Trino, PyArrow)

By default, `write_iceberg(..., key_material_format="pkmt1")` writes plaintext Parquet footers (`PAR1`) with single-wrapped internal `PKMT1` key material (`doubleWrapping = false`, `internalStorage = true`) across AWS KMS, GCP KMS, and HashiCorp Vault:

- External Spark (`parquet-mr`) and PyArrow (`parquet-cpp`) readers can decrypt Holonomy-written Iceberg files directly via their native KMS factories.
- External Spark/PyArrow producers targeting Holonomy must explicitly configure `doubleWrapping = false` and `internalStorage = true` (since both default to `doubleWrapping = true`).
- When configuring `column_keys` for Spark/PyArrow interop, prefer colon-free KMS key identifiers (bare key ID or `alias/...`) because Parquet's `column_keys` parser splits keys from column lists on `:`.

---

### Partitioned Encrypted Iceberg Writes

`holonomy.write_iceberg` (`append` and `overwrite`) supports partitioned Apache Iceberg v2 tables across all **7 standard transforms**: `identity`, `year`, `month`, `day`, `hour`, `bucket(N)`, and `truncate(W)`.

- **Pre-flight fail-closed checks (zero KMS calls / zero staging):** Unsupported transforms (including `void` and nested struct partition columns), policy-encrypted partition source columns, `max_partitions <= 0`, empty/0-row inputs, and writes exceeding `max_partitions` (default **`1000`**) fail before staging any file or invoking KMS.
- **Standard partition paths & privacy-preserving manifests:** Output paths use `spec.partition_to_path(record, schema)` (handling `NULL` as `col=null` and Hive URL-escaping; note that local `file://` URIs decode `%2F` into nested subdirectories whereas S3/R2 keep literal `%2F` keys). Partitioned writes buffer partition slices in memory prior to contract linting and staging. Encrypted column `lower_bounds`/`upper_bounds` are omitted from manifest entries while non-encrypted column bounds are preserved.
- **Table-scoped DEK reuse:** Partition files written inside the `kms.dek_cache_ttl_secs` window (default `900s`) reuse the same table-scoped write DEK — verify wrap/hit ratios via `holonomy.kms_stats()`.
- **Full-table atomic `overwrite()` & cleanup:** `mode="overwrite"` atomically replaces all active `DATA`, `POSITION_DELETES`, and `EQUALITY_DELETES` entries in a single `OVERWRITE` snapshot (dynamic partition overwrite is deferred). Definite pre-commit errors (`CommitFailedException`, `ValidationException`, `BadRequestError`, `ForbiddenError`, `UnauthorizedError`, `NoSuchTableError`, `ValueError`, `TypeError`, `NotImplementedError`) delete all staged partition files; ambiguous catalog errors (`CommitStateUnknownException`, timeouts) skip deletion so committed data is never orphaned.

## Production Guardrails & Current Scope Checklist

- **Partitioned write scope:** `holonomy.write_iceberg` (`append` / `overwrite`) supports all 7 standard Iceberg v2 transforms (`identity`, `year`, `month`, `day`, `hour`, `bucket`, `truncate`) with a configurable `max_partitions=1000` cap and full-table atomic `overwrite`. Unsupported transforms (including `void`) and policy-encrypted partition columns fail closed before KMS/staging. `scan_iceberg` and `read_iceberg` support both partitioned and unpartitioned tables.
- **Privacy-preserving manifest stats:** Committed Iceberg `DataFile` entries keep `value_counts`, `null_value_counts`, `lower_bounds`, and `upper_bounds` for non-encrypted columns and omit bounds on encrypted columns.
- **Storage URIs:** Supported schemes are `s3://`, `s3a://`, `r2://`, and `file://`. Mixing local and remote URIs in a scan or write is rejected.
- **Required runtime parameters:** Always supply a non-empty `purpose`; when `key_material_format="pkmt1"` encrypts columns, provide `master_key_id` (or configure `kms.key_id`).
- **Short-lived STS tokens:** On long-running Python processes backed by catalog-vended credentials, reload the `pyiceberg` `Table` (`catalog.load_table(...)`) to refresh expiring STS tokens.
