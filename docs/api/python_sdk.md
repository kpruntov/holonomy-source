# Holonomy Python SDK API

This document describes the Python API wrapper for the Holonomy Governance SDK.

## Core Functions

### `holonomy.read(target, user_context=None, columns_to_read=None, purpose=None, filters_json=None, contract_json=None, assumed_role=None)`

Reads a single column from a dataset into an Apache Arrow Array.

**Parameters:**
- `target` (*str*): S3/R2 URI (e.g., `s3://bucket/key.parquet`) or local file path (e.g., `file:///path/to/file.parquet`) to the dataset.
- `user_context` (*str, optional*): A JSON Web Token (JWT) or identity string used for authentication, Row-Level Security (RLS), and dynamic data masking. When `None`, the SDK resolves credentials automatically from the environment/CLI cascade (`HOLONOMY_CREDENTIAL_FILE`, `HOLONOMY_JWT`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `AZURE_FEDERATED_TOKEN_FILE`, Kubernetes SA token, or `~/.holonomy/credentials`).
- `columns_to_read` (*list of str, optional*): A list containing the column name to read. If omitted or not a single column, an error is raised.
- `purpose` (*str, optional*): Business purpose for audit logging and contextual policy evaluation.
- `filters_json` (*str, optional*): Reserved parameter on `read()`; use `holonomy.scan(..., filters=...)` for predicate pruning.
- `contract_json` (*str, optional*): Inline JSON string representing a data contract. Overrides any discovered contracts.
- `assumed_role` (*str, optional*): A specific role to assume if `user_context` grants multiple roles.

**Returns:**
- `pyarrow.Array`: A zero-copy pointer from Rust to the decrypted and masked column data.

**Raises:**
- `ValueError`: If arguments are invalid or required identity context cannot be resolved.
- `RuntimeError`: If decryption, policy validation, or storage access fails.

**Recommendations & Limitations:**
- `read()` fetches a single column as a PyArrow Array. If you need multiple columns or a tabular structure, use `holonomy.scan()`.
- The entire column data is loaded into memory at once. For large datasets, use `scan()` instead to stream batches.

### `holonomy.scan(target, user_context=None, columns_to_read=None, purpose=None, filters=None, contract_json=None, assumed_role=None)`

Lazily scans one or more Parquet files, yielding an Apache Arrow `RecordBatchReader`.

**Parameters:**
- `target` (*str or list of str*): S3/R2 URI, local file path, or list of URIs.
- `user_context` (*str, optional*): A JWT or identity string used for RLS and data masking. When `None`, resolves credentials automatically from the environment/CLI cascade.
- `columns_to_read` (*list of str, optional*): List of specific columns to project. If `None`, all columns allowed/present in the schema are projected.
- `purpose` (*str, optional*): Business purpose for audit logging and role disambiguation.
- `filters` (*pyarrow.compute.Expression, optional*): PyArrow boolean filter expression (e.g., `pc.field("age") > 18`), serialized internally for row-group min/max pruning before fetching column ranges.
- `contract_json` (*str, optional*): Inline JSON string representing a data contract.
- `assumed_role` (*str, optional*): A specific role to assume.

**Returns:**
- `pyarrow.RecordBatchReader`: An iterable one-pass stream of PyArrow `RecordBatch` objects.

**Raises:**
- `ValueError`: If arguments are invalid or required identity context cannot be resolved.
- `RuntimeError`: If initialization, S3 communication, or decryption fails.

**Recommendations & Limitations:**
- **Recommendation:** Use `scan()` as the primary method for analytics (e.g., passing the result directly to Polars or DuckDB) to minimize memory footprint.
- **Limitation:** While `scan()` pipelines I/O (prefetching footers and streams), performance may still be bottlenecked by network latency when processing a large number of very small Parquet files.

### `holonomy.write(batch, target, user_context=None, purpose=None, contract_json=None)`

Validates, encrypts, and writes a single `RecordBatch` to storage using policies mapped to the target.

**Parameters:**
- `batch` (*pyarrow.RecordBatch*): The data to write.
- `target` (*str*): S3 URI or local path destination.
- `user_context` (*str, optional*): Identity string for audit logging. Does not require a strict JWT. If omitted or passed as free text, it will be used as a KMS encryption context. If an environment JWT is found, it will automatically override this value with the `sub` claim.
- `purpose` (*str, optional*): Business purpose for the write operation.
- `contract_json` (*str, optional*): Data contract override for schema validation.

**Returns:**
- `str`: Returns `"Upload successful"` upon completion.

**Raises:**
- `RuntimeError`: If schema validation (linting) fails or S3 upload fails.

**Recommendations & Limitations:**
- **Limitation:** The `write()` function accepts exactly one `RecordBatch`. To write streaming data or multiple batches incrementally, use the `holonomy.Writer` context manager instead.

### `holonomy.Writer`

A Python context manager class for streaming multiple `RecordBatch` objects to a single encrypted dataset.

**Constructor Parameters:**
- `target` (*str*): Destination S3 URI or local path.
- `user_context` (*str, optional*): Identity string for audit logging. Can be free text. Overridden by environment JWT if present.
- `purpose` (*str, optional*): Business purpose. Required.
- `contract_json` (*str, optional*): Data contract override.

**Methods:**
- `write_batch(batch: pyarrow.RecordBatch)`: Encrypts and uploads the batch asynchronously.

**Example:**
```python
with holonomy.Writer("s3://bucket/data.parquet", user_context="token", purpose="etl") as writer:
    writer.write_batch(batch1)
    writer.write_batch(batch2)
```

**Recommendations & Limitations:**
- **Recommendation:** The `Writer` uses a dedicated Tokio background task to pipeline encryption and S3 multipart uploads. Always use the context manager (`with ...`) to ensure resources are cleaned up and the multipart upload is finalized safely on exit. If an exception occurs inside the `with` block, the upload is aborted to prevent corrupt data.

### `holonomy.init(kms_provider=None, kms_endpoint=None, kms_key_id=None, kms_region=None, kms_token_file_path=None, kms_credential=None, policy_bucket=None, cache_ttl_hours=None, hash_salt=None, public_key=None, identity_provider=None, jwks_url=None, audience=None, issuer=None, client_id=None, telemetry_endpoint=None, telemetry_token=None)`

Explicitly configures Holonomy programmatically before the first `read()`, `scan()`, `write()`, or `Writer()` call.

**Parameters:**
- `kms_provider` (*str, optional*): KMS adapter (`"aws"`, `"gcp"`, `"vault"`, or `"mock"`).
- `kms_endpoint` (*str, optional*): Custom KMS endpoint URL (e.g., Vault address or LocalStack endpoint).
- `kms_key_id` (*str, optional*): KMS key identifier or resource path.
- `kms_region` (*str, optional*): Cloud region for AWS KMS.
- `kms_token_file_path` (*str, optional*): Path to a KMS credential/token file (e.g., GCP service account JSON or Vault token file).
- `kms_credential` (*str, optional*): Inline KMS credential or Vault token string.
- `policy_bucket` (*str, optional*): Central S3/R2 bucket for master policies and schema contracts, or `"local"` for local dev mode.
- `cache_ttl_hours` (*int, optional*): Time-to-live in hours for cached policies (defaults to `24`).
- `hash_salt` (*str, optional*): Salt string for deterministic `HASH` masking.
- `public_key` (*str, optional*): 64-hex-character Ed25519 public key for policy signature verification.
- `identity_provider` (*str, optional*): Identity verification mode (e.g., `"mock"` for local dev mode).
- `jwks_url` (*str, optional*): OIDC JWKS endpoint URL.
- `audience` (*str, optional*): Expected JWT `aud` claim.
- `issuer` (*str, optional*): Expected OIDC `iss` issuer URL.
- `client_id` (*str, optional*): OIDC client ID.
- `telemetry_endpoint` (*str, optional*): HTTP/HTTPS endpoint URL for asynchronous audit batches.
- `telemetry_token` (*str, optional*): Bearer token sent in the `Authorization` header to `telemetry_endpoint`.

**Returns:**
- `None`

**Raises:**
- `RuntimeError`: If Holonomy has already been initialized (either explicitly or implicitly).

**Recommendations & Limitations:**
- **Recommendation:** Call `init()` at the very beginning of your script if you need to override environment variables. If not called, Holonomy will implicitly initialize with default settings on the first read/write operation.

## Apache Iceberg Gateway (`holonomy[iceberg]`)

Requires `pip install "holonomy[iceberg]"` (`pyiceberg>=0.8.0`, Python `>=3.10`). Plain-Parquet calls (`read`, `scan`, `write`, `Writer`) remain functional without `pyiceberg` installed.

### `holonomy.iceberg.scan(table, columns=None, row_filter=None, purpose=None, user_context=None, filters=None, contract_json=None, assumed_role=None, snapshot_id=None)`
*(Top-level alias: `holonomy.scan_iceberg`)*

Plans scan tasks from a `pyiceberg` `Table` and returns a lazy `pyarrow.RecordBatchReader` with `PARQUET:field_id` schema alignment, Merge-on-Read delete filtering (positional deletes, Puffin deletion vectors, equality deletes), RBAC masking, and catalog-vended S3 STS support.

### `holonomy.iceberg.read(table, columns=None, row_filter=None, purpose=None, user_context=None, filters=None, contract_json=None, assumed_role=None, snapshot_id=None)`
*(Top-level alias: `holonomy.read_iceberg`)*

Eagerly materializes `holonomy.iceberg.scan(...)` into a `pyarrow.Table`.

### `holonomy.iceberg.append(table, data=None, purpose=None, user_context=None, contract_json=None, key_material_format="pkmt1", master_key_id=None, snapshot_properties=None, batch=None)`

Validates `data` / `batch` (`pyarrow.RecordBatch`, `pyarrow.Table`, `pyarrow.RecordBatchReader`, or `.to_arrow()`), embeds `PARQUET:field_id` metadata, encrypts protected columns using `key_material_format` (`"pkmt1"` or `"holonomy"`), publishes non-encrypted column manifest statistics, and atomically appends a snapshot.

### `holonomy.iceberg.overwrite(table, data=None, purpose=None, user_context=None, contract_json=None, key_material_format="pkmt1", master_key_id=None, snapshot_properties=None, batch=None)`

Atomically replaces active table data entries in a single Iceberg `OVERWRITE` snapshot transaction.

### `holonomy.write_iceberg(table, data=None, mode="append", purpose=None, user_context=None, contract_json=None, key_material_format="pkmt1", master_key_id=None, snapshot_properties=None, batch=None)`

Top-level Iceberg write helper dispatching to `holonomy.iceberg.append` (`mode="append"`) or `holonomy.iceberg.overwrite` (`mode="overwrite"`).

### `holonomy.iceberg.extract_vended_s3_config(table)` / `holonomy.iceberg.plan_iceberg_scan_tasks(table, columns=None, row_filter=None, snapshot_id=None)`

Inspection utilities returning sanitized vended S3 credentials from `table.io.properties` and the serialized Rust `IcebergScanPlan` inputs `(table_identifier, table_location, table_schema, tasks)`.
