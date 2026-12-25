# Holonomy Python SDK API

This document describes the Python API wrapper for the Holonomy Governance SDK.

## Core Functions

### `holonomy.read(target, user_context=None, columns_to_read=None, purpose=None, filters_json=None, contract_json=None, assumed_role=None)`

Reads a single column from a dataset into an Apache Arrow Array.

**Parameters:**
- `target` (*str*): S3/R2 URI (e.g., `s3://bucket/key.parquet`) or local file path (e.g., `file:///path/to/file.parquet`) to the dataset.
- `user_context` (*str, optional*): Optional caller identity override. In `aws_iam` and `gcp_iam` modes, omit `user_context` (identity is verified cryptographically via live AWS STS `GetCallerIdentity` or Google `tokeninfo`). In `oidc` mode, omit `user_context` to resolve your JWT automatically from the credential cascade (`HOLONOMY_CREDENTIAL_FILE`, `HOLONOMY_JWT`, `HOLONOMY_CLIENT_SECRET`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `AZURE_FEDERATED_TOKEN_FILE`, Kubernetes SA token, or `~/.holonomy/credentials`). In `mock` mode, pass a literal role string or omit it to use `"mock-user"`.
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
- `user_context` (*str, optional*): Optional caller identity override. Omit in `aws_iam` / `gcp_iam` modes (verified via STS / `tokeninfo`) and `oidc` mode (resolved via the credential cascade); pass a literal role string in `mock` mode.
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
- `user_context` (*str, optional*): Audit writer identity. Omit in `aws_iam` / `gcp_iam` modes to record the verified Cloud IAM ARN or GCP email automatically; in `oidc` mode, overrides fall back to active token `sub` when present; in `mock` mode, accepts free-text strings (defaults to `"mock-user"`).
- `purpose` (*str, optional*): Business purpose for the write operation.
- `contract_json` (*str, optional*): Data contract override for schema validation.

**Returns:**
- `str`: Returns `"Secure Write Successful. File written to local disk."` for `file://` targets, `"Secure Write Successful. File uploaded to R2."` for `r2://` targets, `"Secure Write Successful. File uploaded to S3A."` for `s3a://` targets, or `"Secure Write Successful. File uploaded to S3."` for `s3://` / HTTP targets.

**Raises:**
- `RuntimeError`: If schema validation (linting), policy checks, or upload fails.

**Recommendations & Limitations:**
- **Limitation:** The `write()` function accepts exactly one `RecordBatch`. To write streaming data or multiple batches incrementally, use the `holonomy.Writer` context manager instead.

### `holonomy.Writer`

A Python context manager class for streaming multiple `RecordBatch` objects to a single encrypted dataset.

**Constructor Parameters:**
- `target` (*str*): Destination S3 URI or local path.
- `user_context` (*str, optional*): Audit writer identity (automatically resolved from verified Cloud IAM ARN/email in `aws_iam`/`gcp_iam` modes, OIDC JWT claims in `oidc` mode, or literal string in `mock` mode).
- `purpose` (*str, optional*): Business purpose. Required.
- `contract_json` (*str, optional*): Data contract override.

**Methods:**
- `write_batch(batch: pyarrow.RecordBatch)`: Validates `batch` synchronously (raising `ValueError("LintFailed: ...")` on contract violations, whereas `holonomy.write()` raises `RuntimeError`) and streams it with GIL released under bounded-channel backpressure.

**Example:**
```python
with holonomy.Writer("s3://bucket/data.parquet", purpose="etl") as writer:
    writer.write_batch(batch1)
    writer.write_batch(batch2)
```

**Recommendations & Limitations:**
- **Bounded-memory streaming:** `Writer` streams batches incrementally through `WriteOrchestrator` with `131,072`-row groups and exact uniform `8 MiB` multipart chunks (one tail chunk on close), compatible with AWS S3 and Cloudflare R2. On clean `__exit__`, encrypted streams emit a sibling `_holonomy_keys.json` sidecar and record a `WRITE` audit event.
- **Validation & Abort Lockout:** Schema/contract lint failures raise `ValueError` (`LintFailed`) and permanently abort the `Writer` instance so subsequent `write_batch()` calls fail with `RuntimeError`. Exiting with an exception or after a lint failure deterministically awaits multipart abort or removes local `.holonomy_tmp` files, emitting no sidecar and no audit record.
- Always use the context manager (`with ...`) to ensure resources are cleaned up safely on exit.

### `holonomy.flush_audit() -> int`

Synchronously drains and flushes buffered audit events for `LocalFile` (JSONL) or `Stdout` telemetry sinks. Returns the number of events flushed. For HTTP SaaS sinks, returns `0` without discarding queued events.

> **Automatic exit flush:** Holonomy registers an `atexit` hook (`_atexit_flush_audit`) that automatically calls `flush_audit()` before normal Python interpreter exit (logging any flush errors to `stderr`).

### `holonomy.kms_stats() -> dict[str, int]`

Returns a non-secret snapshot of process-lifetime KMS RPC attempts and read/write DEK cache counters:
`wrap_calls`, `unwrap_calls`, `read_cache_hits`, `read_cache_misses`, `write_cache_hits`, `write_cache_misses`.

### `holonomy.reset_kms_stats() -> None`

Resets all process-lifetime KMS call and cache counters returned by `kms_stats()` to zero.

### `holonomy.debug_config() -> dict`

Returns a dictionary containing non-secret resolved configuration values (secrets redacted as `"<REDACTED>"`) and a `sources` map showing the winning tier (`default`, `system_toml:...`, `user_toml:...`, `project_toml:...`, `env`, `init()`, or `cleared_by:...`) for each configuration key.

### `holonomy.__version__`

Package version string resolved via `importlib.metadata` (fallback `"0.4.0"`).

### Typed Exception Hierarchy

All Holonomy-specific exceptions subclass `RuntimeError` for backwards compatibility:
- `HolonomyError(RuntimeError)`: Base class for all Holonomy runtime errors.
- `HolonomyAuthError(HolonomyError)`: Authentication, JWT/JWKS validation, or identity setup failures.
- `HolonomyAccessDeniedError(HolonomyError)`: Governance, RBAC, purpose, `max_credential_ttl_secs`, or caller filter-oracle denials.
- `HolonomyKmsError(HolonomyError)`: KMS initialization, key wrapping/unwrapping, or decryption failures.
- `HolonomyPolicyError(HolonomyError)`: Policy discovery, signature verification, merging, or contract errors.

### `holonomy.init(kms_provider=None, kms_endpoint=None, kms_key_id=None, kms_region=None, kms_token_file_path=None, kms_credential=None, policy_bucket=None, policy_cache_ttl_secs=None, cache_ttl_hours=None, hash_salt=None, public_key=None, identity_provider=None, jwks_url=None, audience=None, issuer=None, client_id=None, telemetry_endpoint=None, telemetry_token=None, client_secret=None, auth_scope=None, kms_key_file=None, kms_key_dir=None, dek_cache_ttl_secs=None, kms_key_aliases=None, kms_fallback_providers=None, allow_unsigned_local=None, auth_public_key=None, credential_file=None, storage_endpoint=None, storage_region=None, ignore_config_files=None)`

Explicitly configures Holonomy programmatically before the first `read()`, `scan()`, `write()`, or `Writer()` call.

**Parameters:**
- `kms_provider` (*str, optional*): KMS adapter (`"aws"`, `"gcp"`, `"vault"`, `"keyfile"`, `"env"`, `"age"`, `"none"`, or `"mock"`). Defaults to `"gcp"` when unset.
- `kms_endpoint` (*str, optional*): Custom KMS endpoint URL (e.g., Vault address or LocalStack endpoint).
- `kms_key_id` (*str, optional*): KMS key identifier or resource path (e.g., `local://pii-v1`, `age://age1...`, AWS ARN/alias, GCP resource path).
- `kms_region` (*str, optional*): Cloud region for AWS KMS.
- `kms_token_file_path` (*str, optional*): Path to a KMS credential/token file (e.g., GCP service account JSON or Vault token file).
- `kms_credential` (*str, optional*): Inline KMS credential, Vault token string, or `age1...` write-only recipient key.
- `kms_key_file` (*str, optional*): Path to a single `0600`/`0400` local symmetric key file (`keyfile`) or private `age` identity file (`age`).
- `kms_key_dir` (*str, optional*): Path to a directory containing `0600`/`0400` local key files (`<name>.key`).
- `dek_cache_ttl_secs` (*int, optional*): TTL in seconds for volatile read/write DEK caches (`DekCache` and `WriteDekCache`). Defaults to `900` (15 minutes); `0` disables caching and forces per-operation/per-file KMS calls.
- `kms_key_aliases` (*dict[str, str], optional*): Logical policy alias map (e.g., `{"pii": "local://pii-v1"}`).
- `kms_fallback_providers` (*list[dict[str, str]], optional*): Read-only historical KMS fallback definitions. Allowed keys per entry: `provider`, `key_id`, `key_file`, `key_dir`, `endpoint`, `region`, `token_file_path`, `credential`. Unknown keys raise `ValueError`; `"mock"` and `"none"` are rejected.
- `policy_bucket` (*str, optional*): Central S3/R2 bucket URI or local `file://` directory for signed policies and data contracts.
- `policy_cache_ttl_secs` (*int, optional*): TTL in seconds for the bounded in-memory verified policy cache (default `900`, `0` disables caching). Takes precedence over legacy `cache_ttl_hours`.
- `allow_unsigned_local` (*bool, optional*): Permits unsigned local `file://` manifests **only** when `public_key` is unset and the policy declares `encryption.mode = "guardrail_only"`.
- `cache_ttl_hours` (*int, optional*): Legacy fallback for `policy_cache_ttl_secs` when `policy_cache_ttl_secs` is unset (defaults to `24` in debug config; `policy_cache_ttl_secs` defaults to `900`).
- `hash_salt` (*str, optional*): Salt string for deterministic `HASH` masking (override the built-in placeholder in production).
- `public_key` (*str, optional*): 64-hex-character Ed25519 public key for policy signature verification.
- `identity_provider` (*str, optional*): Identity verification mode (`"oidc"` *(default)*, `"aws_iam"`, `"gcp_iam"`, `"signed_token"`, `"declared"`, or `"mock"`). See [Authentication & Identity Providers](../infrastructure.md#authentication--identity-providers).
- `auth_public_key` (*str, optional*): 64-hex-character Ed25519 public key for `signed_token` passport verification (**must differ** from `public_key`).
- `credential_file` (*str, optional*): Optional token/passport file path override for `signed_token` or `oidc`.
- `jwks_url` (*str, optional*): OIDC JWKS endpoint URL (`oidc` mode; auto-discovered from `issuer` when omitted).
- `audience` (*str, optional*): Expected JWT `aud` claim (`oidc` mode).
- `issuer` (*str, optional*): Expected OIDC `iss` issuer URL (`oidc` mode).
- `client_id` (*str, optional*): OIDC client ID (`oidc` mode).
- `storage_endpoint` (*str, optional*): Explicit S3-compatible endpoint URL override (takes precedence over catalog `table.io.properties["s3.endpoint"]`).
- `storage_region` (*str, optional*): Explicit S3-compatible region override.
- `telemetry_endpoint` (*str, optional*): `http(s)://...` SaaS endpoint, `file:///.../audit.jsonl` local JSONL sink, or `"stdout"`.
- `telemetry_token` (*str, optional*): Bearer token sent in the `Authorization` header to HTTP `telemetry_endpoint`.
- `client_secret` (*str, optional*): OAuth2 client secret for headless `client_credentials` token exchange (`oidc` mode).
- `auth_scope` (*str, optional*): Space-delimited OAuth2 scope override (`oidc` mode).
- `ignore_config_files` (*bool, optional*): When `True`, skips system/user/project TOML files completely (useful for isolated tests and notebooks). Pass `telemetry_endpoint=""` to explicitly disable an inherited lower-tier telemetry sink.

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

**Returns:** `pyarrow.RecordBatchReader`

### `holonomy.iceberg.read(table, columns=None, row_filter=None, purpose=None, user_context=None, filters=None, contract_json=None, assumed_role=None, snapshot_id=None)`
*(Top-level alias: `holonomy.read_iceberg`)*

Eagerly materializes `holonomy.iceberg.scan(...)` into a `pyarrow.Table`.

**Returns:** `pyarrow.Table`

### `holonomy.iceberg.append(table, data=None, purpose=None, user_context=None, contract_json=None, key_material_format="pkmt1", master_key_id=None, snapshot_properties=None, batch=None, max_partitions=1000)`

Validates `data` / `batch` (`pyarrow.RecordBatch`, `pyarrow.Table`, `pyarrow.RecordBatchReader`, or `.to_arrow()`), routes rows across supported Iceberg v2 partition specs (default cap `max_partitions=1000`), embeds `PARQUET:field_id` metadata, encrypts protected columns using `key_material_format` (`"pkmt1"` or `"holonomy"`), publishes non-encrypted column manifest statistics, and atomically appends a snapshot.

**Returns:** `dict` — `{"operation": "append", "snapshot_id": int | None, "files": list[dict], "total_records": int}`

### `holonomy.iceberg.overwrite(table, data=None, purpose=None, user_context=None, contract_json=None, key_material_format="pkmt1", master_key_id=None, snapshot_properties=None, batch=None, max_partitions=1000)`

Atomically replaces all active table data entries (full-table overwrite) in a single Iceberg `OVERWRITE` snapshot transaction.

**Returns:** `dict` — `{"operation": "overwrite", "snapshot_id": int | None, "files": list[dict], "total_records": int}`

### `holonomy.write_iceberg(table, data=None, mode="append", purpose=None, user_context=None, contract_json=None, key_material_format="pkmt1", master_key_id=None, snapshot_properties=None, batch=None, max_partitions=1000)`

Top-level Iceberg write helper dispatching to `holonomy.iceberg.append` (`mode="append"`) or `holonomy.iceberg.overwrite` (`mode="overwrite"`).

### `holonomy.iceberg.extract_vended_s3_config(table)` / `holonomy.iceberg.plan_iceberg_scan_tasks(table, columns=None, row_filter=None, snapshot_id=None)`

Inspection utilities returning sanitized vended S3 credentials (`dict | None`) from `table.io.properties` and the serialized Rust `IcebergScanPlan` inputs `(table_identifier, table_location, table_schema, tasks)`.

**Runtime Constraints & Exceptions:**
- **Raises:** `ImportError` (missing `holonomy[iceberg]` extra), `ValueError` (invalid URI scheme, conflicting arguments, unknown `snapshot_id`, duplicate column names, null required fields, policy-encrypted partition columns, `max_partitions <= 0`, or exceeding `max_partitions`), `NotImplementedError` (unsupported Iceberg partition transforms including `void`, unsupported `row_filter` residual expressions, non-Parquet formats), and `RuntimeError` (missing `purpose`, access/contract/encryption failures).
- **Required `purpose`:** Although `purpose=None` in signatures for symmetry with legacy APIs, the Rust governance and write engines require a non-empty `purpose` at runtime.
- **Required `master_key_id` for `pkmt1`:** When `key_material_format="pkmt1"` (the default) and at least one column is encrypted by policy, `master_key_id` (or `config.kms.key_id`) must be non-empty.
- **Supported `row_filter` Residuals:** Task residual expressions forwarded by PyIceberg `plan_files()` support `AlwaysTrue`, `AlwaysFalse`, `And`, and `EqualTo` / `NotEqualTo` / `GreaterThan` / `LessThan` over `str` and `int64` literals; any other unpruned residual expression fails closed with `NotImplementedError`.
- **Partitioned Write Scope:** Supports all 7 standard Iceberg v2 transforms (`identity`, `year`, `month`, `day`, `hour`, `bucket`, `truncate`) with `max_partitions=1000` default cap, `spec.partition_to_path` escaping (note: local `file://` decodes `%2F` into nested subdirectories), and full-table atomic `overwrite()`. Partitioned writes buffer partition slices in memory before upload, and `files[i]["partition_path"]` is `None` for unpartitioned writes. Unsupported transforms (including `void` and nested struct partition columns) and policy-encrypted partition source columns fail closed before KMS/staging.
