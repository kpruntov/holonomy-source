# The Consumer Path: High-Performance Analytics (Reading)

## The `holonomy.read()` and `holonomy.scan()` APIs
The consumer path pulls data from remote storage, performs the necessary policy checks and unwrapping, decrypts the chunks, and bridges the result into Python. Holonomy provides two APIs for this depending on whether you want all data at once or as a lazy stream.

### `holonomy.read()` (In-Memory Array)
Use this for eagerly reading a single column into memory as a PyArrow `Array`.

**Method Signature:**
```python
def read(
    target: str,
    user_context: Optional[str] = None,
    columns_to_read: Optional[List[str]] = None,
    purpose: Optional[str] = None,
    filters_json: Optional[str] = None,
    contract_json: Optional[str] = None,
    assumed_role: Optional[str] = None
) -> pyarrow.Array
```

**Example:**
```python
import holonomy

# Read specific columns for a specific purpose
arrow_array = holonomy.read(
    "s3://my-bucket/dataset.parquet",
    purpose="data-science-analytics",
    columns_to_read=["user_id"]
)
```
> [!NOTE]
> **Why is `columns_to_read` a list for `read()`?**
> Even though `read()` can only return a single 1D `pyarrow.Array`, its signature uses an `Optional[List[str]]` to maintain API symmetry with `scan()`. You must specify **exactly one** column; passing zero or more than one column raises `ValueError`.

### `holonomy.scan()` (Lazy Stream)
For massive datasets, use `scan()` to return a lazy `pyarrow.RecordBatchReader`. This allows downstream engines (like Polars or DuckDB) to pull data in chunks without loading the entire dataset into RAM.

**Method Signature:**
```python
def scan(
    target: str,
    user_context: Optional[str] = None,
    columns_to_read: Optional[List[str]] = None,
    purpose: Optional[str] = None,
    filters: Optional[pyarrow.compute.Expression] = None,
    contract_json: Optional[str] = None,
    assumed_role: Optional[str] = None
) -> pyarrow.RecordBatchReader
```

**Example:**
```python
import holonomy
import polars as pl
import pyarrow.compute as pc

# Lazily scan with row-group pruning
stream = holonomy.scan(
    "s3://my-bucket/dataset.parquet",
    purpose="data-science-analytics",
    filters=(pc.field("age") > 21)
)

# Consume with Polars via zero-copy Arrow stream
df = pl.from_arrow(stream)
```

> [!IMPORTANT]
> **`filters` performs row-group pruning only — not row-by-row filtering.** Holonomy skips entire Parquet row groups whose min/max statistics cannot match your predicate before decrypting them. Matching row groups are returned intact (after policy RLS/masking), so always apply your exact row predicate downstream in Polars, DuckDB, or PyArrow as well.

**Under the Hood (The Read Orchestration Flow):**

1. The user requests specific columns from a dataset using `holonomy.scan()`.
2. The `ScanOrchestrator` fetches the Parquet Footer to extract the cryptographic metadata for those columns.
3. If `filters` (a PyArrow `Expression`) are provided, they are serialized to JSON in Python, passed into Rust, and evaluated against the Parquet row group statistics (min/max bounds). Entire row groups are pruned *before* decryption and *before* HTTP data fetches, saving significant memory and compute (Predicate Pushdown).
4. It resolves the Data Encryption Key (DEK) via the `CryptoManager`.
5. It computes the active byte-ranges for the projected columns. Unselected columns strictly do not trigger HTTP Range requests (saving memory and egress).
6. It issues concurrent HTTP Range requests for all active columns simultaneously.
7. `parquet-rs` decrypts the column chunks directly into Arrow arrays, and `simd_ops` / `GovernanceManager` apply RLS filters and masking (`PLAINTEXT`, `REDACT`, `HASH`).
8. The resulting RecordBatch is assembled and returned to Python.

## Working with Local Compute Runtimes
Because Holonomy operates using the zero-copy Arrow memory model, it is fully agnostic to the downstream execution engine. 

### Integration with Polars
Polars natively understands Arrow structures. Passing the result of `holonomy.read()` into Polars takes `O(1)` time—there is no memory copying or iteration. Omit `user_context` so Holonomy resolves your identity automatically (`declared`, `signed_token` via `HOLONOMY_JWT` / `credential_file`, `aws_iam` via AWS STS, `gcp_iam` via Google `tokeninfo`, or `oidc` via `~/.holonomy/credentials` / workload identity); use `assumed_role="analyst-role"` to scope to a specific role, or pass `user_context="..."` for explicit roles in `declared` / guarded `mock` mode or a compact token string in `signed_token` / `oidc` mode.
```python
import polars as pl

# 1. Decrypt directly into C-contiguous memory
# We provide 'purpose' to ensure the GovernanceManager evaluates our request against the Master Policy.
arrow_array = holonomy.read("s3://bucket/data", columns_to_read=["secret_column"], purpose="data-science-analytics")

# Wrap the memory in a Polars Series instantly (read() returns a single-column pyarrow.Array)
series = pl.from_arrow(arrow_array)
```

For large datasets, use `holonomy.scan()`, which returns a `pyarrow.RecordBatchReader` backed by the Arrow C Stream Interface (`FFI_ArrowArrayStream`). This streams batches incrementally and supports row-group pruning and column projection:
```python
# Returns a pyarrow.RecordBatchReader
stream = holonomy.scan("s3://bucket/data", columns_to_read=["user_id", "email"])

# Polars can consume this Arrow stream directly
df = pl.from_arrow(stream)
```

### Integration with DuckDB
*(Note: The native `holonomy-duckdb` extension is deprecated and excluded; zero-copy Python interop via `duckdb.from_arrow(...)` remains supported.)*

Similarly, DuckDB can execute relational SQL directly over active Arrow memory pointers:
```python
import duckdb
import pyarrow as pa

arrow_array = holonomy.read("s3://bucket/data", columns_to_read=["secret_column"], purpose="data-science-analytics")
my_arrow_table = pa.Table.from_arrays([arrow_array], names=["secret_column"])

# Use from_arrow to robustly query the table without relying on Python scope resolution
res = duckdb.from_arrow(my_arrow_table).query("my_table", "SELECT secret_column FROM my_table WHERE secret_column IS NOT NULL").fetchall()
```

DuckDB can also query the lazy stream directly, processing chunks as they are decrypted without loading the entire dataset into memory:
```python
stream = holonomy.scan("s3://bucket/data", columns_to_read=["user_id", "email"], purpose="data-science-analytics")

# Explicitly bind the stream to a DuckDB relation for safe execution in ETL environments
res = duckdb.from_arrow(stream).query("stream_tbl", "SELECT * FROM stream_tbl").fetchall()
```

## Dynamic Column Masking & RLS
Holonomy doesn't just decrypt data; it actively enforces Row-Level Security (RLS) and masking rules during the read process via the `GovernanceManager` and `simd_ops` routines.

### How the Kernel Evaluates Masking (Without `contract_json`)
Unlike `holonomy.write()` which requires a `contract_json` to define the data schema, `read()` and `scan()` do not require it. This is because **governance policies are centralized, not data-attached**. 

1. When `read()` or `scan()` is invoked, the `GovernanceManager` receives the `target`, the `purpose`, and the verified **User Identity** (`declared`, `signed_token` with enforced `allowed_purposes` & policy `max_credential_ttl_secs`, `aws_iam`, `gcp_iam`, `oidc`, or guarded `mock`). Every read and scan records `user_ctx.identity()` and `trust_level` in the audit event.
2. The user identity is checked against the policy manifest (`file://` or S3) to find their roles. If the user belongs to multiple roles (e.g. `data-scientist` and `marketing`), the `purpose` string is used to disambiguate via `purpose_bindings` (matched trimmed & case-insensitively).
3. If the active role lacks plaintext clearance for a protected column, `simd_ops` applies the masking rule (`HASH`, `REDACT`, or fail-closed error for unknown strategies).
4. **Guardrail-Only Mode (`kms = none` + `encryption.mode = "guardrail_only"`):** Masking (`HASH`/`REDACT`), RLS row filters, `sampling_cap`, and caller-filter oracle protection still execute on unencrypted columns. `kms = none` fails closed immediately on omitted/empty encryption blocks or when encountering any physically encrypted Parquet file (even when projecting only an unencrypted column).

### Graceful Degradation
If a user requests a column they do not have full plaintext clearance for (based on the `purpose` provided and their role inside the master policy), Holonomy applies graceful degradation:

- Instead of crashing the application, it returns the column securely masked.
- Using vectorized SIMD operations, string columns may be replaced with fixed constants (e.g., `***`) or salted hashes (`HASH`).
- This allows data science pipelines to continue running structurally, even when dealing with highly sensitive datasets where certain cell values are strictly forbidden.

## Apache Iceberg Tables (`holonomy[iceberg]`)

For catalog-managed Apache Iceberg tables (Copy-on-Write and Merge-on-Read), install `holonomy[iceberg]` and pass any `pyiceberg` `Table` object to `holonomy.iceberg.scan()` (`holonomy.scan_iceberg`) or `holonomy.iceberg.read()` (`holonomy.read_iceberg`).

**Method Signatures:**
```python
def scan(
    table,
    columns: list[str] | None = None,
    row_filter=None,
    purpose: str | None = None,
    user_context: str | None = None,
    filters=None,
    contract_json: str | None = None,
    assumed_role: str | None = None,
    snapshot_id: int | None = None,
) -> pyarrow.RecordBatchReader

def read(...) -> pyarrow.Table
```

**Example:**
```python
from pyiceberg.catalog import load_catalog
from pyiceberg.expressions import EqualTo
import holonomy

catalog = load_catalog("prod")
table = catalog.load_table("analytics.users")

# Returns a zero-copy RecordBatchReader with MoR deletes, RBAC, and masking applied
stream = holonomy.scan_iceberg(
    table,
    columns=["id", "email"],
    row_filter=EqualTo("id", 42),
    purpose="reporting",
)
```

**Key Iceberg Scan Guarantees:**
- **Catalog Planning + Rust MoR Execution:** `pyiceberg`'s `scan().plan_files()` handles snapshot/manifest resolution and vended S3 credentials (`table.io.properties`), while Rust `ScanOrchestrator` decrypts and applies v2 positional deletes, v3 Puffin deletion vectors (`deletion-vector-v1` + CRC32), and equality deletes before masking.
- **Schema Evolution via `PARQUET:field_id`:** Renames and added optional columns resolve by Iceberg field ID across historical Parquet files (null-filling evolved missing columns safely). Passing `snapshot_id` resolves the historical snapshot's schema automatically.
- **Plaintext Oracle Protection:** Caller-supplied `row_filter` / `filters` targeting an encrypted column fail closed with `Access Denied` unless the caller's resolved role holds `PLAINTEXT` permission for that column.

For REST/Polaris/Glue/SQL catalog setups, time travel (`snapshot_id`), and runnable end-to-end recipes, see [Cookbook: Apache Iceberg & Catalogs](cookbook_iceberg_catalogs.md).
