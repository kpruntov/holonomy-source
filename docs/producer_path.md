# The Producer Path: Secure Data Ingestion (Writing)

## The `holonomy.write()` and `holonomy.Writer()` APIs
The producer path is responsible for accepting plaintext data from a Python process, validating it against security contracts, encrypting sensitive columns, and streaming it upstream. Holonomy provides two APIs for this depending on the size of your data.

*(Source of truth: [holonomy-py/python/holonomy/__init__.py](https://github.com/kpruntov/holonomy-source/blob/main/holonomy-py/python/holonomy/__init__.py))*

### `holonomy.write()` (Single Batch)
Use this for writing a single PyArrow `RecordBatch` that fits entirely in memory.

**Method Signature:**
```python
def write(
    batch: pyarrow.RecordBatch,
    target: str,
    user_context: Optional[str] = None,
    purpose: Optional[str] = None,
    contract_json: Optional[str] = None
) -> str
```

**Example:**
```python
import pyarrow as pa
import holonomy

batch = pa.RecordBatch.from_arrays([pa.array([1, 2])], names=["id"])
holonomy.write(batch, "s3://my-bucket/dataset.parquet", purpose="etl_job")
```

### `holonomy.Writer()` (Streaming Context Manager)
For massive datasets that exceed available RAM, use the `Writer` context manager. This opens a continuous multipart upload stream, allowing you to feed data incrementally via `.write_batch()`. The file is securely finalized and flushed when the context manager exits.

**Method Signature:**
```python
class Writer:
    def __init__(
        self,
        target: str,
        user_context: Optional[str] = None,
        purpose: Optional[str] = None,
        contract_json: Optional[str] = None
    ): ...
    
    def write_batch(self, batch: pyarrow.RecordBatch) -> None: ...
```

**Example:**
```python
import holonomy

with holonomy.Writer("s3://my-bucket/huge_dataset.parquet", purpose="etl_job") as writer:
    for chunk in generate_large_data_chunks():  # chunk is a pyarrow.RecordBatch
        writer.write_batch(chunk)
```

**Under the Hood:**

1. Python passes the `RecordBatch` directly to Rust via PyO3.
2. The `WriteOrchestrator` consumes the memory pointer.
3. **Audit Binding & Identity Verification**: Every write accepts a verified `UserContext` resolved via the shared runtime (`holonomy-core::runtime::resolve_caller_context`) across `declared`, `signed_token` (enforcing Ed25519 signature, expiration, `allowed_purposes`, and policy `max_credential_ttl_secs`), `aws_iam`, `gcp_iam`, `oidc`, and guarded `mock` (refusing non-localhost targets via `guard_mock_target`). Both `user_ctx.identity()` and `user_ctx.trust_level` are recorded on every `WRITE` audit record.
4. **Target Resolution**: The `target` URI (e.g., `https://<account>.r2.cloudflarestorage.com/bucket/dataset.parquet`) allows dynamic multipart uploader routing without mutating environment variables.
5. The dataset is serialized incrementally with `131,072`-row groups and flushed in exact uniform `8 MiB` chunks (`>= 5 MiB` S3/R2 multipart minimum) with a single tail chunk on close.
6. **Concurrent Multipart Uploads & Sidecar Emission**: Encrypted chunks stream directly through `S3MultipartUploader` (concurrent bounded `upload_part` requests) or `LocalFileUploader` (atomic `.holonomy_tmp` rename). On clean `__exit__`, encrypted streams emit (and merge on local/in-process directories) a sibling `_holonomy_keys.json` sidecar and record a `WRITE` audit event.
7. **Deterministic Abort Cleanup**: On an early exception, batch-2+ contract lint failure, or dropped stream, `ChannelWriter::abort_and_join()` deterministically awaits background serialization and upload cleanup so multipart uploads are aborted (`abort_multipart_upload`) or local `.holonomy_tmp` files are unlinked with zero orphan objects.

### Identity Resolution & Auditability
Data ingestion writes are authorized by your KMS credentials (e.g., AWS IAM, `GOOGLE_APPLICATION_CREDENTIALS`, or Vault token), while the Python SDK records an immutable writer identity for audit logs and KMS encryption context based on the active `[auth] provider`:

- **`declared` mode:** Resolves explicit role/context or local env/`.git/config` fallback (no `git` subprocess) and records `trust_level = declared`.
- **`signed_token` mode:** Verifies compact EdDSA passport JWTs (`holonomy-passport+jwt`) offline against `[auth] public_key` (distinct from `[policy] public_key`), enforcing `allowed_purposes` and policy `max_credential_ttl_secs` identically on writes and reads, recording `trust_level = offline_signed`.
- **`aws_iam` / `gcp_iam` modes:** Automatically resolves and records your verified AWS STS caller ARN or verified GCP email address—ignoring local OIDC token files and emitting zero OIDC override warnings (`trust_level = cloud_iam`).
- **`mock` mode:** Uses the literal `user_context` string passed by the caller (or `"mock-user"` when omitted), emits a stderr warning, rejects non-localhost targets via `guard_mock_target`, and records `trust_level = mock`.
- **`oidc` *(default)* mode:** Forwards the active JWT string (from explicit `user_context` or the credential cascade) unmodified to Rust `resolve_caller_context`, which cryptographically verifies the signature against JWKS and validates `iss`, `aud`, and `exp` on write just as on read, recording `sub` / `client_id` and `trust_level = verified_idp` in the audit event. Never pass a bare non-JWT string as `user_context` in `oidc` mode.

## Edge Quality Linters & Validations
Before encryption begins, the `WriteOrchestrator` invokes the `Validator`. This is the "upstream quarantine block."

### Hierarchical Data Contract Resolution
To prevent rigid lockouts while enforcing governance, `write()` resolves the schema contract hierarchically:

1. **Remote or Local Schema Registry (`S3SchemaRegistryProvider` / `LocalSchemaRegistryProvider`)**: Attempts to fetch the canonical schema contract from the configured metadata store (`HOLONOMY_POLICY_BUCKET`) based on the `target` URI. The engine automatically Base64-encodes (URL-safe, no padding) the target URI and looks for `[base64_target].json` (with SHA-256 fallback for very long local filenames).
2. **Explicit Override (`contract_json`)**: If no canonical contract is registered, uses the `contract_json` argument passed explicitly by the caller (highest local precedence in scripts).
3. **Local Fallback (`.holonomy_contract.json`)**: If neither a registered nor explicit contract is supplied, checks for a `.holonomy_contract.json` file in the current working directory.
If no contract can be resolved across these three layers, the write is aborted.

### Automatically Generating Contracts
To significantly lessen the burden of manually creating these contracts from scratch, developers can use the Holonomy CLI to instantly generate a boilerplate JSON contract directly from any existing physical dataset:
```bash
holonomy inspect s3://my-bucket/dataset.parquet --generate-contract > .holonomy_contract.json
```
This inspects the metadata footprint of the target URI and scaffolds a structurally perfect dummy contract based on the underlying PyArrow data types.

- **Structural Constraints**: The validator strictly checks the PyArrow schema against the resolved JSON definitions.
- **Failure Mode**: If an unexpected column is present, or if an integer field is passed as a string, the ingestion process is immediately aborted (`holonomy.write()` raises `RuntimeError`; `holonomy.Writer` raises `ValueError("LintFailed: ...")` and locks out the writer instance). This ensures that downstream consumers are never exposed to malformed structures.

## Parquet Modular Encryption (PME)
Holonomy does not encrypt the entire Parquet file as a single blob. Instead, it leverages Parquet Modular Encryption (PME) via its `pme_encrypt.rs` module.

**Why PME is Critical:**

- **Column-level Granularity**: Data contracts and Policy Manifests (`EncryptionBlock`) are evaluated dynamically to determine exactly which columns must be scrambled.
- **Strict Cryptography**: Holonomy uses strict schema-based cryptographic directives; legacy regex fallback heuristics for encryption are forbidden, enforcing a fail-closed paradigm. Omitted or empty `encryption` blocks fail closed as `Required`.
- **Guardrail-Only Unencrypted Writes (`kms = none` + `encryption.mode = "guardrail_only"`):** Both `write()` and streaming `Writer` / Iceberg writes skip `__footer__` and column DEK generation when the verified policy explicitly declares `encryption.mode = "guardrail_only"` with no required tags or columns (replacing the removed implicit empty-block `ExplicitSoftMigration` behavior).
- **Per-Classification Key Routing & Holonomy v2 Metadata:** When encrypting, `WriteOrchestrator` resolves `footer_key_alias` (defaulting to `kms.key_id`), `column_keys`, and `tag_keys` (`column_keys > tag_keys`, fail-closed on conflicting tags or missing `[kms] key_aliases`), embeds `master_key_id` in Holonomy v2 metadata and `SidecarKeyEntry`, and supports write-only `age` X25519 sealing (`HLA1` inner-AAD framing). Note that Holonomy writes **plaintext signed footers (`PAR1`)**: raw readers like `pyarrow.parquet.ParquetFile` can inspect schema metadata and read unencrypted columns, while encrypted column metadata and data pages strictly require KMS unwrap.
- **Query Optimization**: Because non-sensitive data remains plaintext, downstream tools can perform metadata pruning (like predicate pushdown) over the plaintext columns without paying the CPU cost of decrypting the sensitive ones.

**Encryption Algorithm:**
Holonomy uses hardware-accelerated **AES-GCM** natively supported by the Apache Parquet specification. This provides authenticated encryption, ensuring that both the confidentiality and the integrity of the data chunks are mathematically guaranteed before they are parsed into Arrow arrays.

## Time-Based DEK Caching (Streaming Writes)
During streaming ingestion (where millions of rows are continually flushed to object storage), fetching Data Encryption Keys (DEKs) from the KMS for every single file partition can exhaust KMS API quotas and introduce significant latency.

To mitigate this, Holonomy implements a `WriteDekCache` that operates inside `PmeEncryptor`.

- When a write is initiated, Holonomy generates a raw cryptographically secure DEK in-memory.
- It calls the KMS to wrap this key *once*.
- Both the plaintext key (`Zeroizing`) and the wrapped key are stored in a `moka::future::Cache` keyed by the SHA-256 of length-prefixed `(format, concrete master_key_id, dataset, purpose, column, user_ctx)`. Under guarded mock KMS, `guard_mock_target` runs *before* cache lookup so mock and real KMS share identical table-scoped cross-partition reuse.
- Future continuous writes to the same target/purpose combination reuse this cached DEK seamlessly.

**Recommendation for Users:** DEKs are automatically rotated (flushed from the cache) based on `kms.dek_cache_ttl_secs` / `HOLONOMY_DEK_CACHE_TTL_SECS` (default **900 seconds / 15 minutes**; `0` disables caching and enforces per-file keys). For most streaming and partitioned architectures, the default 15-minute TTL provides the best balance of throughput, KMS cost control, and cryptographic rotation.

## Writing to Apache Iceberg Tables (`holonomy[iceberg]`)

For catalog-managed Apache Iceberg tables, `holonomy.iceberg.append()`, `holonomy.iceberg.overwrite()`, and `holonomy.write_iceberg()` validate Arrow batches/streams against the table contract, embed `PARQUET:field_id` metadata, encrypt policy-protected columns (defaulting to Spark/Trino-compatible `PKMT1` key material), and register the resulting Parquet files atomically in an Iceberg catalog transaction.

**Example:**
```python
import pyarrow as pa
import holonomy

batch = pa.record_batch({"id": [1, 2], "email": ["alice@example.com", "bob@example.com"]})
commit = holonomy.write_iceberg(
    table,
    batch=batch,  # supports RecordBatch, Table, or streaming RecordBatchReader
    mode="append",
    purpose="etl",
    contract_json=contract_json,
    key_material_format="pkmt1",
    master_key_id="arn:aws:kms:us-east-1:123456789012:key/orders-key",
)
```

**Key Iceberg Write Guarantees:**
- **Fail-Closed Upstream Quarantine:** Every batch is validated against the table contract and `field_id` map before finalizing the Parquet stream or committing a catalog snapshot. Invalid streams abort before catalog commitment and clean up staged files on definite non-commit errors.
- **Privacy-Preserving Manifest Statistics:** Committed Iceberg `DataFile` entries preserve `value_counts`, `null_value_counts`, `lower_bounds`, and `upper_bounds` for non-encrypted columns (enabling native Iceberg file-level pruning) while strictly omitting bounds on encrypted columns.
- **Atomic `append` & Single-Snapshot `overwrite`:** `append()` stages a single append snapshot; `overwrite()` replaces active `DATA`, `POSITION_DELETES`, and `EQUALITY_DELETES` entries in a single atomic `OVERWRITE` snapshot.
- **Spark / PyArrow `PKMT1` `master_key_id` Tip:** When configuring external Spark (`parquet-mr`) or PyArrow (`parquet-cpp`) `column_keys` writers alongside Holonomy, prefer colon-free KMS identifiers (bare key ID or `alias/...`) rather than full AWS ARNs, because Parquet's `column_keys` property parser splits keys from column lists on `:`.
- **Current Scope:** Supports unpartitioned and partitioned Apache Iceberg v2 writes across all 7 standard transforms (`identity`, `year`, `month`, `day`, `hour`, `bucket`, `truncate`) with `max_partitions=1000` default cap and full-table atomic `overwrite()`. Unsupported transforms (including `void`) and policy-encrypted partition source columns fail closed before KMS/staging.

See [Cookbook: Apache Iceberg & Catalogs](cookbook_iceberg_catalogs.md) for catalog setup examples, registry contract binding, and cross-engine `PKMT1` recipes.
