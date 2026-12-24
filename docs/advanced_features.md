# Advanced Features & Edge Case Handling

## Managing Schema Evolution & Schema Drift
When pointing Holonomy at a remote S3 directory (e.g., `s3://my-bucket/dataset/`), the system must handle the reality that Parquet files created months apart may have different schemas.

Holonomy's `schema::drift` module actively analyzes directories for structural mutations across partition bounds.
If Holonomy detects that `part-001.parquet` contains a different column layout or type structure than `part-002.parquet`, it emits a `WARNING: Structural mutations (schema drift) detected` alert to `stderr`.


## Optimizing Network Overhead
Holonomy is engineered to ensure that reading encrypted data over the network is as fast as reading plaintext data.

### Targeted HTTP Range Requests
Inside the `S3Client`, Holonomy avoids downloading the entire multi-gigabyte Parquet file.

1. **Speculative Footer Fetching**: It issues an HTTP `Range` request for the last 64KB of the file to grab the Parquet metadata in a single network round-trip.
2. **Column Extraction**: By analyzing the footer, it calculates the exact byte offsets of the requested `columns_to_read`.
3. **Bounded Concurrency**: It issues highly concurrent HTTP requests (strictly bounded to `100` max in-flight requests to prevent TCP port exhaustion) to pull down only those specific chunks. 

### DEK Caching (`DekCache`)
Every encrypted Parquet file requires a KMS round-trip to unwrap its DEK. Doing this for 1,000 partition files would cripple performance.
The `dek_cache.rs` module leverages a concurrent TTL cache (`moka`) with a 5-minute TTL on reads (15-minute TTL for `WriteDekCache` on writes) keyed by wrapped DEK material / encryption context. If a subsequent read reuses the exact same wrapped DEK, the KMS unwrap call is bypassed until the entry expires and is zeroized (`ZeroizeOnDrop`).

## The CLI Toolbelt: `holonomy inspect`
Holonomy bundles a powerful, standalone CLI binary designed for DevSecOps and Platform teams to inspect structural schemas without touching raw data.

**Extracting ASCII Schemas:**
You can target remote URIs directly from your terminal:
```bash
holonomy inspect s3://my-bucket/dataset/
```
*Outputs:*
```
+-------------+---------------+----------------------+
| Column Name | Physical Type | Logical Type (Arrow) |
+-------------+---------------+----------------------+
| id          | INT64         | None                 |
| email       | BYTE_ARRAY    | String               |
+-------------+---------------+----------------------+
```

**Generating Baseline Data Contracts (`-g`):**
Instead of manually writing a Data Contract JSON file from scratch, you can instruct the CLI to scaffold a baseline contract directly from the remote Parquet footer:
```bash
holonomy inspect s3://my-bucket/dataset/ --generate-contract --output contract.json
```
This reads the physical and logical Arrow types from the Parquet footer and outputs a valid baseline `DataContract` JSON schema that you can review, add semantic tags (such as `"pii"`) to, and pass to `holonomy.write()` or publish with `holonomy contract publish`.

## Apache Iceberg & Cross-Engine Interoperability (`PKMT1`)

When using `holonomy[iceberg]`, Holonomy emits and consumes Parquet files with **plaintext footers** (`PAR1`) and single-wrapped **`PKMT1`** internal key material (`keyMaterialType = "PKMT1"`, `doubleWrapping = false`, `internalStorage = true`) alongside standard Holonomy JSON key envelopes:

- **Bidirectional Spark / Trino / PyArrow Compatibility:** Files written via `holonomy.iceberg.append(..., key_material_format="pkmt1", master_key_id=...)` serialize standard single-encoded `wrappedDEK` metadata across AWS KMS (Base64 ciphertext blob), GCP KMS (Cloud KMS ciphertext wire string), and HashiCorp Vault (`vault:v1:...`), allowing standard Spark, Trino, and PyArrow `CryptoFactory` readers/writers to interoperate without double-encoding. Note that external Spark (`parquet-mr`) and PyArrow (`parquet-cpp`) producers default to `doubleWrapping = true`, so external writers targeting Holonomy must explicitly configure `doubleWrapping = false` and `internalStorage = true`. For AWS KMS `column_keys` compatibility in Spark/PyArrow writers, use a colon-free key identifier (such as a bare key ID or `alias/...`) rather than a full ARN.
- **Merge-on-Read Execution Order:** During Iceberg scans, columns align by `PARQUET:field_id`, then positional deletes (`file_path`, `pos`), Puffin deletion vectors (`deletion-vector-v1`), and equality deletes (`equality_ids`) are evaluated prior to caller filters and per-column masking. Unreadable encrypted equality delete files fail closed with `UnreadableEncryptedDeleteColumn` (`Fail-closed: unreadable equality delete column '...'`).
- **Catalog-Vended S3 Isolation:** Short-lived STS credentials supplied by REST/Polaris/Glue catalogs via `table.io.properties` are pinned exclusively to an isolated S3 client/uploader without consulting ambient host AWS credentials or IMDS.
