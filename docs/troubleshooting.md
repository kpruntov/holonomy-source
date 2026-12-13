# Troubleshooting, Safety Guidelines & Best Practices

## Performance Tuning
To get the best performance out of Holonomy, keep in mind how Parquet and Arrow interact with network constraints:

- **Column Pruning**: Never read the entire dataset if you don't need it. Always specify `columns_to_read` to leverage HTTP Range Requests—reading a 2MB column from a 10GB Parquet file avoids downloading untouched columns.
- **Memory Limits & 64-bit Offsets**: When dealing with extremely large string arrays or BLOB data over HTTP, you may hit 32-bit Arrow offset limits (`2GB` string size limits). Ensure your downstream tools are configured to accept `LargeBinaryArray` / `LargeStringArray` if processing large unstructured columns.

## Error Directory Reference
Holonomy intercepts low-level Rust errors and surfaces them across the FFI boundary as Python exceptions (usually `RuntimeError` or `ValueError`):

- **`InvalidParquet("No such file or directory")`**: Typically implies the dataset URI was mistyped, or local credentials lack IAM permissions to access the S3 object.
- **`Signature invalid`**: Emitted when Holonomy attempts to read a `holonomy_master_policy.json` that has been tampered with locally, or signed by an untrusted public key.
- **`Holonomy is already initialized for this process`**: Occurs if `holonomy.init()` is called multiple times within the same Python process.

## Authentication, Identity Switching & KMS Troubleshooting

- **`AWS IAM identity resolution failed` (`provider = "aws_iam"`):** Verify your active AWS credentials with `aws sts get-caller-identity`, refresh expired SSO sessions (`aws sso login`), check `AWS_PROFILE` / `AWS_REGION`, or verify `HOLONOMY_STS_ENDPOINT` if using a custom STS endpoint. Run `holonomy auth status` to test live resolution.
- **`GCP IAM tokeninfo rejected credentials` or `unverified email` (`provider = "gcp_iam"`):** Refresh Application Default Credentials via `gcloud auth application-default login`, verify `kms.credential` / `kms.token_file_path` (when using explicit tokens or service-account JSON), confirm `HOLONOMY_GCP_TOKENINFO_URL` if overridden, and ensure the Google account has a verified email.
- **`ExpiredSignature` or `Invalid JWT header` (`provider = "oidc"`):**
  - If you intended to use **OIDC**, run `holonomy auth status` to inspect your token source and re-authenticate via `holonomy auth login` (or configure `refresh_token` / `HOLONOMY_CLIENT_SECRET`).
  - If you intended to use **AWS IAM**, **GCP IAM**, or **Local Dev (`mock`)**, set `[auth] provider = "aws_iam"` (or `"gcp_iam"` / `"mock"`) in `.holonomy.toml` or export `HOLONOMY_IDENTITY_PROVIDER`. Once set, Holonomy ignores stale `~/.holonomy/credentials` files automatically.
- **`Mock-KMS ciphertext cannot be unwrapped by <AWS/GCP/Vault> KMS`:** The dataset was written under `kms_provider = "mock"` (which prefixes test ciphertexts with `kms_wrapped:`) and is now being read with a real KMS adapter. Re-encrypt and rewrite the dataset using your target KMS key encryption key.
- **`Access Denied` after switching authentication modes:** Different providers emit different principal strings (e.g., AWS IAM emits `DataScientistRole` and canonical role ARN; GCP IAM emits `sa@project.iam.gserviceaccount.com`; OIDC emits JWT roles/groups). Run `holonomy auth status` and verify that at least one listed `Policy Principals` entry matches a key in your policy manifest's `principals` map (see [Authentication & Identity Providers](infrastructure.md#authentication--identity-providers)).

## Cryptographic Memory Purging (`ZeroizeOnDrop`)
Holonomy uses `Zeroize` / `ZeroizeOnDrop` on cached key material inside Holonomy-owned Rust structures (such as unwrapped plaintext DEKs stored in `DekCache`) so memory is zeroed when an entry expires or is dropped.

**Important caveat:** Passing a DEK to the upstream Apache Parquet Rust library requires copying it into a standard `Vec<u8>` owned by that library and freed via the system allocator. Additionally, decrypted Arrow batches live in standard process memory for zero-copy analytics. Because of this, cold-boot attacks and post-crash memory dump forensics are explicitly outside Holonomy's threat model—see [Security & Trust Boundaries](trust_boundaries.md) for full details.

## Apache Iceberg & Catalog Troubleshooting

- **`ImportError: Apache Iceberg support requires the optional 'pyiceberg' dependency`**: Install the Iceberg extra (`pip install "holonomy[iceberg]"`) along with any catalog driver extra your catalog uses (such as `pyiceberg[sql-sqlite]` or `pyiceberg[glue]`).
- **`NotImplementedError` on partitioned writes or unsupported `row_filter` residuals**:
  - Partitioned Iceberg table writes currently fail closed (`scan_iceberg` and `read_iceberg` support partitioned tables).
  - Unpruned Iceberg `row_filter` residual expressions forwarded by `plan_files()` support `AlwaysTrue`, `AlwaysFalse`, `And`, and `EqualTo` / `NotEqualTo` / `GreaterThan` / `LessThan` over `str` and `int64` literals. For richer predicates (`In`, `StartsWith`, floats, dates), keep `row_filter` simple for partition/file pruning and evaluate complex filters downstream in Polars or DuckDB.
- **`ValueError: Incomplete vended S3 credentials` or `Invalid S3 endpoint URL`**: Verify what runtime storage properties your catalog actually vended by inspecting `holonomy.iceberg.extract_vended_s3_config(table)`. Holonomy requires both `s3.access-key-id` and `s3.secret-access-key` when STS credentials are present, and only permits `http://` or `https://` URLs for `s3.endpoint`.
- **`Access Denied` on `row_filter` / `filters`**: Holonomy enforces caller filter oracle protection both pre-flight (even when `plan_files()` prunes to zero files) and per-file. Filtering on an encrypted column requires resolved `PLAINTEXT` access for that column under the active `purpose`.
- **`UnreadableEncryptedDeleteColumn`**: An Iceberg Merge-on-Read equality delete file encrypts one of the equality-key columns (`equality_ids`) that the caller's KMS identity cannot unwrap. Grant KMS `Decrypt` permissions or compact the table so equality deletes are materialized cleanly.
- **Expired vended STS credentials (`403` / `ExpiredToken`)**: Short-lived REST/Polaris vended tokens captured inside `table.io.properties` are pinned at table load time. Reload the table (`table = catalog.load_table(...)`) in long-running processes to fetch fresh credentials.
- **Missing `master_key_id` for `pkmt1` writes**: When `key_material_format="pkmt1"` (the default) encrypts at least one column, supply a non-empty `master_key_id` argument or set `kms.key_id` in configuration. When sharing files with Spark or PyArrow `column_keys` writers, prefer colon-free identifiers (bare key ID or `alias/...`).
