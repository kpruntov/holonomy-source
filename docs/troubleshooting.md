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

## Cryptographic Memory Purging (`ZeroizeOnDrop`)
Holonomy uses `Zeroize` / `ZeroizeOnDrop` on cached key material inside Holonomy-owned Rust structures (such as unwrapped plaintext DEKs stored in `DekCache`) so memory is zeroed when an entry expires or is dropped.

**Important caveat:** Passing a DEK to the upstream Apache Parquet Rust library requires copying it into a standard `Vec<u8>` owned by that library and freed via the system allocator. Additionally, decrypted Arrow batches live in standard process memory for zero-copy analytics. Because of this, cold-boot attacks and post-crash memory dump forensics are explicitly outside Holonomy's threat model—see [Security & Trust Boundaries](trust_boundaries.md) for full details.
