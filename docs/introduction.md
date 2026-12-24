# Introduction & Core Concepts

## What is Holonomy?
Holonomy is a library for reading and writing encrypted Parquet files and catalog-managed Apache Iceberg tables (`holonomy[iceberg]`) with per-role, per-purpose visibility rules. Instead of duplicating tables for every team or routing queries through a proxy, each Python process fetches only the columns KMS allows and masks or filters the rest in memory.

KMS is the hard security boundary; in-process masking and telemetry are pragmatic guardrails for trusted teams, not adversarial isolation against a compromised local machine.

**Client-Side Encryption with Arrow Zero-Copy:**

- **Client-Side Encryption**: All cryptographic operations occur inside your Python process. Plaintext data is never sent to your KMS provider—KMS is used only for "Envelope Encryption" (wrapping and unwrapping Data Encryption Keys).
- **Zero-Copy**: Instead of decrypting files to disk or copying through Python objects, Holonomy decrypts directly into native **Apache Arrow** memory buffers so Polars, DuckDB, Pandas, and PyArrow can consume batches with minimal copy overhead.

## The Core Architecture
Holonomy is fundamentally built to decouple raw storage from analytical computation. 

### Hybrid Layer Design
Holonomy uses a three-tier hybrid architecture:

1. **Python DX Wrapper**: A streamlined API (`holonomy.read()`, `holonomy.scan()`, `holonomy.write()`, `holonomy.Writer()`), plus an optional Apache Iceberg Gateway (`holonomy.scan_iceberg()`, `holonomy.read_iceberg()`, `holonomy.write_iceberg()` over `pyiceberg` catalogs), designed for seamless integration into standard Jupyter or Python workflows.
2. **Rust Core**: A hyper-optimized systems backend built on `tokio` (for asynchronous I/O and S3 integration) and `arrow-rs` (for memory structures). This layer guarantees memory safety and enables aggressive concurrency when streaming massive datasets.
3. **Apache Arrow Memory Bridge**: By exposing `PyArrowType<arrow::array::ArrayData>`, Holonomy hands direct memory pointers back to Python, allowing instantaneous integration with C++/Rust based engines like Polars.

### Cryptographic Envelope Encryption
The cornerstone of Holonomy's security is Envelope Encryption.

- **Data Encryption Key (DEK)**: Your actual Parquet columns are encrypted using a unique DEK via Parquet Modular Encryption (**AES-GCM**, plaintext signed footer for metadata pruning and cross-engine `PKMT1` compatibility).
- **Key Encryption Key (KEK)**: The DEK itself is encrypted using a master KEK stored in AWS KMS, GCP KMS, HashiCorp Vault, self-managed `keyfile`/`env`, or write-only `age` X25519 recipients. 
- During a read operation, Holonomy pulls the encrypted DEK, asks the KMS to unwrap it, and caches the plaintext DEK in memory (protected by `ZeroizeOnDrop` on eviction/drop) to perform fast streaming decryption.

```mermaid
sequenceDiagram
    participant User as Data Scientist
    participant H as Holonomy (Rust Core)
    participant S3 as Storage (S3/R2)
    participant KMS as Key Management (AWS/GCP/Vault)
    
    User->>H: holonomy.read("s3://data", columns_to_read=["ssn"])
    H->>S3: Fetch Parquet Footer (plaintext signed metadata)
    S3-->>H: Encrypted DEK
    H->>KMS: Unwrap DEK
    KMS-->>H: Plaintext DEK (Cached in memory)
    H->>S3: HTTP Range Request for Column Bytes
    S3-->>H: Encrypted Data Chunks
    H->>H: Local AES Decryption into Arrow
    H-->>User: Zero-Copy Arrow Pointer
```
## Security Philosophy & Limitations

Holonomy is designed for **"Soft Governance"** over post-decryption rows and masks, paired with a hard KMS boundary for column encryption. When faced with a trade-off between absolute hardware isolation and analytical performance (or Developer Experience), Holonomy chooses performance and DX.

It is critical for engineering teams to understand the following architectural limitations:

### Thick-Client Architecture (The Internal Attacker)
Holonomy runs locally as a thick client within the data analyst's execution environment (e.g., a Jupyter Notebook or a local container). Because it executes locally, it is not designed to defeat a determined, malicious internal attacker who has administrative or root-level access to their own machine. If a user can attach a memory debugger (like `gdb`), dump the kernel RAM, or intercept the Python process, they can extract the plaintext data after Holonomy has legitimately decrypted it. 

Holonomy's primary goal is to enforce access controls, apply column masking, and prevent accidental data leakage for well-intentioned actors—not to act as a hardware security module.

### Memory Accessibility & `ZeroizeOnDrop`
To achieve its zero-copy Arrow handoff, Holonomy must hold both the Data Encryption Keys (DEKs) and the resulting plaintext data in standard RAM. 

- While Holonomy uses `ZeroizeOnDrop` to wipe cached DEKs in Holonomy-owned Rust memory on eviction or drop, keys are transiently in memory during active decryption and when copied into upstream `parquet-rs` buffers.
- Furthermore, the resulting decrypted data is intentionally handed off as a native Apache Arrow pointer to Python. This memory is not cryptographically isolated (e.g., it is not stored in a secure enclave like Intel SGX) because isolating it would destroy the zero-copy performance benefits.

### Asynchronous Telemetry
Holonomy broadcasts access logs (Audit events) to a centralized telemetry endpoint. Because Holonomy runs on the edge (the analyst's machine), a malicious user with control over their local network stack could theoretically block outbound HTTP requests to the telemetry sink, bypassing the audit trail. Audit logging should be considered "best-effort" governance rather than mathematically guaranteed compliance.