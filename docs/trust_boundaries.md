# Security and Trust Boundaries

> **Legal Disclaimer**
> The term "guarantee" in this document refers strictly to the intended mathematical and cryptographic behavior of the software architecture. It does not constitute a legal obligation, liability, or warranty on the part of Kirill Pruntov or any contributors. Holonomy is provided "AS-IS" under the Business Source License. It is the sole responsibility of the deploying organization to ensure their infrastructure, KMS configuration, and deployment topology meet their specific regulatory and security requirements.

When integrating Holonomy into your enterprise data architecture, it is essential to understand the distinction between cryptographic boundaries and software-enforced guardrails. Holonomy operates under a "Soft Governance" philosophy, actively choosing developer experience and zero-copy performance over absolute, air-gapped cryptographic isolation.

This document clearly defines Holonomy's trust boundaries.

## Hard Guarantees (Cryptographic Isolation)

The only absolute, mathematical boundary Holonomy relies on is the **KMS (Key Management Service) boundary**. 

Because Holonomy utilizes Parquet Modular Encryption (PME) via Envelope Encryption:
- Your Parquet columns are encrypted with a unique Data Encryption Key (DEK).
- That DEK is encrypted with a master Key Encryption Key (KEK) stored in AWS KMS, GCP KMS, or HashiCorp Vault.

**The Cryptographic Boundary:** If a user's cloud identity (e.g., their AWS IAM Role) does not have explicit `kms:Decrypt` permissions for the specific KEK, it is mathematically impossible for them to decrypt the column. Even if they bypass Holonomy entirely and use raw `boto3` or `pyarrow`, the data remains secure. 

To achieve a "Hard Boundary", you must map specific sensitive columns to dedicated KMS keys, and restrict those KMS keys via strict cloud IAM policies.

### Fail-Closed Cryptographic Assertions
Holonomy actively protects against ingestion misconfigurations (e.g., a data engineer accidentally writing a sensitive column as plaintext Parquet). 
The `holonomy_master_policy.json` contains an `EncryptionBlock` that strictly defines which semantic tags (e.g., `["pii"]`) or specific columns (e.g., `["email"]`) **MUST** be physically encrypted. 
During the read path, Holonomy inspects the Parquet footer. If a column is required to be encrypted by the Policy Manifest but is found in plaintext, Holonomy immediately aborts the read with a `DataLeakPrevented` error. This fail-closed mechanism guarantees that mistakenly unencrypted sensitive data cannot silently slip through the governance engine.

## Soft Controls (In-Memory Guardrails)

Once the KMS successfully unwraps the DEK, the data enters Holonomy's memory space. From this point forward, all governance is considered a **Soft Control**. 

### Row-Level Security (RLS) and Data Masking
RLS and data masking are evaluated *post-decryption* in the analyst's local RAM. 
- Holonomy evaluates the signed `holonomy_master_policy.json` manifest and applies filters or masking functions (like `REDACT` or `HASH`) before handing the data pointer to the Python environment.
- **The Limitation:** Because this happens on the client side (the analyst's machine), a malicious internal actor with administrative access to their machine could attach a memory debugger (like `gdb`), dump the RAM, or intercept the Rust process to extract the plaintext data before the mask is applied. 

These controls are designed as guardrails to prevent well-intentioned data scientists from accidentally viewing or leaking sensitive data, not to thwart malicious insiders with root access to the execution environment.

### Cryptographic Material Lifecycle (DEKs)
To optimize performance and reduce KMS costs, Holonomy maintains an internal `DekCache` of unwrapped Data Encryption Keys (DEKs) with a configurable Time-To-Live (`kms.dek_cache_ttl_secs` / `HOLONOMY_DEK_CACHE_TTL_SECS`, default **900 seconds / 15 minutes**, `0` disables caching). Entries zeroize (`ZeroizeOnDrop`) on eviction, next access after expiry, explicit `clear()`, or drop.

However, passing the DEK into the upstream Apache Parquet Rust library requires copying it into a standard `Vec<u8>` vector. Because the Parquet library takes ownership of this vector and relies on the global system allocator to drop it, Holonomy cannot actively zeroize this specific copy without triggering Use-After-Free (UAF) corruption. 
**The Limitation:** This means a copy of the plaintext DEK may linger in the process heap until the OS allocator reuses the memory. Consequently, if a process crash occurs, the plaintext DEK could be exposed in the resulting crash dump.

### Memory Isolation & Zero-Copy
Holonomy guarantees high performance by handing a native Apache Arrow memory pointer back to Python. This memory is not cryptographically isolated (e.g., via Intel SGX). Isolating it would require expensive serialization, destroying the zero-copy benefits. As a result, protecting against local memory inspection or crash dumps is explicitly out of scope for Holonomy's threat model.

### Policy Signature Trust Chain
Holonomy uses Ed25519 signatures to separate policy authorship (Security Team) from policy execution (Data Scientists). 
However, the trust chain relies entirely on how the `HOLONOMY_PUBLIC_KEY` environment variable is injected into the execution environment:
- **Managed Environments (JupyterHub, ECS, Databricks):** The infrastructure team injects the public key as a locked environment variable. The ordinary analyst cannot change it, ensuring a strong trust chain.
- **Local Laptops:** If the analyst runs Holonomy locally, they have administrative access to their own environment variables. An authorized but malicious analyst could theoretically replace `HOLONOMY_PUBLIC_KEY` with their own key, sign a permissive policy, and bypass the governance rules (another reason this is a **Soft Control**).

**Important Limitations (Rollback Attacks):** While `holonomy_master_policy.json` supports an optional `expires_at` timestamp, the schema does not enforce monotonically increasing version or sequence numbers. If a security team signs a restrictive `v2.0` policy to replace a permissive `v1.0` policy, an attacker holding a copy of `v1.0` can continue to use it until its `expires_at` passes (or indefinitely if `expires_at` is omitted), because the cryptographic signature on `v1.0` remains mathematically valid.

### Telemetry & Audit Logging
Holonomy broadcasts access events to a centralized sink. Because this executes on the edge, a malicious user could manipulate their local firewall to block outbound HTTP requests to the telemetry server. Audit logging is a best-effort compliance trail.

### Authorized User Data Sprawl (Data Exfiltration)
If an analyst is legitimately authorized to access the plaintext data, Holonomy provides the masked/unmasked DataFrame to their local environment. Holonomy **cannot** prevent that authorized analyst from subsequently writing the plaintext data back to a new S3 bucket, saving it to a local CSV, or manually using `boto3`/`pyarrow` to perform a custom decryption. 
Once the data is legitimately decrypted into the analyst's memory space, technical enforcement ends. Companies must rely on standard Data Loss Prevention (DLP) tools, endpoint monitoring, network egress controls, and proper organizational training to prevent authorized users from sprawling or exfiltrating sensitive data.

## Summary

| Feature | Boundary Type | Bypass Difficulty |
|---------|---------------|-------------------|
| Column-Level Access (Cloud KMS) | Hard Guarantee | Impossible without KMS IAM compromise |
| Column-Level Access (Self-Managed `keyfile` / `age`) | Shared-Secret / Key-Custody Boundary | Requires access to local `0600`/`0400` key file or `age` identity |
| Guardrail-Only Mode (`kms = none` + `mode = "guardrail_only"`) | Soft Control | Data is plaintext on disk; guardrails apply only through Holonomy |
| Row-Level Security | Soft Control | Requires local root/memory debugging |
| Data Masking | Soft Control | Requires local root/memory debugging |
| Audit Telemetry (HTTP / JSONL) | Soft Control | Requires local network or file tampering |

## Progressive Identity Trust Levels (`IdentityTrustLevel`)

Every resolved caller context and every emitted audit record carries an explicit `trust_level` field:

| `trust_level` | Provider | What It Proves | Limitations |
|---|---|---|---|
| `declared` | `declared` | Unverified self-asserted role/user (env or `.git/config`, no `git` subprocess) | Spoofable; for solo/local DX and audit attribution only |
| `offline_signed` | `signed_token` | Ed25519 signature verified offline against dedicated `[auth] public_key` (`alg: "EdDSA"`, `typ: "holonomy-passport+jwt"`, `iat`/`exp` mandatory, 7d default, 90d ceiling, optional `allowed_purposes` and policy `max_credential_ttl_secs`) | No live revocation before `exp`; keep TTLs short |
| `cloud_iam` | `aws_iam`, `gcp_iam` | Verified cloud workload/STS identity | Scoped to cloud session credentials |
| `verified_idp` | `oidc` | RS256/RS384/RS512 JWT verified via IdP JWKS | Requires reachable IdP/JWKS (or local JWKS) |
| `mock` | `mock` | Development/test stub only (always guarded: refuses non-localhost / non-`file:///` targets) | Never for production |

**Key Separation Requirement:** `[auth] public_key` (for offline passports) MUST be distinct from `[policy] public_key` (for policy manifests). Runtime startup rejects identical keys so a passport-issuing key can never forge policies.

## Self-Managed KMS & Envelope Metadata v2 Migration Notes

- **External Key Custody:** Holonomy does not generate or distribute team keys (`openssl`, `age-keygen`, or cloud KMS stay outside Holonomy). Local secret key files must be owner-only (`0600` or `0400` on Unix).
- **Write-Only Asymmetric Sealing (`age`):** Using `kms.provider = "age"`, producers hold only the recipient public key (`age1...`) and frame canonical AAD (`HLA1 || u32_be(aad_len) || aad || dek`) inside the `age` payload. Decryptors hold the private identity file offline/locally.
- **Holonomy Envelope v2 (`master_key_id`) & Fallback Migration:** Holonomy key metadata v2 and sidecar entries include optional `master_key_id`. Read-only historical fallback adapters (`[kms] fallback_providers`) route decryption deterministically by canonical key-ID prefix (`local://`/`env://`, `age://`, `arn:aws:kms:`/`alias/`, `projects/`, `vault://`) and never wrap new DEKs or fall back to `mock`.
- **Migrating Pre-v2 Unlabeled Files:** Legacy encrypted Parquet files written without `master_key_id` cannot be prefix-routed across multiple fallback KMS providers. They remain decryptable using the single active primary KMS matching their ciphertext; to adopt multi-provider rotation or migrate away from legacy `ExplicitSoftMigration` empty-block policies, re-write with explicit `encryption.mode = "guardrail_only"` (if intentionally unencrypted) or a configured primary KMS emitting v2 `master_key_id` metadata.

## Apache Iceberg Trust Boundaries (`holonomy[iceberg]`)

- **Vended Credential Sourcing (`table.io.properties` Only):** Holonomy reads catalog-vended S3 STS credentials, region, and `http(s)://` endpoints strictly from runtime `table.io.properties` and ignores persistent Iceberg `table.properties` to prevent untrusted table DDL metadata from hijacking S3 endpoints or exfiltrating STS tokens.
- **No Plaintext Bounds on Encrypted Columns:** Manifest `lower_bounds` / `upper_bounds` are emitted solely for unencrypted columns. Protected columns never publish value statistics into catalog Avro manifests.
- **Caller Filter Oracle Prevention:** Caller-supplied Iceberg `row_filter` or `filters` expressions execute pre-masking only on columns where the caller's resolved role has `PLAINTEXT` access (or on unencrypted columns); filtering against a protected/non-`PLAINTEXT` column fails closed with `Access Denied` both in a pre-flight check across all planned/residual filter columns (including empty or manifest-pruned task lists) and per-file against physical Parquet encryption and KV tags. Policy-defined RLS rules and equality deletes continue to execute pre-masking as trusted controls. Note that `pyiceberg`'s local `plan_files()` metadata pruning runs in Python before Rust if unencrypted manifest stats or partition values exist, and Holonomy never writes plaintext `lower_bounds`/`upper_bounds` for encrypted columns.
- **No Mixed Local/Remote URIs:** Rust scan and write bridges reject mixing `file://` and `s3://`/`s3a://`/`r2://` URIs, validate `..` traversal containment for local writes, and skip ambient AWS SDK discovery when vended credentials are active.

Use Holonomy to enable secure, lightweight local processing for trusted teams, while relying on your central KMS for absolute access revocation.
