# The Policy & Governance Engine

## Policy Engine Configuration

The Policy & Governance Engine relies on several key configuration variables to locate and securely validate your enterprise data policies:

- **`policy_bucket` / `HOLONOMY_POLICY_BUCKET`**: The storage URI (e.g., `s3://my-bucket/policies`, `r2://...`, or `file:///abs/path/to/policies`) pointing to the centralized location of your signed `holonomy_master_policy.json`. Setting `policy_bucket` to a local directory no longer switches KMS to `mock` or auto-signs raw manifests; sign local policies with `holonomy sign` and configure `public_key`, or opt in explicitly with `allow_unsigned_local = true` + `encryption.mode = "guardrail_only"`.
- **`public_key` / `HOLONOMY_PUBLIC_KEY`**: The 64-hex Ed25519 public key used to cryptographically verify the digital signatures on your master policy manifest, ensuring it hasn't been tampered with.
- **`policy.cache_ttl_secs` / `HOLONOMY_POLICY_CACHE_TTL_SECS`**: In-memory TTL in seconds for verified composed policy stacks (defaults to **`900`** / 15 minutes; **`0`** disables caching). Legacy **`cache_ttl_hours` / `HOLONOMY_CACHE_TTL_HOURS`** remains supported as a backwards-compatible fallback (`0` also disables caching). Cache entries re-check signed `expires_at` timestamps live on every lookup, evict expired entries immediately, and never cache fetch failures, invalid signatures, or expired manifests.
- **`kms.dek_cache_ttl_secs` / `HOLONOMY_DEK_CACHE_TTL_SECS`**: In-memory TTL in seconds for both read (`DekCache`) and write (`WriteDekCache`) DEK caches (defaults to **`900`** / 15 minutes; **`0`** skips insertion and zeroizes immediately).

**How these are resolved:**
Holonomy evaluates these variables via a deterministic **6-Tier Configuration Cascade**. It checks for values in a strict order of priority, starting from explicit programmatic overrides in code (`holonomy.init()`), down through environment variables (`HOLONOMY_*`), local project configuration files (`.holonomy.toml`), user/system TOML files, and finally falling back to hardcoded system defaults.

For a detailed breakdown of the 6-tier cascade and where to store specific variables across different deployment environments, please refer to:

- [Getting Started & Installation](getting_started.md)
- [Infrastructure & Security Integrations](infrastructure.md)

## Data Contracts vs. Policy Manifests

Holonomy decouples Data Engineering (Data Shape) from Data Governance (Data Access) by using two distinct declarative artifacts: **Data Contracts** and **Policy Manifests**.

1. **Data Contract (`.holonomy_contract.json`)**: Governs **WHAT** the data is. It defines the physical structure (column names, types, regex bounds) and assigns **Semantic Tags** (e.g., `"pii"`, `"finance"`) to specific physical columns. It is evaluated at *write-time*.
2. **Policy Manifest (`holonomy_master_policy.json`)**: Governs **WHO** can access the data and **HOW** they see it. It maps your Enterprise Identity Provider (IdP) groups to row-level filters and column-level masking strategies. It is evaluated at *read-time* (and used to assert encryption at *write-time*).

**The Relationship:** A Data Steward defines the Semantic Tags in the Data Contract. The Security team writes a Policy Manifest that applies a masking strategy to that tag (e.g., `{"pii": "REDACT"}`). This perfectly decouples security rules from physical database schemas!

## Hierarchical Data Contract Resolution

Holonomy enforces strict edge-linting constraints for data writes by resolving Data Contracts hierarchically. (Note: the `target` being written to can be a remote URI like `s3://...` or a local file path like `file:///tmp/...`):

1. **Remote or Local Schema Registry (`[target_base64].json`)**: Holonomy attempts to fetch the canonical schema contract from the configured metadata store (`policy.central_bucket`) based on the `target` URI (URL-safe Base64 without padding, with SHA-256 fallback for long local paths).
2. **Explicit Override (`contract_json`)**: If no canonical contract is registered, uses the `contract_json` string argument passed to `holonomy.write()` / `holonomy.Writer()`.
3. **Local Fallback (`.holonomy_contract.json`)**: If neither a registered nor explicit contract is provided, looks for `.holonomy_contract.json` in the current working directory.

*For detailed schema definitions on creating these files, see the [Contract Authoring Guide](contract_authoring.md).*

### Apache Iceberg Table Resolution
For Apache Iceberg tables (`holonomy[iceberg]`), `S3SchemaRegistryProvider` and `PolicyManager` resolve canonical table artifacts deterministically across both storage location and catalog identifier:

- **Table Data Contract Lookup (`resolve_table_contract`):** `S3SchemaRegistryProvider` queries `<policy_bucket>` in order for:
  1. `<table_location>` (trimmed, without trailing `/`)
  2. `<table_location>/`
  3. `<table_identifier>` (e.g., `analytics.users`)
  4. `iceberg://<table_identifier>`
  If none is found in the registry, `write_iceberg` falls back to explicit `contract_json` and then local `.holonomy_contract.json`.
- **Table-Scoped Policy Discovery (`resolve_table_scoped_policy`):** Discovers and verifies signed policy manifests under `<table_location>`, falling back to `<table_identifier>` only when `<table_location>` is empty, missing, or yields zero manifests. Signature, expiration, or parse failures fail closed immediately, and zero discovered manifests never fall back to an unsigned unencrypted mode. Tables with `encryption.required_tags`, `encryption.required_columns`, or omitted/empty `encryption` blocks enforce mandatory PME encryption (`Required`). To permit unencrypted governed tables (including under `kms = none`), explicitly set `"encryption": {"mode": "guardrail_only"}`.

## Centralized Policy Manifests

Holonomy prevents local configuration tampering through centralized, cryptographically signed policy manifests. 

Instead of trusting the local environment to decide who can access what, the `GovernanceManager` fetches the `holonomy_master_policy.json` (the Global Policy Manifest) from your centralized `policy_bucket` to enforce RBAC, Row-Level Security, and Data Masking.


*Example Policy Manifest Payload (Decoded)*:
```json
{
  "version": "1.0",
  "purpose_bindings": {
    "data-science-analytics": "data_scientist"
  },
  "encryption": {
    "required_tags": ["pii"],
    "required_columns": ["salary"]
  },
  "principals": {
    "data_scientist": {
      "global_row_filters": ["department == 'HR'"],
      "selective_row_filters": [],
      "column_masks": {
        "salary": "PLAINTEXT"
      },
      "tag_masks": {
        "pii": "REDACT"
      },
      "sampling_cap": 1000
    },
    "admin": {
      "global_row_filters": [],
      "selective_row_filters": [],
      "column_masks": {},
      "tag_masks": {}
    }
  }
}
```

*For detailed schema definitions on creating these files, see the [Policy Authoring Guide](policy_authoring.md).*

### Role Disambiguation (Purpose Bindings)
When a user authenticates via OIDC, their token may contain multiple groups (e.g., `data-scientist` and `marketing`). Because each role has different masking strategies, the `GovernanceManager` must resolve the ambiguity. 
The Policy Manifest includes a `purpose_bindings` mapping that links a business query "purpose" (like `data-science-analytics`) directly to a role (like `data-scientist`). When the analyst calls `holonomy.read(purpose="data-science-analytics")`, the engine automatically selects the `data-scientist` masking rules!

### Cryptographic Signatures
Policies must be signed by an authorized administrator (via `ed25519_dalek` elliptic curve signatures). If a malicious user attempts to modify their local copy of the policy to grant themselves access, the `PolicyManager::verify_signatures` routine will immediately reject the tampered policy and block all decryption attempts.

### Masking vs. Encryption Key Precedence
- **Masks (`column_masks` + `tag_masks`):** Union with **most-restrictive-wins (`REDACT > HASH > PLAINTEXT`)**. If both a column mask (`HASH`) and a tag mask (`REDACT`) match a column for the active role, `REDACT` wins.
- **Encryption keys (`column_keys` + `tag_keys`):** Specificity override (**`column_keys > tag_keys`**). Multiple conflicting `tag_keys` on one column without a `column_keys` override fail closed.
- **Credential lifetime (`max_credential_ttl_secs`):** Mandatory for `offline_signed`, enforced for `verified_idp` when JWT `iat`/`exp` claims are present, and exempt for `cloud_iam`, `declared`, and `mock`.

### Role-Based Access Control (RBAC) Across OIDC & Cloud IAM
Policies map active roles or cloud identities (`principals`) to data assets. The keys in your policy's `principals` map must match at least one principal resolved by your active `[auth] provider` (run `holonomy auth status` in any environment to inspect the exact `Policy Principals` list):

- **OIDC / JWT (`provider = "oidc"`):** Extracts `sub`, `client_id`, `groups`, `roles`, and `realm_access.roles` from your Enterprise IdP (Azure Entra, Okta, Keycloak, Auth0).
- **AWS IAM (`provider = "aws_iam"`):** Normalizes the AWS STS caller ARN into four keys—the short role/user name (e.g., `"DataScientistRole"`), canonical IAM role ARN (`"arn:aws:iam::123456789012:role/DataScientistRole"`), full STS caller ARN, and session email when present.
- **GCP IAM (`provider = "gcp_iam"`):** Uses the verified Google email address (e.g., `"etl-worker@my-proj.iam.gserviceaccount.com"`) and numeric Google `sub`.
- **Mock Mode (`provider = "mock"`):** Matches the literal `user_context` string passed by the caller (or `"mock-user"` when omitted).

## Identity Provider Integration (Cloud IAM & JWT Validation)
Holonomy enforces cryptographic identity resolution before evaluating policies or unwrapping keys:

- **Zero-OIDC Cloud IAM (`aws_iam` / `gcp_iam`):** Calls AWS STS `GetCallerIdentity` or Google OAuth2 `tokeninfo` live (with a 300-second volatile cache) using native AWS SDK credentials or GCP Application Default Credentials (`gcloud`), rejecting unverified or invalid callers fail-closed.
- **OIDC / OAuth2 JWTs (`oidc`):** Fetches the IdP's JSON Web Key Set (JWKS) endpoint (via explicit `jwks_url` or automatic OIDC Discovery from `issuer`), matches the RSA signing key via `kid` (`RS256`, `RS384`, `RS512`), validates `iss`, `aud` (when configured), and `exp`, and extracts `sub`, `client_id`, `email`, `groups`, `roles`, and `realm_access.roles` into `UserContext`.

**Recommendation for Users:** See [Authentication & Identity Providers](infrastructure.md#authentication--identity-providers) to compare `aws_iam`, `gcp_iam`, and `oidc`. When using `oidc`, configure your trusted `issuer` (and `audience` if enforced by your IdP) to prevent cross-service token replay attacks.
