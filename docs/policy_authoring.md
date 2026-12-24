# Policy Authoring Guide

The Holonomy Governance Engine relies on cryptographically signed Policy Manifests (`holonomy_master_policy.json`). This document describes the schema expected by the `PolicyManager`.

## What is a Policy Manifest?

A **Policy Manifest** governs **who** can access the data and **how** that data should be masked or filtered for specific users. It is evaluated at read-time (and write-time for encryption assertions).

Unlike a Data Contract (which defines the structural shape and assigns Semantic Tags to columns), a Policy defines the **Role-Based Access Control (RBAC)** rules. It maps Enterprise Identity Provider (IdP) roles/groups directly to row-level filters and column-level masking strategies (which can target the semantic tags assigned by the contract).

## The `PolicyManifest` Object

The root object describes the access rules for a specific domain or the global environment.

| Field | Type | Description |
|---|---|---|
| `version` | String | Semantic version of the policy. |
| `expires_at` | String (Optional) | Optional ISO 8601 / RFC 3339 expiration timestamp for the policy manifest. |
| `max_credential_ttl_secs` | Integer (Optional) | Maximum allowed lifetime (seconds) for credentials. **Mandatory** for `signed_token` (`offline_signed`) credentials; enforced for `oidc` (`verified_idp`) JWTs when `iat` and `exp` claims are present; **exempt** for `cloud_iam` (`aws_iam` / `gcp_iam`), `declared`, and `mock` identities so mixed-auth teams are not locked out. During multi-layer merge, the smallest (most restrictive) value wins. |
| `principals` | Object (Map) | A map where the key is the Principal string (e.g., `"data-scientist"`) and the value is a `PrincipalPolicy`. (Can also be aliased as `roles` in JSON). |
| `encryption` | Object (Optional) | Defines mandatory encryption constraints or explicit `mode = "guardrail_only"` opt-in (see `EncryptionBlock`). Omitted or empty blocks fail closed as `Required`. |
| `purpose_bindings` | Object (Map) | Maps specific business "purposes" to IdP Roles for runtime disambiguation. |

## The `PrincipalPolicy` Object

Defines the exact permissions for a specific Principal:
- **OIDC (`oidc`):** Any string from `sub`, `client_id`, `groups`, `roles`, or `realm_access.roles`.
- **AWS IAM (`aws_iam`):** Short role/user name (`"DataScientistRole"`), canonical IAM role ARN (`"arn:aws:iam::123456789012:role/DataScientistRole"`), full STS caller ARN, or assumed-role session name/email.
- **GCP IAM (`gcp_iam`):** Verified service account or user email (`"etl-worker@my-proj.iam.gserviceaccount.com"`) or numeric `sub`.

Run `holonomy auth status` to verify the exact `Policy Principals` strings resolved for your active environment (see [Authentication & Identity Providers](infrastructure.md#authentication--identity-providers)).

| Field | Type | Description |
|---|---|---|
| `global_row_filters` | Array of Strings | Row-filter predicates (`col == 'val'`, `col != 'val'`, `col > N`, `col < N`; single-quoted strings or numeric/date literals) that are **STRICTLY ENFORCED**. If the referenced column is missing from the dataset being read, the entire read operation is aborted with an `AccessDenied` error (Fail-Closed). |
| `selective_row_filters` | Array of Strings | Row-filter predicates (same grammar as `global_row_filters`) that are **CONDITIONALLY ENFORCED**. If the dataset contains the referenced column, the filter is applied. If the column is missing, the filter is safely ignored (Fail-Open). |
| `column_masks` | Object (Map) | Maps column patterns using case-insensitive underscore-bounded substring matching (e.g., `"salary"` matches `"salary"`, `"base_salary"`, and `"salary_usd"`) to a masking strategy. (See **Allowed Masking Strategies** below). |
| `tag_masks` | Object (Map) | Maps Semantic Tags to a masking strategy. Any column carrying this tag in the Contract will automatically inherit this mask. |
| `sampling_cap` | Integer (Optional) | Hard limit on the number of rows this principal can read. |

### Allowed Masking Strategies
When defining a mask in `column_masks` or `tag_masks`, Holonomy supports exactly three string values:

1. `"PLAINTEXT"`: Explicitly allows the principal to read the raw, unmasked data.
2. `"REDACT"`: Replaces string values with `"***"`. For all other data types (integers, floats, dates), the entire column is nullified.
3. `"HASH"`: Computes a deterministic salted SHA-256 hex digest of string values using `policy.hash_salt` (`HOLONOMY_HASH_SALT`). Useful for join keys. Non-string columns are nullified (same as `"REDACT"`).
4. `"UNLISTED"` (internal/policy-omission fallback): Unknown masking strategies fail closed with `AccessDenied`.

## The `EncryptionBlock` Object

Defines what data MUST be encrypted at rest, which KMS key alias wraps each classification, or an explicit opt-in to guardrail-only unencrypted governance.

> **Breaking Change (Removed Implicit Empty-Block `ExplicitSoftMigration`):**
> Omitted or empty `encryption` blocks (`"encryption": {}` or missing `"encryption"`) now **fail closed** as `TableEncryptionMode::Required` everywhere (including Apache Iceberg). To run unencrypted with in-memory masking/RLS/sampling guardrails, you must explicitly set `"mode": "guardrail_only"` with no `required_tags` or `required_columns`.

| Field | Type | Description |
|---|---|---|
| `mode` | String (Optional) | `"required"` (default) or `"guardrail_only"`. During `Local -> Domain -> Global` merge, `"required"` always overrides `"guardrail_only"`. |
| `required_tags` | Array of Strings | Any column in the Data Contract possessing one of these tags MUST be encrypted (e.g., `["pii"]`). |
| `required_columns` | Array of Strings | Explicit physical columns that MUST be encrypted (e.g., `["ssn"]`). |
| `excluded_columns` | Array of Strings (Optional) | Physical columns explicitly excluded from mandatory encryption unless a higher-precedence layer adds `required_tags` or matching `required_columns`. |
| `footer_key_alias` | String (Optional) | Logical alias resolved via `[kms] key_aliases` for the Parquet footer DEK. Defaults to `kms.key_id` when omitted. |
| `tag_keys` | Object (Map, Optional) | Maps semantic tags (e.g., `"pii"`) to logical aliases in `[kms] key_aliases`. Fails closed if one column matches multiple conflicting `tag_keys` aliases or if an alias is missing. |
| `column_keys` | Object (Map, Optional) | Maps physical column names to logical aliases in `[kms] key_aliases`. Takes precedence over `tag_keys`. |

### Masking vs. Encryption Key Precedence

Notice the intentional difference between masking union semantics and encryption key-alias override semantics:

| Rule Type | Resolution Strategy | Example |
|---|---|---|
| **`column_masks` + `tag_masks`** (merged per role) | **Most-restrictive-wins** (`REDACT > HASH > PLAINTEXT`) | `column_masks: {"email": "HASH"}` + `tag_masks: {"pii": "REDACT"}` on a `pii`-tagged `email` column resolves to **`REDACT`**. |
| **`encryption.column_keys` + `encryption.tag_keys`** | **Specificity override** (`column_keys > tag_keys`; conflicting tags fail closed) | `column_keys: {"email": "email_kek"}` + `tag_keys: {"pii": "pii_kek"}` wraps `email` with **`email_kek`**. |

### Multi-Layer Merge Precedence (`Local -> Domain -> Global`)
- **Exclusions:** Higher-precedence `required_tags` clear lower-layer `excluded_columns`; higher-precedence `required_columns` remove matching lower-layer `excluded_columns`.
- **Encryption mode:** `"required"` always overrides `"guardrail_only"`; any non-empty `required_tags` or `required_columns` forces `"required"`.
- **Key routing:** Higher-precedence `footer_key_alias`, `tag_keys`, and `column_keys` override lower-layer entries per key.
- **Credential TTL:** `max_credential_ttl_secs` takes the `min` across merged layers (`OfflineSigned` mandatory; `VerifiedIdp` when `exp - iat` is present; `CloudIam`, `Declared`, and `Mock` exempt).

### Narrow Unsigned Local Policy Opt-In
Unsigned manifests are **never** accepted on S3 (`S3PolicyProvider`). On `file://` local policy directories, unsigned manifests are permitted **only** when all three conditions hold:
1. `policy.allow_unsigned_local = true` (`HOLONOMY_ALLOW_UNSIGNED_LOCAL=true`) is explicitly set.
2. No verifying `[policy] public_key` is configured.
3. The loaded policy explicitly sets `encryption.mode = "guardrail_only"` (a warning is printed on load).

## Example Policy Manifest (JSON)

Note: When distributed, this JSON payload is wrapped inside a `PolicyEnvelope` containing the Ed25519 signature. Below is the raw `payload` structure:

```json
{
  "version": "1.0",
  "purpose_bindings": {
    "data-science-analytics": "data-scientist"
  },
  "encryption": {
    "required_tags": ["pii"],
    "required_columns": ["salary"]
  },
  "principals": {
    "data-scientist": {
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

## Purpose Bindings and Role Disambiguation

When a user authenticates (e.g., via JWT), they might belong to multiple roles simultaneously (e.g., `data-scientist` and `marketing`). To apply the correct access control rules, the `GovernanceManager` needs to know which role the user is acting under for a specific query.

The `purpose_bindings` map solves this by explicitly linking business "purposes" to specific roles. For example:
```json
{
  "purpose_bindings": {
    "data-science-analytics": "data-scientist",
    "marketing-campaign": "marketing"
  }
}
```
When a user executes a query with `purpose="data-science-analytics"`, the engine looks up the `purpose_bindings`, identifies the `data-scientist` role, and applies those specific row/column masking rules. If a user possesses multiple roles and no valid purpose (or `assumed_role`) is provided to disambiguate, the query is rejected.
