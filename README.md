<div align="center">
  <h1>Holonomy</h1>
  <p><strong>Client-side data minimization for Parquet in Python</strong></p>

  <a href="https://pypi.org/project/holonomy/"><img alt="PyPI" src="https://img.shields.io/pypi/v/holonomy" /></a>
  <a href="https://github.com/kpruntov/holonomy-source/blob/main/LICENSE"><img alt="License: BSL-1.1" src="https://img.shields.io/badge/License-BSL--1.1-blue.svg" /></a>
  <a href="https://kpruntov.github.io/holonomy-source/"><img alt="Docs" src="https://img.shields.io/badge/docs-read-green.svg" /></a>
</div>

Holonomy is a library for reading and writing encrypted Parquet files with per-role, per-purpose visibility rules. Instead of duplicating tables for every team or routing queries through a proxy, each Python process fetches only the columns KMS allows and masks or filters the rest in memory.

KMS is the hard security boundary; in-process masking and telemetry are pragmatic guardrails for trusted teams, not adversarial isolation against a compromised local machine. See [Security & Trust Boundaries](https://github.com/kpruntov/holonomy-source/blob/main/docs/trust_boundaries.md) for the exact threat model.

![Holonomy Demo](Holonomy_demo.gif)

**Supported Stack:**
- **KMS:** AWS KMS, GCP KMS, HashiCorp Vault (experimental), self-managed `keyfile`/`env`, write-only `age` X25519, guardrail-only `none`, and guarded `mock` (localhost/`file:///` only).
- **Auth:** `oidc` (default), `aws_iam`, `gcp_iam`, offline `signed_token`, `declared`, and guarded `mock`.
- **Storage:** Local file systems and S3-compatible object storage (AWS S3, Cloudflare R2, catalog-vended S3 STS).
- **Format:** Apache Parquet (using Parquet Modular Encryption & `PKMT1`) and Apache Iceberg tables (`holonomy[iceberg]`, CoW + MoR).
- **Compute:** Zero-copy Arrow handoff to Polars, DuckDB, Pandas, and PyArrow.

## Features

- **Role- and Purpose-Aware Reads**: Evaluates signed JSON Policy Manifests to apply Row-Level Security (RLS), column masking (`PLAINTEXT`, `REDACT`, salted `HASH`), and sampling caps in memory before returning Arrow data to Python.
- **Apache Iceberg Gateway (`holonomy[iceberg]`)**: Optional `pyiceberg` integration (`holonomy.iceberg.scan`, `read`, `append`, `overwrite`, and top-level `scan_iceberg`, `read_iceberg`, `write_iceberg`) supporting Copy-on-Write, Merge-on-Read (positional deletes, Puffin deletion vectors, equality deletes), `PARQUET:field_id` schema evolution, catalog-vended S3 credentials, and Spark/Trino `PKMT1` key-material interoperability.
- **In-Process Execution (No Proxies)**: Runs inside your Python process on top of your existing storage, KMS, and OIDC identity provider without deploying separate proxy servers or query clusters. Install via `pip install holonomy`.
- **Zero-Copy Arrow Integration**: Built on a Rust core (`tokio`, `arrow-rs`) and the Apache Arrow C Data Interface so decrypted and masked batches pass directly to Polars, DuckDB, and PyArrow without extra serialization.
- **Explicit Trust Boundaries**: Sensitive columns stay unreadable without KMS `Decrypt` permissions. Cached Data Encryption Keys (DEKs) in Holonomy's `DekCache` use `ZeroizeOnDrop` on expiry/drop; post-decryption masking and local heap/crash-dump isolation are documented honestly as soft controls.

## Installation

Install via pip or uv:

```bash
pip install holonomy
# Optional Apache Iceberg support (installs pyiceberg)
pip install "holonomy[iceberg]"
# or with uv
uv add holonomy
uv add "holonomy[iceberg]"
```

## Quick Start

Start with **Tier 0 (Guardrail-Only)** locally in seconds — no cloud account, OIDC IdP, or key generation needed. (See [Getting Started](https://github.com/kpruntov/holonomy-source/blob/main/docs/getting_started.md) for **Tier 1** encrypted `keyfile`/`age` + signed policies and **Tier 2** cloud KMS/OIDC.)

```python
import json
import tempfile
from pathlib import Path

import holonomy
import polars as pl
import pyarrow as pa

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    policy_dir = root / "policies"
    policy_dir.mkdir()
    (policy_dir / "holonomy_master_policy.json").write_text(
        json.dumps(
            {
                "version": "1.0",
                "encryption": {"mode": "guardrail_only"},
                "principals": {
                    "data-science-role": {"column_masks": {"email": "REDACT"}},
                },
            }
        )
    )
    target_uri = (root / "users.parquet").resolve().as_uri()

    # 1. Initialize Tier 0 local guardrail-only mode (no KMS, unsigned local policy opt-in)
    holonomy.init(
        kms_provider="none",
        policy_bucket=policy_dir.as_uri(),
        allow_unsigned_local=True,
        identity_provider="declared",
    )

    # 2. Create sample data & write with contract validation
    batch = pa.RecordBatch.from_arrays(
        [pa.array([1, 2], type=pa.int64()), pa.array(["alice@test.com", "bob@test.com"])],
        names=["id", "email"],
    )
    contract = json.dumps(
        {
            "name": "Users",
            "version": "1.0",
            "columns": [
                {"name": "id", "type": "int64", "required": True},
                {"name": "email", "type": "string", "required": True},
            ],
        }
    )
    holonomy.write(
        batch=batch,
        target=target_uri,
        user_context="data-eng-role",
        purpose="data-engineering",
        contract_json=contract,
    )

    # 3. Scan lazily and mask email as "***" directly in memory
    stream = holonomy.scan(
        target=target_uri,
        user_context="data-science-role",
        columns_to_read=["id", "email"],
        purpose="data-science-analytics",
    )
    df = pl.from_arrow(stream)
    print(df)
```

## Documentation

Comprehensive documentation is available in the [`docs/`](https://github.com/kpruntov/holonomy-source/blob/main/docs/) directory (or on the [docs site](https://kpruntov.github.io/holonomy-source/)):

- [Introduction & Core Concepts](https://github.com/kpruntov/holonomy-source/blob/main/docs/introduction.md)
- [Getting Started & Installation](https://github.com/kpruntov/holonomy-source/blob/main/docs/getting_started.md)
- [Security & Trust Boundaries](https://github.com/kpruntov/holonomy-source/blob/main/docs/trust_boundaries.md)
- [Policy and Governance Engine](https://github.com/kpruntov/holonomy-source/blob/main/docs/policy_engine.md)
- [Producer Path: Secure Data Ingestion](https://github.com/kpruntov/holonomy-source/blob/main/docs/producer_path.md)
- [Consumer Path: High Performance Analytics](https://github.com/kpruntov/holonomy-source/blob/main/docs/consumer_path.md)
- [Advanced Features & Edge Case Handling](https://github.com/kpruntov/holonomy-source/blob/main/docs/advanced_features.md)
- [Troubleshooting, Safety & Best Practices](https://github.com/kpruntov/holonomy-source/blob/main/docs/troubleshooting.md)
- [Frequently Asked Questions](https://github.com/kpruntov/holonomy-source/blob/main/docs/faq.md)

### Cookbooks
- [Apache Iceberg & Catalogs](https://github.com/kpruntov/holonomy-source/blob/main/docs/cookbook_iceberg_catalogs.md)
- [Pseudonymization for Analytics](https://github.com/kpruntov/holonomy-source/blob/main/docs/cookbook_pseudonymization.md)
- [Purpose-Based Access Control](https://github.com/kpruntov/holonomy-source/blob/main/docs/cookbook_purpose_based_access.md)
- [Crypto-Shredding & Data Retention](https://github.com/kpruntov/holonomy-source/blob/main/docs/cookbook_data_retention.md)
- [Data Science on Corporate Laptops](https://github.com/kpruntov/holonomy-source/blob/main/docs/cookbook_secure_workspaces.md)
- [Generating Test Fixtures from Production Data](https://github.com/kpruntov/holonomy-source/blob/main/docs/cookbook_test_fixtures.md)
- [Cross-Org Data Sharing](https://github.com/kpruntov/holonomy-source/blob/main/docs/cookbook_cross_org.md)

### Authoring & Reference Guides
- [Contract Authoring](https://github.com/kpruntov/holonomy-source/blob/main/docs/contract_authoring.md)
- [Policy Authoring](https://github.com/kpruntov/holonomy-source/blob/main/docs/policy_authoring.md)
- [CLI Reference](https://github.com/kpruntov/holonomy-source/blob/main/docs/cli_reference.md)
- [Python SDK API](https://github.com/kpruntov/holonomy-source/blob/main/docs/api/python_sdk.md)
- [Audit Telemetry API](https://github.com/kpruntov/holonomy-source/blob/main/docs/api/audit_api.md)

## License

Holonomy is licensed under the Business Source License (BSL). The BSL is an alternative to closed source or open core licensing models. Under the BSL, the source code is always publicly available. Non-production use of the code is always free, and the licensor can also make an Additional Use Grant allowing limited production use. On a specified Change Date, the BSL license converts into a standard open source license. 

For Holonomy, the Change Date is 2029-01-01, at which point the license converts to MIT. Our Additional Use Grant permits you to use the Licensed Work for development, testing, and internal production on unlimited nodes. See the [LICENSE](LICENSE) file for full details and commercial exceptions.
