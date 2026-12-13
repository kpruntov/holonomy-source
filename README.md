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
- **KMS:** AWS KMS, GCP KMS, HashiCorp Vault (experimental).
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

Holonomy includes a zero-config local development mode. You can copy-paste this block and run it immediately without setting up any cloud infrastructure!

```python
import holonomy
import pyarrow as pa
import polars as pl

# 1. Initialize local dev mode (Mock KMS and Mock Identity)
holonomy.init(kms_provider="mock", policy_bucket="local", identity_provider="mock")

# 2. Create sensitive dummy data
batch = pa.RecordBatch.from_arrays(
    [pa.array([1, 2]), pa.array(["alice@test.com", "bob@test.com"])], 
    names=["id", "email"]
)

# 3. Securely write data (Locally encrypts with Parquet Modular Encryption)
contract = '{"name": "Users", "version": "1.0", "columns": [{"name": "id", "type": "int64", "required": true}, {"name": "email", "type": "string", "required": true}]}'
holonomy.write(
    batch=batch, 
    target="file:///tmp/users.parquet",
    purpose="data-engineering",
    contract_json=contract
)

# 4. Securely read data (Decrypts locally and dynamically enforces Data Masking)
arrow_data = holonomy.read(
    target="file:///tmp/users.parquet", 
    columns_to_read=["email"],
    purpose="data-science-analytics"
)

# 5. Zero-Copy transition directly into Polars!
df = pl.from_arrow(arrow_data)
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
- [Cookbook: Apache Iceberg & Catalogs](https://github.com/kpruntov/holonomy-source/blob/main/docs/cookbook_iceberg_catalogs.md)
- [Infrastructure & Security Integrations](https://github.com/kpruntov/holonomy-source/blob/main/docs/infrastructure.md)
- [Troubleshooting, Safety & Best Practices](https://github.com/kpruntov/holonomy-source/blob/main/docs/troubleshooting.md)
- [Frequently Asked Questions](https://github.com/kpruntov/holonomy-source/blob/main/docs/faq.md)

### Authoring & Reference Guides
- [Contract Authoring](https://github.com/kpruntov/holonomy-source/blob/main/docs/contract_authoring.md)
- [Policy Authoring](https://github.com/kpruntov/holonomy-source/blob/main/docs/policy_authoring.md)
- [CLI Reference](https://github.com/kpruntov/holonomy-source/blob/main/docs/cli_reference.md)
- [Python SDK API](https://github.com/kpruntov/holonomy-source/blob/main/docs/api/python_sdk.md)
- [Audit Telemetry API](https://github.com/kpruntov/holonomy-source/blob/main/docs/api/audit_api.md)

## License

Holonomy is licensed under the Business Source License (BSL). The BSL is an alternative to closed source or open core licensing models. Under the BSL, the source code is always publicly available. Non-production use of the code is always free, and the licensor can also make an Additional Use Grant allowing limited production use. On a specified Change Date, the BSL license converts into a standard open source license. 

For Holonomy, the Change Date is 2029-01-01, at which point the license converts to MIT. Our Additional Use Grant permits you to use the Licensed Work for development, testing, and internal production on unlimited nodes. See the [LICENSE](LICENSE) file for full details and commercial exceptions.
