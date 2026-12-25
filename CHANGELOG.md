# Changelog

All notable changes to Holonomy are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.1] - 2026-12-25

### Changed
- Updated `LICENSE` (BSL 1.1) Additional Use Grant: free internal production for entities with fewer than 15 employees/contractors and under EUR 2,000,000 gross annual revenue (no funding cap); commercial license required for larger organizations, hosted/managed services, and embedded commercial products. Change Date set to `2030-12-31` (rolling 4-year MIT conversion per version).
- Refreshed the landing page and `README.md` with clearer language, code preview, two-tier licensing summary, and removed the legacy demo GIF.
- Upgraded `aws-config` to `1.15.0` and `age` to `0.13.0` (`curve25519-dalek` `5.1.0`, `proc-macro-error3`).

### Fixed
- Eliminated a parallel environment-variable race in `test_policy_and_dek_caching.rs` by serializing `test_build_kms_audit_state_works_without_policy_bucket` and adding RAII cleanup guards.

### Security
- Remediated `RUSTSEC-2026-0620` (`curve25519-dalek` AVX-512 arithmetic bug) and `RUSTSEC-2026-0173` (`proc-macro-error2` unmaintained) via `age 0.13.0`.

## [0.4.0] - 2026-12-25

### Added
- **Partitioned Apache Iceberg v2 writes** across all 7 standard transforms (`identity`, `bucket`, `truncate`, `year`, `month`, `day`, `hour`) with fail-closed guards, table-scoped DEK reuse, atomic `overwrite()`, and safe cleanup.
- **Bounded-memory streaming `holonomy.Writer`** backed by uniform 8 MiB chunks, deterministic abort-and-join cleanup on errors/drop, and directory sidecar merge.
- **Policy and DEK caching** with configurable TTLs (`policy.cache_ttl_secs`, `kms.dek_cache_ttl_secs`), live expiry checks, and `holonomy.kms_stats()` / `holonomy.reset_kms_stats()` observability.
- **Key lifecycle CLI commands**: `holonomy inspect --keys` (metadata-only, zero KMS calls), `holonomy verify-erasure` (strict key-unavailability check with audit flush), and optional zero-disk `holonomy reencrypt`.
- Added [Arrow Flight & Edge Streaming cookbook](docs/cookbook_arrow_flight.md).

### Fixed
- Removed unsupported `manifest-path` input from `.github/workflows/release.yml`.

## [0.3.0] - 2026-12-24

### Added
- Progressive zero-infrastructure governance across Tier 0 (local guardrail-only), Tier 1 (self-managed `keyfile`/`env`, write-only `age`, signed local policies), and Tier 2 (cloud KMS & OIDC).
- Offline `signed_token` and local `declared` identity providers alongside `aws_iam`, `gcp_iam`, and `oidc`.
- Typed Python exception hierarchy, `debug_config()`, JSONL local audit output, and expanded live-infra documentation.

## [0.2.0] - 2026-12-13

### Added
- Apache Iceberg Gateway (`holonomy[iceberg]`) supporting Copy-on-Write, Merge-on-Read (positional deletes, deletion vectors, equality deletes), schema evolution, catalog-vended S3 STS credentials, and Spark/Trino `PKMT1` interoperability.
- Security hardening and dependency updates.

## [0.1.6] - 2026-12-13

### Fixed
- Source distribution (`sdist`) release workflow and `abi3` multi-Python wheel verification.

## [0.1.5] - 2026-12-05

### Added
- `abi3-py310` wheels, Linux `aarch64` builds, updated landing page, and CI/Dependabot fixes.

## [0.1.4] - 2026-10-17

### Added
- Initial public release with Parquet Modular Encryption, policy-driven masking/RLS, Rust core, CLI, and Python SDK.
