"""E2E tests for fchain_019: Python policy/DEK cache TTL kwargs, kms_stats(), and reset_kms_stats()."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

from _policy_helpers import make_ed25519_keypair, write_signed_policy


def _run_isolated(code: str, cwd: Path):
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("HOLONOMY_"):
            env.pop(k, None)
    proc = subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code)],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    return proc


def _setup(tmp_path: Path):
    key_dir = tmp_path / "keys"
    key_dir.mkdir(mode=0o700)
    key_file = key_dir / "stats_kek.key"
    key_file.write_text("77" * 32)
    os.chmod(key_file, 0o600)

    policy_dir = tmp_path / "policies"
    sk, pk = make_ed25519_keypair(bytes([52]) * 32)
    write_signed_policy(
        policy_dir,
        sk,
        {
            "version": "1.0",
            "principals": {
                "reader": {"column_masks": {"id": "PLAINTEXT", "email": "PLAINTEXT"}},
            },
            "encryption": {"mode": "required", "required_columns": ["email"]},
        },
        rel_path="holonomy_master_policy.json",
    )
    contract = json.dumps(
        {
            "name": "users",
            "version": "1.0",
            "columns": [
                {"name": "id", "type": "int64", "required": True},
                {"name": "email", "type": "string", "required": True},
            ],
        }
    )
    return key_dir, policy_dir, pk, contract


def test_kms_stats_with_caching_enabled_and_reset(tmp_path):
    key_dir, policy_dir, pk, contract = _setup(tmp_path)
    p1 = tmp_path / "p1.parquet"
    p2 = tmp_path / "p2.parquet"

    _run_isolated(
        f"""
        import pyarrow as pa
        import holonomy

        holonomy.init(
            kms_provider="keyfile",
            kms_key_id="local://stats_kek",
            kms_key_dir={str(key_dir)!r},
            dek_cache_ttl_secs=900,
            policy_bucket={policy_dir.as_uri()!r},
            policy_cache_ttl_secs=900,
            public_key={pk!r},
            identity_provider="declared",
            ignore_config_files=True,
        )

        dbg = holonomy.debug_config()
        assert dbg["policy"]["cache_ttl_secs"] == 900, dbg
        assert dbg["kms"]["dek_cache_ttl_secs"] == 900, dbg

        batch = pa.RecordBatch.from_arrays(
            [pa.array([1], type=pa.int64()), pa.array(["a@example.com"])],
            names=["id", "email"],
        )
        holonomy.write(batch, {p1.as_uri()!r}, user_context="writer", purpose="ingest", contract_json={contract!r})
        holonomy.write(batch, {p2.as_uri()!r}, user_context="writer", purpose="ingest", contract_json={contract!r})

        w_stats = holonomy.kms_stats()
        assert w_stats["wrap_calls"] == 2, w_stats
        assert w_stats["write_cache_misses"] == 2, w_stats
        assert w_stats["write_cache_hits"] == 2, w_stats

        _ = holonomy.scan({p1.as_uri()!r}, user_context="reader", columns_to_read=["id", "email"], purpose="ingest").read_all()
        r_after_1 = holonomy.kms_stats()
        _ = holonomy.scan({p1.as_uri()!r}, user_context="reader", columns_to_read=["id", "email"], purpose="ingest").read_all()
        r_after_2 = holonomy.kms_stats()

        assert r_after_1["unwrap_calls"] >= 1, r_after_1
        assert r_after_2["unwrap_calls"] == r_after_1["unwrap_calls"], (r_after_1, r_after_2)
        assert r_after_2["read_cache_hits"] > r_after_1["read_cache_hits"], (r_after_1, r_after_2)

        holonomy.reset_kms_stats()
        zero = holonomy.kms_stats()
        assert all(v == 0 for v in zero.values()), zero
        assert set(zero.keys()) == {{
            "wrap_calls",
            "unwrap_calls",
            "read_cache_hits",
            "read_cache_misses",
            "write_cache_hits",
            "write_cache_misses",
        }}
        """,
        cwd=tmp_path,
    )


def test_kms_stats_with_zero_ttl_disables_caching(tmp_path):
    key_dir, policy_dir, pk, contract = _setup(tmp_path)
    p1 = tmp_path / "p1.parquet"
    p2 = tmp_path / "p2.parquet"

    _run_isolated(
        f"""
        import pyarrow as pa
        import holonomy

        holonomy.init(
            kms_provider="keyfile",
            kms_key_id="local://stats_kek",
            kms_key_dir={str(key_dir)!r},
            dek_cache_ttl_secs=0,
            policy_bucket={policy_dir.as_uri()!r},
            policy_cache_ttl_secs=0,
            public_key={pk!r},
            identity_provider="declared",
            ignore_config_files=True,
        )

        dbg = holonomy.debug_config()
        assert dbg["policy"]["cache_ttl_secs"] == 0, dbg
        assert dbg["kms"]["dek_cache_ttl_secs"] == 0, dbg

        batch = pa.RecordBatch.from_arrays(
            [pa.array([1], type=pa.int64()), pa.array(["a@example.com"])],
            names=["id", "email"],
        )
        holonomy.write(batch, {p1.as_uri()!r}, user_context="writer", purpose="ingest", contract_json={contract!r})
        holonomy.write(batch, {p2.as_uri()!r}, user_context="writer", purpose="ingest", contract_json={contract!r})

        w_stats = holonomy.kms_stats()
        assert w_stats["wrap_calls"] == 4, w_stats
        assert w_stats["write_cache_hits"] == 0, w_stats

        _ = holonomy.scan({p1.as_uri()!r}, user_context="reader", columns_to_read=["id", "email"], purpose="ingest").read_all()
        _ = holonomy.scan({p1.as_uri()!r}, user_context="reader", columns_to_read=["id", "email"], purpose="ingest").read_all()

        r_stats = holonomy.kms_stats()
        assert r_stats["read_cache_hits"] == 0, r_stats
        assert r_stats["unwrap_calls"] >= 2, r_stats
        """,
        cwd=tmp_path,
    )
