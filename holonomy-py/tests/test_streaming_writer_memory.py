"""E2E tests for fchain_018: Bounded-memory streaming holonomy.Writer, sidecar emission, and abort cleanup."""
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


def _setup_keyfile_and_policy(tmp_path: Path):
    key_dir = tmp_path / "keys"
    key_dir.mkdir(mode=0o700)
    key_file = key_dir / "stream_kek.key"
    key_file.write_text("44" * 32)
    os.chmod(key_file, 0o600)

    policy_dir = tmp_path / "policies"
    sk, pk = make_ed25519_keypair(bytes([51]) * 32)
    write_signed_policy(
        policy_dir,
        sk,
        {
            "version": "1.0",
            "principals": {
                "reader": {"column_masks": {"id": "PLAINTEXT", "email": "PLAINTEXT", "payload": "PLAINTEXT"}},
            },
            "encryption": {"mode": "required", "required_columns": ["email"]},
        },
        rel_path="holonomy_master_policy.json",
    )
    contract = json.dumps(
        {
            "name": "events",
            "version": "1.0",
            "columns": [
                {"name": "id", "type": "int64", "required": True},
                {"name": "email", "type": "string", "required": True},
                {"name": "payload", "type": "binary", "required": True},
            ],
        }
    )
    return key_dir, policy_dir, pk, contract


def test_streaming_writer_row_groups_sidecar_and_round_trip(tmp_path):
    key_dir, policy_dir, pk, contract = _setup_keyfile_and_policy(tmp_path)
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    out_file = out_dir / "events.parquet"
    audit_file = tmp_path / "audit.jsonl"

    _run_isolated(
        f"""
        import os
        import pyarrow as pa
        import pyarrow.parquet as pq
        import holonomy

        holonomy.init(
            kms_provider="keyfile",
            kms_key_id="local://stream_kek",
            kms_key_dir={str(key_dir)!r},
            policy_bucket={policy_dir.as_uri()!r},
            public_key={pk!r},
            identity_provider="declared",
            telemetry_endpoint={audit_file.as_uri()!r},
            ignore_config_files=True,
        )

        # Write 140_000 rows (> 131_072 row group limit) with incompressible payloads (~14 MiB+).
        rows_per_batch = 70_000
        with holonomy.Writer(
            {out_file.as_uri()!r},
            user_context="producer",
            purpose="ingest",
            contract_json={contract!r},
        ) as writer:
            for b_idx in range(2):
                start = b_idx * rows_per_batch
                ids = pa.array(range(start, start + rows_per_batch), type=pa.int64())
                emails = pa.array([f"u{{i}}@example.com" for i in range(start, start + rows_per_batch)], type=pa.string())
                raw = os.urandom(rows_per_batch * 110)
                payloads = pa.array([raw[i * 110:(i + 1) * 110] for i in range(rows_per_batch)], type=pa.binary())
                batch = pa.RecordBatch.from_arrays([ids, emails, payloads], names=["id", "email", "payload"])
                writer.write_batch(batch)

        holonomy.flush_audit()
        pf = pq.ParquetFile(str({str(out_file)!r}))
        assert pf.metadata.num_row_groups >= 2, f"expected >= 2 row groups, got {{pf.metadata.num_row_groups}}"
        assert pf.metadata.num_rows == 140_000

        reader = holonomy.scan({out_file.as_uri()!r}, user_context="reader", columns_to_read=["id", "email"], purpose="ingest")
        table = reader.read_all()
        assert table.num_rows == 140_000
        assert table.column("email")[0].as_py() == "u0@example.com", table.column("email")[0].as_py()
        assert table.column("email")[-1].as_py() == "u139999@example.com", table.column("email")[-1].as_py()
        """,
        cwd=tmp_path,
    )

    assert out_file.is_file()
    sidecar_file = out_dir / "_holonomy_keys.json"
    assert sidecar_file.is_file(), "expected sibling _holonomy_keys.json sidecar on clean close"
    sidecar = json.loads(sidecar_file.read_text())
    cols = {k["column"] for k in sidecar["keys"]}
    assert "__footer__" in cols and "email" in cols
    assert not list(out_dir.glob("*.holonomy_tmp"))
    audit_lines = [ln for ln in audit_file.read_text().splitlines() if ln.strip()]
    assert any(json.loads(ln)["action"] == "WRITE" for ln in audit_lines)


def test_streaming_writer_early_exception_and_lint_abort_leave_no_orphans(tmp_path):
    key_dir, policy_dir, pk, contract = _setup_keyfile_and_policy(tmp_path)
    out_dir = tmp_path / "abort_out"
    out_dir.mkdir()
    exc_file = out_dir / "exc.parquet"
    lint_file = out_dir / "lint.parquet"
    audit_file = tmp_path / "abort_audit.jsonl"

    _run_isolated(
        f"""
        import pyarrow as pa
        import holonomy

        holonomy.init(
            kms_provider="keyfile",
            kms_key_id="local://stream_kek",
            kms_key_dir={str(key_dir)!r},
            policy_bucket={policy_dir.as_uri()!r},
            public_key={pk!r},
            identity_provider="declared",
            telemetry_endpoint={audit_file.as_uri()!r},
            ignore_config_files=True,
        )

        good_batch = pa.RecordBatch.from_arrays(
            [pa.array([1], type=pa.int64()), pa.array(["a@example.com"]), pa.array([b"abc"])],
            names=["id", "email", "payload"],
        )
        bad_batch = pa.RecordBatch.from_arrays(
            [pa.array(["bad"], type=pa.string()), pa.array(["a@example.com"]), pa.array([b"abc"])],
            names=["id", "email", "payload"],
        )

        # 1. Early exception inside context manager aborts cleanly.
        try:
            with holonomy.Writer({exc_file.as_uri()!r}, user_context="producer", purpose="ingest", contract_json={contract!r}) as writer:
                writer.write_batch(good_batch)
                raise RuntimeError("boom")
        except RuntimeError as exc:
            assert "boom" in str(exc)

        # 2. Batch-2 lint failure aborts and permanently locks out writer.
        w = holonomy.Writer({lint_file.as_uri()!r}, user_context="producer", purpose="ingest", contract_json={contract!r})
        w.__enter__()
        w.write_batch(good_batch)
        try:
            w.write_batch(bad_batch)
            raise AssertionError("expected ValueError on batch 2")
        except ValueError as exc:
            assert "LintFailed" in str(exc)
        try:
            w.write_batch(good_batch)
            raise AssertionError("expected RuntimeError on locked-out writer")
        except RuntimeError as exc:
            assert "aborted" in str(exc).lower()
        w.__exit__(None, None, None)

        holonomy.flush_audit()
        """,
        cwd=tmp_path,
    )

    assert not exc_file.exists()
    assert not lint_file.exists()
    assert not (out_dir / "_holonomy_keys.json").exists()
    assert list(out_dir.iterdir()) == []
    assert not audit_file.exists() or not audit_file.read_text().strip()
