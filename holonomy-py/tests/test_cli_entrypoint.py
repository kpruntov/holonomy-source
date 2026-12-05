import json
import subprocess
import sys
from pathlib import Path

import holonomy


def test_unified_package_exposes_python_api_and_cli_script():
    for attr in ("init", "read", "scan", "write", "Writer"):
        assert hasattr(holonomy, attr), f"Missing holonomy.{attr}"

    cli_bin = Path(sys.executable).parent / "holonomy"
    assert cli_bin.exists(), f"Bundled CLI entrypoint missing at {cli_bin}"

    help_res = subprocess.run(
        [str(cli_bin), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_res.returncode == 0, help_res.stderr
    for subcmd in ("auth", "sign", "verify", "inspect", "policy"):
        assert subcmd in help_res.stdout

    tpl_res = subprocess.run(
        [str(cli_bin), "policy", "--create-template"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert tpl_res.returncode == 0, tpl_res.stderr
    parsed = json.loads(tpl_res.stdout)
    assert "version" in parsed
