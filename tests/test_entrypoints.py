"""The CLI starts from every supported entry point."""

import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "command",
    [
        [sys.executable, "main.py", "--help"],
        [sys.executable, "-m", "cspm_ligero", "--help"],
    ],
    ids=["main.py", "python -m cspm_ligero"],
)
def test_entry_points_show_help(command):
    result = subprocess.run(
        command, cwd=PROJECT_ROOT, capture_output=True, text=True, check=False
    )

    assert result.returncode == 0, result.stderr
    assert "usage: cspm" in result.stdout


def test_version_flag_prints_version(capsys):
    from cspm_ligero import __version__, cli

    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--version"])

    assert exit_info.value.code == 0
    assert capsys.readouterr().out.strip() == f"cspm {__version__}"
