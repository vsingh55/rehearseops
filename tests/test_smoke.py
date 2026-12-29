"""Smoke tests for the RehearseOps package scaffold and Virtax SDK import."""

from __future__ import annotations

import virtax
from typer.testing import CliRunner

from rehearseops import __version__
from rehearseops.cli import app

runner = CliRunner()


def test_version_command() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert __version__ in result.stdout


def test_virtax_sdk_importable() -> None:
    assert hasattr(virtax, "AsyncClient")
    assert hasattr(virtax, "NetDevice")
