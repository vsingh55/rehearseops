"""Tests for YAML policy config loading and cluster admission guards."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from rehearseops.config import ClusterConfig, RehearseOpsConfig, TargetConfig, load_config
from rehearseops.guards import evaluate_admission
from rehearseops.models import ClusterSnapshot, PoolVolumeInfo


def test_load_valid_yaml(tmp_path: Path) -> None:
    cfg_file = tmp_path / "policy.yaml"
    cfg_file.write_text(
        """
targets:
  - name: demo-pg
    machine: mch_prod0001
    kind: postgres
    probes:
      - name: pg-count
        kind: postgres_query
        sql: "SELECT count(*) FROM items;"
        min_int_value: 100
      - name: api-health
        kind: http
        url: "http://127.0.0.1:8000/health"
        expected_status: 200
""",
        encoding="utf-8",
    )
    cfg = load_config(cfg_file)
    assert len(cfg.targets) == 1
    assert cfg.get_target("demo-pg").kind == "postgres"
    with pytest.raises(KeyError):
        cfg.get_target("missing")


def test_duplicate_probe_and_target_rejected() -> None:
    with pytest.raises(ValidationError):
        TargetConfig.model_validate(
            {
                "name": "t1",
                "machine": "mch_1",
                "probes": [
                    {"name": "dup", "kind": "fs_exists", "path": "/a"},
                    {"name": "dup", "kind": "fs_exists", "path": "/b"},
                ],
            }
        )
    with pytest.raises(ValidationError):
        RehearseOpsConfig.model_validate(
            {
                "targets": [
                    {"name": "same", "machine": "mch_1"},
                    {"name": "same", "machine": "mch_2"},
                ]
            }
        )


def _snapshot(*, used_pct: float, size_gib: int = 100, alive_workers: int = 1) -> ClusterSnapshot:
    size = size_gib * 1024**3
    used = int(size * used_pct / 100.0)
    return ClusterSnapshot(
        build="0.1.26",
        rules=8,
        alive_workers=alive_workers,
        total_workers=max(1, alive_workers),
        memory_total_bytes=16 * 1024**3,
        memory_used_bytes=4 * 1024**3,
        pool_total_bytes=size,
        pool_used_bytes=used,
        volumes=(
            PoolVolumeInfo(name="local", size_bytes=size, used_bytes=used, handed_bytes=used),
        ),
    )


def test_admission_healthy_vs_refused() -> None:
    cfg = ClusterConfig(pool_max_used_pct=85.0, pool_min_free_bytes=10 * 1024**3)
    assert evaluate_admission(_snapshot(used_pct=40.0), cfg).allowed is True
    assert evaluate_admission(_snapshot(used_pct=86.0), cfg).allowed is False
    assert evaluate_admission(_snapshot(used_pct=50.0, size_gib=15), cfg).allowed is False
    assert evaluate_admission(_snapshot(used_pct=20.0, alive_workers=0), cfg).allowed is False
