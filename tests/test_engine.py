"""End-to-end engine & CLI tests against FakeVirtaxAdapter."""

from __future__ import annotations

import hashlib
from pathlib import Path

from typer.testing import CliRunner

from rehearseops.cli import app
from rehearseops.config import (
    CanaryPolicy,
    ClusterConfig,
    FsSha256Probe,
    HttpProbe,
    PortListeningProbe,
    PostgresQueryProbe,
    RehearseOpsConfig,
    SigningConfig,
    TargetConfig,
)
from rehearseops.db import StateStore
from rehearseops.engine import execute_drill
from rehearseops.fake import FakeFaults, FakeVirtaxAdapter
from rehearseops.models import NetInfo, PointDiskInfo, RunKind, Verdict
from rehearseops.proofs import generate_keypair, verify_proof_bundle

runner = CliRunner()


def _make_cfg(tmp_path: Path, *, max_pool_pct: float = 85.0) -> RehearseOpsConfig:
    priv = tmp_path / "keys" / "sign.key"
    pub = tmp_path / "keys" / "sign.pub"
    if not priv.exists():
        generate_keypair(priv, pub)
    marker_sha = hashlib.sha256(b"rehearseops-ok\n").hexdigest()
    return RehearseOpsConfig(
        db_path=tmp_path / "state.db",
        cluster=ClusterConfig(pool_max_used_pct=max_pool_pct, pool_min_free_bytes=1024),
        signing=SigningConfig(
            key_path=priv,
            public_key_path=pub,
            proofs_dir=tmp_path / "proofs",
        ),
        targets=[
            TargetConfig(
                name="demo-pg",
                machine="demo-app",
                kind="postgres",
                probes=[
                    HttpProbe(name="api-health", url="http://127.0.0.1:8000/health"),
                    PostgresQueryProbe(
                        name="pg-items", sql="SELECT count(*) FROM items;", min_int_value=10000
                    ),
                    FsSha256Probe(
                        name="marker-hash",
                        path="/etc/rehearseops-marker",
                        expected_sha256=marker_sha,
                    ),
                    PortListeningProbe(name="pg-port", port=5432),
                ],
                canary=CanaryPolicy(
                    watch_paths=["/app"],
                    watch_ports=True,
                    sql_schema_check="SELECT version FROM schema_version;",
                    http_regression_max_pct=50.0,
                ),
            )
        ],
    )


async def test_verify_multi_nic_multi_disk_and_proof_valid(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    adapter = FakeVirtaxAdapter()
    adapter.seed_prod_machine(
        nics=(
            NetInfo(name="eth0", network_id="net_prod", address="10.64.0.5", egress=True),
            NetInfo(name="eth1", network_id="net_mgmt", address="10.64.1.5", egress=True),
        ),
        extra_disks=(PointDiskInfo(name="pgdata", disk_id="dsk_data_pg"),),
    )

    with StateStore(cfg.db_path) as store:
        outcome = await execute_drill(adapter, store, cfg, cfg.targets[0], kind=RunKind.VERIFY)

    assert outcome.verdict == Verdict.PASS
    assert outcome.cleanup_verified is True
    assert outcome.proof is not None
    assert adapter.created_ephemeral_count == adapter.removed_ephemeral_count
    # 2 disks copied (boot + pgdata) + 1 isolated net + 1 clone = 4 ephemeral resources
    assert adapter.created_ephemeral_count == 4
    # Offline verify passes
    verified = verify_proof_bundle(outcome.proof.bundle_dir, cfg.signing.public_key_path)
    assert verified.valid is True


async def test_airgap_breach_aborts_before_probes_and_cleans_up(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    adapter = FakeVirtaxAdapter(faults=FakeFaults(airgap_breach=True))
    adapter.seed_prod_machine()

    with StateStore(cfg.db_path) as store:
        outcome = await execute_drill(
            adapter,
            store,
            cfg,
            cfg.targets[0],
            kind=RunKind.CANARY,
            canary_command=["echo", "boom"],
        )

    assert outcome.verdict == Verdict.FAIL
    assert outcome.error is not None and "AIRGAP_BREACH" in outcome.error
    assert outcome.baseline_probes == []
    assert outcome.cleanup_verified is True
    assert adapter.created_ephemeral_count == adapter.removed_ephemeral_count
    assert not any("echo boom" in " ".join(c) for _, c in adapter.exec_calls)


async def test_pool_exhausted_refuses_admission_cleanly(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path, max_pool_pct=85.0)
    adapter = FakeVirtaxAdapter(faults=FakeFaults(pool_used_pct=90.0))
    adapter.seed_prod_machine()

    with StateStore(cfg.db_path) as store:
        outcome = await execute_drill(adapter, store, cfg, cfg.targets[0], kind=RunKind.VERIFY)

    assert outcome.verdict == Verdict.ERROR
    assert outcome.error is not None and "Pool volume" in outcome.error
    assert adapter.created_ephemeral_count == 0


async def test_mid_drill_crash_still_cleans_up_ephemeral_resources(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    adapter = FakeVirtaxAdapter(faults=FakeFaults(raise_on_probe="psql"))
    adapter.seed_prod_machine()

    with StateStore(cfg.db_path) as store:
        outcome = await execute_drill(adapter, store, cfg, cfg.targets[0], kind=RunKind.VERIFY)
        assert store.uncleaned_resources(outcome.run_id) == []

    assert outcome.verdict == Verdict.ERROR
    assert outcome.cleanup_verified is True
    assert adapter.created_ephemeral_count == adapter.removed_ephemeral_count


async def test_canary_bad_vs_good_migration_diff(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    adapter = FakeVirtaxAdapter()
    adapter.seed_prod_machine()

    with StateStore(cfg.db_path) as store:
        bad = await execute_drill(
            adapter,
            store,
            cfg,
            cfg.targets[0],
            kind=RunKind.CANARY,
            canary_command=["sh", "-c", "psql -f migrate_v2_bad.sql"],
        )
        good = await execute_drill(
            adapter,
            store,
            cfg,
            cfg.targets[0],
            kind=RunKind.CANARY,
            canary_command=["sh", "-c", "psql -f migrate_v2_good.sql"],
        )

    assert bad.verdict == Verdict.FAIL
    assert bad.diff is not None
    assert "api-health" in bad.diff.probe_regressions
    assert bad.diff.ports_added == [9999]
    assert bad.diff.sql_changes["changed"] is True
    assert bad.diff.http_latency_delta_pct is not None and bad.diff.http_latency_delta_pct > 50.0

    assert good.verdict == Verdict.PASS
    assert good.diff is not None
    assert "/app/v2.marker" in good.diff.fs_added
    assert good.diff.probe_regressions == []
    assert adapter.created_ephemeral_count == adapter.removed_ephemeral_count


def test_cli_keygen_and_config_validate(tmp_path: Path) -> None:
    priv = tmp_path / "k.key"
    pub = tmp_path / "k.pub"
    res = runner.invoke(app, ["keygen", "--private-key", str(priv), "--public-key", str(pub)])
    assert res.exit_code == 0
    assert priv.exists() and pub.exists()

    cfg_path = tmp_path / "rehearseops.yaml"
    cfg_path.write_text("targets:\n  - name: app\n    machine: mch_1\n", encoding="utf-8")
    res_cfg = runner.invoke(app, ["config-validate", "--config", str(cfg_path)])
    assert res_cfg.exit_code == 0
    assert "Valid" in res_cfg.stdout
