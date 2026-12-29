"""Tests for label-scoped orphan reaper and GFS Point retention."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from rehearseops.config import RetentionPolicy
from rehearseops.db import StateStore
from rehearseops.fake import FakeVirtaxAdapter
from rehearseops.models import (
    DiskInfo,
    MachineInfo,
    NetworkInfo,
    PointDiskInfo,
    PointInfo,
    RunKind,
)
from rehearseops.reaper import ephemeral_labels, reap_orphans
from rehearseops.retention import apply_retention, plan_retention


async def test_reaper_cleans_only_stale_ephemeral_and_never_prod(tmp_path: Path) -> None:
    adapter = FakeVirtaxAdapter()
    adapter.seed_prod_machine(machine_id="mch_prod")

    dead_labels = ephemeral_labels("rehearseops", run_id="dead-run", target="demo")
    active_labels = ephemeral_labels("rehearseops", run_id="active-run", target="demo")

    adapter.machines["mch_dead"] = MachineInfo(
        "mch_dead", "dead", "running", 1, 1024, (), dead_labels
    )
    adapter.disks["dsk_dead"] = DiskInfo("dsk_dead", "dead-d", 1024, True, None, dead_labels)
    adapter.networks["net_dead"] = NetworkInfo("net_dead", "dead-n", dead_labels)

    adapter.machines["mch_active"] = MachineInfo(
        "mch_active", "act", "running", 1, 1024, (), active_labels
    )

    with StateStore(tmp_path / "state.db") as store:
        store.create_run("dead-run", RunKind.VERIFY, "demo")
        store.record_resource("dead-run", "machine", "mch_dead", ephemeral=True)
        store.create_run("active-run", RunKind.VERIFY, "demo")
        assert store.acquire_lock("demo", "active-run") is True

        dry = await reap_orphans(adapter, store, dry_run=True)
        assert dry.candidate_count == 3
        assert dry.removed_count == 0
        assert "mch_dead" in adapter.machines

        real = await reap_orphans(adapter, store, dry_run=False)
        assert real.removed_count == 3
        assert "mch_dead" not in adapter.machines
        assert "dsk_dead" not in adapter.disks
        assert "net_dead" not in adapter.networks
        # Prod and active clone untouched!
        assert "mch_prod" in adapter.machines
        assert "mch_active" in adapter.machines
        dead_row = store.get_run("dead-run")
        assert dead_row is not None and dead_row["verdict"] == "aborted"


async def test_gfs_retention_protects_tags_and_latest_pass() -> None:
    now = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
    points: list[PointInfo] = []
    for days_ago in range(0, 40, 2):
        pid = f"pnt_{days_ago:02d}"
        tags = ("pre-release",) if days_ago == 30 else ()
        points.append(
            PointInfo(
                id=pid,
                of_machine_id="mch_prod",
                name=pid,
                ready=True,
                failed=None,
                made=now - timedelta(days=days_ago),
                disks=(PointDiskInfo("boot", f"dsk_{pid}"),),
                nets=(),
                cpus=1,
                memory_bytes=1024,
                labels={"rehearseops.managed": "true", "rehearseops.target": "demo"},
                tags=tags,
            )
        )
    policy = RetentionPolicy(keep_last=2, keep_daily=2, keep_weekly=2, protect_tags=["pre-release"])
    decisions = plan_retention(points, policy, latest_passing_point_id="pnt_38")
    dec_map = {d.point_id: d for d in decisions}
    assert dec_map["pnt_30"].action == "keep"
    assert dec_map["pnt_30"].reason == "protected-tag"
    assert dec_map["pnt_38"].action == "keep"
    assert dec_map["pnt_38"].reason == "latest-verified-pass"
    assert any(d.action == "remove" for d in decisions)

    adapter = FakeVirtaxAdapter()
    for p in points:
        adapter.points[p.id] = p
    await apply_retention(
        adapter,
        target_name="demo",
        machine_id="mch_prod",
        policy=policy,
        latest_passing_point_id="pnt_38",
    )
    assert "pnt_30" in adapter.points
    assert "pnt_38" in adapter.points
    assert len(adapter.points) < len(points)
