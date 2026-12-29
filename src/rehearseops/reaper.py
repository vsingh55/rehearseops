"""Label-scoped crash-safe orphan reaper.

Hard safety invariant: ONLY resources carrying `<prefix>.ephemeral=true` AND
`<prefix>.managed=true` may ever be removed by the reaper. Production machines,
disks, networks, and non-ephemeral Points are never touched.
"""

from __future__ import annotations

from dataclasses import dataclass

from rehearseops.db import StateStore
from rehearseops.models import RunState, Verdict
from rehearseops.virtax_adapter import ClusterAdapter


@dataclass(frozen=True)
class ReapItem:
    kind: str  # machine | disk | network
    resource_id: str
    run_id: str | None
    action: str  # removed | would_remove | skipped_active | skipped_unmanaged


@dataclass(frozen=True)
class ReapReport:
    dry_run: bool
    items: list[ReapItem]

    @property
    def removed_count(self) -> int:
        return sum(1 for i in self.items if i.action == "removed")

    @property
    def candidate_count(self) -> int:
        return sum(1 for i in self.items if i.action in ("removed", "would_remove"))


def ephemeral_labels(
    prefix: str,
    *,
    run_id: str,
    target: str,
) -> dict[str, str]:
    return {
        f"{prefix}.managed": "true",
        f"{prefix}.ephemeral": "true",
        f"{prefix}.run": run_id,
        f"{prefix}.target": target,
    }


def _is_strictly_ephemeral(labels: dict[str, str], prefix: str) -> bool:
    return labels.get(f"{prefix}.managed") == "true" and labels.get(f"{prefix}.ephemeral") == "true"


async def reap_orphans(
    adapter: ClusterAdapter,
    store: StateStore,
    *,
    label_prefix: str = "rehearseops",
    dry_run: bool = False,
    stale_after_s: float = 300.0,
) -> ReapReport:
    """Clean ephemeral clone machines, disks, and networks left behind by dead runs.

    Dependency removal order: machine -> disks -> networks.
    """
    active_runs = store.active_run_ids(stale_after_s=stale_after_s)
    query = {
        f"{label_prefix}.managed": "true",
        f"{label_prefix}.ephemeral": "true",
    }
    items: list[ReapItem] = []
    affected_runs: set[str] = set()

    # 1. Machines first
    for machine in await adapter.list_machines(labels=query):
        if not _is_strictly_ephemeral(machine.labels, label_prefix):
            items.append(ReapItem("machine", machine.id, None, "skipped_unmanaged"))
            continue
        run_id = machine.labels.get(f"{label_prefix}.run")
        if run_id and run_id in active_runs:
            items.append(ReapItem("machine", machine.id, run_id, "skipped_active"))
            continue
        if dry_run:
            items.append(ReapItem("machine", machine.id, run_id, "would_remove"))
        else:
            await adapter.stop_and_remove_machine(machine.id, remove_disks=False)
            if run_id:
                store.mark_resource_cleaned(run_id, "machine", machine.id)
                affected_runs.add(run_id)
            items.append(ReapItem("machine", machine.id, run_id, "removed"))

    # 2. Ephemeral disks
    for disk in await adapter.list_disks(labels=query):
        if not _is_strictly_ephemeral(disk.labels, label_prefix):
            items.append(ReapItem("disk", disk.id, None, "skipped_unmanaged"))
            continue
        run_id = disk.labels.get(f"{label_prefix}.run")
        if run_id and run_id in active_runs:
            items.append(ReapItem("disk", disk.id, run_id, "skipped_active"))
            continue
        if dry_run:
            items.append(ReapItem("disk", disk.id, run_id, "would_remove"))
        else:
            await adapter.remove_disk(disk.id)
            if run_id:
                store.mark_resource_cleaned(run_id, "disk", disk.id)
                affected_runs.add(run_id)
            items.append(ReapItem("disk", disk.id, run_id, "removed"))

    # 3. Ephemeral isolated networks
    for net in await adapter.list_networks(labels=query):
        if not _is_strictly_ephemeral(net.labels, label_prefix):
            items.append(ReapItem("network", net.id, None, "skipped_unmanaged"))
            continue
        run_id = net.labels.get(f"{label_prefix}.run")
        if run_id and run_id in active_runs:
            items.append(ReapItem("network", net.id, run_id, "skipped_active"))
            continue
        if dry_run:
            items.append(ReapItem("network", net.id, run_id, "would_remove"))
        else:
            await adapter.remove_network(net.id)
            if run_id:
                store.mark_resource_cleaned(run_id, "network", net.id)
                affected_runs.add(run_id)
            items.append(ReapItem("network", net.id, run_id, "removed"))

    # Mark affected unfinished DB runs as aborted
    if not dry_run:
        for run_id in affected_runs:
            row = store.get_run(run_id)
            if row is not None and row["verdict"] is None:
                store.finalize_run(
                    run_id,
                    RunState.ABORTED,
                    Verdict.ABORTED,
                    cleanup_verified=True,
                    error="Orphaned ephemeral resources reaped after unclean exit.",
                )

    return ReapReport(dry_run=dry_run, items=items)
