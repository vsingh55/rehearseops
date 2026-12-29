"""Baseline vs post-change snapshot diff engine for upgrade canary drills."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from rehearseops.config import CanaryPolicy
from rehearseops.models import DiffReport, ProbeResult
from rehearseops.virtax_adapter import ClusterAdapter


@dataclass(frozen=True)
class StateSnapshot:
    file_hashes: dict[str, str] = field(default_factory=dict)
    listening_ports: list[int] = field(default_factory=list)
    sql_schema: str | None = None


async def _collect_file_hashes(
    adapter: ClusterAdapter,
    machine_id: str,
    watch_paths: list[str],
) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for watch_path in watch_paths:
        try:
            entries = await adapter.fs_list(machine_id, watch_path)
            if not entries:
                # Could be a single file path rather than a directory
                data = await adapter.fs_read(machine_id, watch_path, max_bytes=4 * 1024 * 1024)
                hashes[watch_path] = hashlib.sha256(data).hexdigest()
                continue
            for entry in entries:
                if entry.entry_type == "file" and entry.size <= 4 * 1024 * 1024:
                    data = await adapter.fs_read(machine_id, entry.path, max_bytes=4 * 1024 * 1024)
                    hashes[entry.path] = hashlib.sha256(data).hexdigest()
        except Exception:
            try:
                data = await adapter.fs_read(machine_id, watch_path, max_bytes=4 * 1024 * 1024)
                hashes[watch_path] = hashlib.sha256(data).hexdigest()
            except Exception:
                continue
    return hashes


async def _collect_listening_ports(adapter: ClusterAdapter, machine_id: str) -> list[int]:
    script = (
        "# PORTS_HEX\n"
        'awk \'$4=="0A" {split($2,a,":"); print a[2]}\' /proc/net/tcp /proc/net/tcp6 '
        "2>/dev/null | sort -u"
    )
    res = await adapter.exec_command(machine_id, ["sh", "-c", script], timeout_s=10.0)
    ports: set[int] = set()
    for line in res.stdout.splitlines():
        token = line.strip()
        if not token:
            continue
        try:
            ports.add(int(token, 16))
        except ValueError:
            continue
    return sorted(ports)


async def collect_snapshot(
    adapter: ClusterAdapter,
    machine_id: str,
    policy: CanaryPolicy,
) -> StateSnapshot:
    """Capture a lightweight state snapshot for before/after upgrade comparison."""
    file_hashes = (
        await _collect_file_hashes(adapter, machine_id, policy.watch_paths)
        if policy.watch_paths
        else {}
    )
    ports = await _collect_listening_ports(adapter, machine_id) if policy.watch_ports else []
    sql_schema: str | None = None
    if policy.sql_schema_check:
        cmd = ["psql", "-t", "-A", "-v", "ON_ERROR_STOP=1"]
        if policy.sql_dsn:
            cmd.append(policy.sql_dsn)
        else:
            if policy.sql_user:
                cmd.extend(["-U", policy.sql_user])
            if policy.sql_database:
                cmd.extend(["-d", policy.sql_database])
        cmd.extend(["-c", policy.sql_schema_check])
        res = await adapter.exec_command(machine_id, cmd, timeout_s=20.0)
        sql_schema = (
            res.stdout.strip() if res.exit_code == 0 else f"ERROR:{res.stderr.strip()[:120]}"
        )

    return StateSnapshot(
        file_hashes=file_hashes,
        listening_ports=ports,
        sql_schema=sql_schema,
    )


def compute_diff(
    before: StateSnapshot,
    after: StateSnapshot,
    baseline_probes: list[ProbeResult],
    post_probes: list[ProbeResult],
    *,
    latency_probe_name: str | None = None,
) -> DiffReport:
    """Compute structured differences between baseline and post-change snapshots."""
    before_keys = set(before.file_hashes)
    after_keys = set(after.file_hashes)
    fs_added = sorted(after_keys - before_keys)
    fs_removed = sorted(before_keys - after_keys)
    fs_modified = [
        {"path": path, "before": before.file_hashes[path], "after": after.file_hashes[path]}
        for path in sorted(before_keys & after_keys)
        if before.file_hashes[path] != after.file_hashes[path]
    ]

    before_ports = set(before.listening_ports)
    after_ports = set(after.listening_ports)
    ports_added = sorted(after_ports - before_ports)
    ports_removed = sorted(before_ports - after_ports)

    sql_changes: dict[str, Any] = {}
    if before.sql_schema != after.sql_schema:
        sql_changes = {
            "before": before.sql_schema,
            "after": after.sql_schema,
            "changed": True,
        }
    elif before.sql_schema is not None:
        sql_changes = {"changed": False, "value": before.sql_schema}

    # Probe regressions: passed in baseline, failed in post-change
    base_map = {p.name: p for p in baseline_probes}
    post_map = {p.name: p for p in post_probes}
    regressions = [
        name
        for name, post in sorted(post_map.items())
        if base_map.get(name) is not None and base_map[name].passed and not post.passed
    ]

    latency_delta_pct: float | None = None
    target_probe = latency_probe_name
    if target_probe is None:
        http_candidates = [p.name for p in baseline_probes if p.kind == "http"]
        if http_candidates:
            target_probe = http_candidates[0]
    if target_probe and target_probe in base_map and target_probe in post_map:
        base_ms = base_map[target_probe].duration_ms
        post_ms = post_map[target_probe].duration_ms
        if base_ms > 0:
            latency_delta_pct = round(((post_ms - base_ms) / base_ms) * 100.0, 2)

    return DiffReport(
        fs_added=fs_added,
        fs_removed=fs_removed,
        fs_modified=fs_modified,
        ports_added=ports_added,
        ports_removed=ports_removed,
        sql_changes=sql_changes,
        http_latency_delta_pct=latency_delta_pct,
        probe_regressions=regressions,
    )
