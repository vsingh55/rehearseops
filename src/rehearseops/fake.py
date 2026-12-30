"""Deterministic in-memory fake ClusterAdapter for offline testing & chaos drills."""

from __future__ import annotations

import itertools
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

from rehearseops.models import (
    ClusterSnapshot,
    DiskInfo,
    ExecResult,
    FsEntryInfo,
    MachineInfo,
    NetInfo,
    NetworkInfo,
    PointDiskInfo,
    PointInfo,
    PoolVolumeInfo,
)


@dataclass
class FakeFaults:
    airgap_breach: bool = False
    secret_leak: bool = False
    pool_used_pct: float = 25.0
    pool_size_bytes: int = 64 * 1024 * 1024 * 1024
    alive_workers: int = 1
    fail_on_exec_contains: str | None = None
    raise_on_probe: str | None = None


@dataclass
class _FakeCloneState:
    files: dict[str, bytes] = field(default_factory=dict)
    ports: list[int] = field(default_factory=lambda: [5432, 8000])
    schema_version: str = "v1"
    row_count: int = 10000
    http_status: int = 200
    http_latency_ms: float = 12.0


class FakeVirtaxAdapter:
    """In-memory Virtax simulator faithful enough to test all safety invariants."""

    def __init__(self, *, faults: FakeFaults | None = None) -> None:
        self.faults = faults or FakeFaults()
        self._seq = itertools.count(1)
        self.machines: dict[str, MachineInfo] = {}
        self.points: dict[str, PointInfo] = {}
        self.disks: dict[str, DiskInfo] = {}
        self.networks: dict[str, NetworkInfo] = {}
        self._clone_state: dict[str, _FakeCloneState] = {}
        self.base_files: dict[str, bytes] = {
            "/etc/rehearseops-marker": b"rehearseops-ok\n",
            "/app/app.py": b"print('v1')\n",
            "/app/schema.sql": b"CREATE TABLE items(id INT);\n",
        }
        self.exec_calls: list[tuple[str, list[str]]] = []
        self.created_ephemeral_count = 0
        self.removed_ephemeral_count = 0
        self._pool_delta_per_copy = 4 * 1024 * 1024  # 4 MiB simulated CoW delta

    def seed_prod_machine(
        self,
        *,
        machine_id: str = "mch_prod0001",
        name: str = "demo-app",
        nics: tuple[NetInfo, ...] | None = None,
        extra_disks: tuple[PointDiskInfo, ...] = (),
    ) -> MachineInfo:
        nets = nics or (
            NetInfo(name="eth0", network_id="net_prod", address="10.64.0.5", egress=True),
        )
        machine = MachineInfo(
            id=machine_id,
            name=name,
            phase="running",
            cpus=2,
            memory_bytes=2 * 1024 * 1024 * 1024,
            nets=nets,
            labels={"role": "prod"},
        )
        self.machines[machine_id] = machine
        self.disks[f"dsk_boot_{machine_id}"] = DiskInfo(
            id=f"dsk_boot_{machine_id}",
            name=f"{name}-boot",
            size_bytes=10 * 1024 * 1024 * 1024,
            ready=True,
            failed=None,
            labels={"role": "prod"},
        )
        for disk in extra_disks:
            self.disks[disk.disk_id] = DiskInfo(
                id=disk.disk_id,
                name=disk.name,
                size_bytes=20 * 1024 * 1024 * 1024,
                ready=True,
                failed=None,
                labels={"role": "prod"},
            )
        self._clone_state[machine_id] = _FakeCloneState(files=dict(self.base_files))
        return machine

    def _next(self, prefix: str) -> str:
        return f"{prefix}_{next(self._seq):06d}"

    def _matches_labels(
        self, item_labels: Mapping[str, str], query: Mapping[str, str] | None
    ) -> bool:
        if not query:
            return True
        return all(item_labels.get(k) == v for k, v in query.items())

    async def cluster_snapshot(self) -> ClusterSnapshot:
        used = int(self.faults.pool_size_bytes * (self.faults.pool_used_pct / 100.0))
        used += len(self._clone_state) * self._pool_delta_per_copy
        used = min(used, self.faults.pool_size_bytes)
        vol = PoolVolumeInfo(
            name="local",
            size_bytes=self.faults.pool_size_bytes,
            used_bytes=used,
            handed_bytes=used,
        )
        return ClusterSnapshot(
            build="fake-0.1.26",
            rules=8,
            alive_workers=self.faults.alive_workers,
            total_workers=max(1, self.faults.alive_workers),
            memory_total_bytes=16 * 1024 * 1024 * 1024,
            memory_used_bytes=4 * 1024 * 1024 * 1024,
            pool_total_bytes=self.faults.pool_size_bytes,
            pool_used_bytes=used,
            volumes=(vol,),
        )

    async def get_machine(self, machine_ref: str) -> MachineInfo:
        if machine_ref in self.machines:
            return self.machines[machine_ref]
        for machine in self.machines.values():
            if machine.name == machine_ref:
                return machine
        raise KeyError(f"Unknown machine: {machine_ref}")

    async def list_machines(self, *, labels: Mapping[str, str] | None = None) -> list[MachineInfo]:
        return [m for m in self.machines.values() if self._matches_labels(m.labels, labels)]

    async def capture_point(
        self,
        machine_id: str,
        *,
        name: str,
        labels: Mapping[str, str],
        tags: Sequence[str] = (),
        wait: bool = True,
    ) -> PointInfo:
        machine = await self.get_machine(machine_id)
        point_id = self._next("pnt")
        disks = [PointDiskInfo(name="boot", disk_id=f"dsk_snap_{point_id}_boot")]
        # Include any extra prod disks attached for this machine
        for did, dinfo in list(self.disks.items()):
            if did.startswith("dsk_data_"):
                disks.append(PointDiskInfo(name=dinfo.name or did, disk_id=did))
        pt = PointInfo(
            id=point_id,
            of_machine_id=machine.id,
            name=name,
            ready=wait,
            failed=None,
            made=datetime.now(UTC),
            disks=tuple(disks),
            nets=machine.nets,
            cpus=machine.cpus,
            memory_bytes=machine.memory_bytes,
            labels=dict(labels),
            tags=tuple(tags),
        )
        self.points[point_id] = pt
        return pt

    async def get_point(self, point_ref: str) -> PointInfo:
        if point_ref in self.points:
            return self.points[point_ref]
        for pt in self.points.values():
            if pt.name == point_ref:
                return pt
        raise KeyError(f"Unknown point: {point_ref}")

    async def list_points(
        self,
        *,
        of: str | None = None,
        labels: Mapping[str, str] | None = None,
    ) -> list[PointInfo]:
        return [
            p
            for p in self.points.values()
            if (of is None or p.of_machine_id == of) and self._matches_labels(p.labels, labels)
        ]

    async def remove_point(self, point_id: str) -> None:
        self.points.pop(point_id, None)

    async def copy_disk(
        self,
        disk_id: str,
        *,
        name: str,
        labels: Mapping[str, str],
        wait: bool = True,
    ) -> DiskInfo:
        new_id = self._next("dsk")
        info = DiskInfo(
            id=new_id,
            name=name,
            size_bytes=10 * 1024 * 1024 * 1024,
            ready=wait,
            failed=None,
            labels=dict(labels),
        )
        self.disks[new_id] = info
        if labels.get("rehearseops.ephemeral") == "true":
            self.created_ephemeral_count += 1
        return info

    async def list_disks(self, *, labels: Mapping[str, str] | None = None) -> list[DiskInfo]:
        return [d for d in self.disks.values() if self._matches_labels(d.labels, labels)]

    async def remove_disk(self, disk_id: str) -> None:
        removed = self.disks.pop(disk_id, None)
        if removed and removed.labels.get("rehearseops.ephemeral") == "true":
            self.removed_ephemeral_count += 1

    async def create_network(
        self,
        *,
        name: str,
        labels: Mapping[str, str],
    ) -> NetworkInfo:
        net_id = self._next("net")
        info = NetworkInfo(id=net_id, name=name, labels=dict(labels))
        self.networks[net_id] = info
        if labels.get("rehearseops.ephemeral") == "true":
            self.created_ephemeral_count += 1
        return info

    async def list_networks(self, *, labels: Mapping[str, str] | None = None) -> list[NetworkInfo]:
        return [n for n in self.networks.values() if self._matches_labels(n.labels, labels)]

    async def remove_network(self, network_id: str) -> None:
        removed = self.networks.pop(network_id, None)
        if removed and removed.labels.get("rehearseops.ephemeral") == "true":
            self.removed_ephemeral_count += 1

    async def create_boot_disk_from_oci(
        self,
        image: str,
        *,
        name: str,
        labels: Mapping[str, str],
    ) -> DiskInfo:
        new_id = self._next("dsk")
        info = DiskInfo(
            id=new_id,
            name=name,
            size_bytes=10 * 1024 * 1024 * 1024,
            ready=True,
            failed=None,
            labels=dict(labels),
        )
        self.disks[new_id] = info
        if labels.get("rehearseops.ephemeral") == "true":
            self.created_ephemeral_count += 1
        return info

    async def create_machine_from_disk(
        self,
        boot_disk_id: str,
        *,
        cpus: int,
        memory_bytes: int,
        command: Sequence[str],
        isolated_network_id: str,
        name: str,
        labels: Mapping[str, str],
    ) -> MachineInfo:
        mch_id = self._next("mch")
        nets = (
            NetInfo(name="eth0", network_id=isolated_network_id, address="10.99.0.9", egress=False),
        )
        info = MachineInfo(
            id=mch_id,
            name=name,
            phase="running",
            cpus=cpus,
            memory_bytes=memory_bytes,
            nets=nets,
            labels=dict(labels),
        )
        self.machines[mch_id] = info
        self._clone_state[mch_id] = _FakeCloneState(files=dict(self.base_files))
        if labels.get("rehearseops.ephemeral") == "true":
            self.created_ephemeral_count += 1
        return info

    async def create_machine_from_point(
        self,
        point: PointInfo,
        *,
        boot_disk_id: str,
        data_disks: Mapping[str, str],
        isolated_network_id: str,
        name: str,
        labels: Mapping[str, str],
    ) -> MachineInfo:
        mch_id = self._next("mch")
        nic_names = [n.name for n in point.nets] or ["eth0"]
        nets = tuple(
            NetInfo(name=nic, network_id=isolated_network_id, address="10.99.0.2", egress=False)
            for nic in nic_names
        )
        info = MachineInfo(
            id=mch_id,
            name=name,
            phase="running",
            cpus=point.cpus,
            memory_bytes=point.memory_bytes,
            nets=nets,
            labels=dict(labels),
        )
        self.machines[mch_id] = info
        self._clone_state[mch_id] = _FakeCloneState(files=dict(self.base_files))
        if labels.get("rehearseops.ephemeral") == "true":
            self.created_ephemeral_count += 1
        return info

    async def stop_and_remove_machine(
        self,
        machine_id: str,
        *,
        remove_disks: bool = False,
    ) -> None:
        removed = self.machines.pop(machine_id, None)
        self._clone_state.pop(machine_id, None)
        if removed and removed.labels.get("rehearseops.ephemeral") == "true":
            self.removed_ephemeral_count += 1
        if remove_disks:
            for did, dinfo in list(self.disks.items()):
                if dinfo.labels.get("rehearseops.ephemeral") == "true":
                    await self.remove_disk(did)

    async def exec_command(
        self,
        machine_id: str,
        command: Sequence[str],
        *,
        timeout_s: float = 30.0,
    ) -> ExecResult:
        cmd_list = list(command)
        self.exec_calls.append((machine_id, cmd_list))
        joined = " ".join(cmd_list)
        state = self._clone_state[machine_id]

        if self.faults.raise_on_probe and self.faults.raise_on_probe in joined:
            raise TimeoutError(f"Simulated crash/timeout on: {joined}")

        # Simulated air-gap verifier checks
        if "AIRGAP_CHECK:" in joined:
            if "loopback" in joined:
                return ExecResult(0, "REACHABLE\n", "", 1.2)
            if self.faults.airgap_breach:
                return ExecResult(0, "REACHABLE\n", "", 2.5)
            return ExecResult(1, "BLOCKED\n", "Network is unreachable\n", 1.8)

        # Simulated fork-safe HostService lease isolation check
        if "SECRET_ISOLATION_PROBE:" in joined:
            if self.faults.secret_leak:
                return ExecResult(
                    0,
                    '200|{"allowed":true,"scope":"prod","token":"rxlease_leaked"}\n',
                    "",
                    2.1,
                )
            return ExecResult(
                0,
                '403|{"allowed":false,"error":"EPHEMERAL_CLONE_DENIED"}\n',
                "",
                1.9,
            )

        # Simulated listening ports probe (/proc/net/tcp)
        if "PORTS_HEX" in joined:
            lines = [f"{p:04X}" for p in state.ports]
            return ExecResult(0, "\n".join(lines) + "\n", "", 0.8)

        # Simulated HTTP probe marker
        if "HTTP_PROBE:" in joined:
            return ExecResult(
                0,
                f"{state.http_status}|{state.http_latency_ms:.2f}|ok\n",
                "",
                state.http_latency_ms,
            )

        # Simulated canary good/bad migration commands
        if "migrate_v2_bad.sql" in joined:
            state.schema_version = "v2-broken"
            state.http_status = 500
            state.http_latency_ms = 95.0
            state.files["/app/schema.sql"] = b"DROP TABLE items;\n"
            state.ports.append(9999)
            return ExecResult(0, "applied migrate_v2_bad.sql\n", "", 5.0)

        if "migrate_v2_good.sql" in joined:
            state.schema_version = "v2"
            state.http_latency_ms = 12.5
            state.files["/app/schema.sql"] = b"CREATE TABLE items(id INT, tag TEXT);\n"
            state.files["/app/v2.marker"] = b"ok\n"
            return ExecResult(0, "applied migrate_v2_good.sql\n", "", 4.0)

        if self.faults.fail_on_exec_contains and self.faults.fail_on_exec_contains in joined:
            return ExecResult(1, "", "simulated failure\n", 3.0)

        # Simulated Postgres query probe
        if "psql" in joined:
            if "schema_version" in joined:
                return ExecResult(0, f"{state.schema_version}\n", "", 2.0)
            return ExecResult(0, f"{state.row_count}\n", "", 2.0)

        return ExecResult(0, "ok\n", "", 1.0)

    async def fs_read(self, machine_id: str, path: str, *, max_bytes: int = 1024 * 1024) -> bytes:
        state = self._clone_state[machine_id]
        if path not in state.files:
            raise FileNotFoundError(path)
        return state.files[path][:max_bytes]

    async def fs_write(
        self,
        machine_id: str,
        path: str,
        data: bytes,
        *,
        mode: int = 0o644,
    ) -> None:
        self._clone_state[machine_id].files[path] = bytes(data)

    async def fs_mkdir(self, machine_id: str, path: str, *, mode: int = 0o755) -> None:
        return None

    async def fs_list(self, machine_id: str, path: str) -> list[FsEntryInfo]:
        state = self._clone_state[machine_id]
        prefix = path.rstrip("/") + "/"
        entries: list[FsEntryInfo] = []
        for fpath, content in sorted(state.files.items()):
            if fpath.startswith(prefix):
                entries.append(
                    FsEntryInfo(
                        path=fpath,
                        name=fpath.rsplit("/", 1)[-1],
                        entry_type="file",
                        size=len(content),
                        mode=0o644,
                    )
                )
        return entries

    async def close(self) -> None:
        return None
