"""Async adapter boundary over the Virtax 0.1.x Python SDK."""

from __future__ import annotations

import os
import re
import time
from collections.abc import Mapping, Sequence
from datetime import timedelta
from typing import Any, Protocol

import virtax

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

MAX_OUTPUT_BYTES = 256 * 1024


class ClusterAdapter(Protocol):
    """Backend-agnostic cluster interface (Virtax today; Proxmox/K8s adapter seam later)."""

    async def cluster_snapshot(self) -> ClusterSnapshot: ...

    async def get_machine(self, machine_ref: str) -> MachineInfo: ...

    async def list_machines(
        self, *, labels: Mapping[str, str] | None = None
    ) -> list[MachineInfo]: ...

    async def capture_point(
        self,
        machine_id: str,
        *,
        name: str,
        labels: Mapping[str, str],
        tags: Sequence[str] = (),
        wait: bool = True,
    ) -> PointInfo: ...

    async def get_point(self, point_ref: str) -> PointInfo: ...

    async def list_points(
        self,
        *,
        of: str | None = None,
        labels: Mapping[str, str] | None = None,
    ) -> list[PointInfo]: ...

    async def remove_point(self, point_id: str) -> None: ...

    async def copy_disk(
        self,
        disk_id: str,
        *,
        name: str,
        labels: Mapping[str, str],
        wait: bool = True,
    ) -> DiskInfo: ...

    async def list_disks(self, *, labels: Mapping[str, str] | None = None) -> list[DiskInfo]: ...

    async def remove_disk(self, disk_id: str) -> None: ...

    async def create_network(
        self,
        *,
        name: str,
        labels: Mapping[str, str],
    ) -> NetworkInfo: ...

    async def list_networks(
        self, *, labels: Mapping[str, str] | None = None
    ) -> list[NetworkInfo]: ...

    async def remove_network(self, network_id: str) -> None: ...

    async def create_boot_disk_from_oci(
        self,
        image: str,
        *,
        name: str,
        labels: Mapping[str, str],
    ) -> DiskInfo: ...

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
    ) -> MachineInfo: ...

    async def create_machine_from_point(
        self,
        point: PointInfo,
        *,
        boot_disk_id: str,
        data_disks: Mapping[str, str],
        isolated_network_id: str,
        name: str,
        labels: Mapping[str, str],
    ) -> MachineInfo: ...

    async def stop_and_remove_machine(
        self,
        machine_id: str,
        *,
        remove_disks: bool = False,
    ) -> None: ...

    async def exec_command(
        self,
        machine_id: str,
        command: Sequence[str],
        *,
        timeout_s: float = 30.0,
    ) -> ExecResult: ...

    async def fs_read(
        self, machine_id: str, path: str, *, max_bytes: int = 1024 * 1024
    ) -> bytes: ...

    async def fs_write(
        self,
        machine_id: str,
        path: str,
        data: bytes,
        *,
        mode: int = 0o644,
    ) -> None: ...

    async def fs_mkdir(self, machine_id: str, path: str, *, mode: int = 0o755) -> None: ...

    async def fs_list(self, machine_id: str, path: str) -> list[FsEntryInfo]: ...

    async def close(self) -> None: ...


def _extract_nets(devices: Sequence[Any]) -> tuple[NetInfo, ...]:
    nets: list[NetInfo] = []
    for dev in devices:
        if isinstance(dev, virtax.NetDevice):
            egress_val: bool | list[dict[str, Any]] | None
            if isinstance(dev.egress, bool) or dev.egress is None:
                egress_val = dev.egress
            else:
                egress_val = [{"rule": repr(r)} for r in dev.egress]
            nets.append(
                NetInfo(
                    name=str(dev.name or "eth0"),
                    network_id=str(dev.network),
                    address=str(dev.address) if dev.address is not None else None,
                    egress=egress_val,
                )
            )
    return tuple(nets)


def _to_machine_info(placed: Any) -> MachineInfo:
    return MachineInfo(
        id=str(placed.id),
        name=str(placed.name) if placed.name is not None else None,
        phase=str(placed.phase),
        cpus=int(placed.shape.cpus),
        memory_bytes=int(placed.shape.memory),
        nets=_extract_nets(placed.shape.devices),
        labels=dict(placed.labels),
        tags=tuple(str(t) for t in placed.tags),
    )


def _to_point_info(point: Any) -> PointInfo:
    return PointInfo(
        id=str(point.id),
        of_machine_id=str(point.of),
        name=str(point.name) if point.name is not None else None,
        ready=bool(point.ready),
        failed=str(point.failed) if point.failed is not None else None,
        made=point.made,
        disks=tuple(PointDiskInfo(name=str(d.name), disk_id=str(d.disk)) for d in point.disks),
        nets=_extract_nets(point.shape.devices),
        cpus=int(point.shape.cpus),
        memory_bytes=int(point.shape.memory),
        labels=dict(point.labels),
        tags=tuple(str(t) for t in point.tags),
        pinned=point.pinned is not None,
    )


def _to_disk_info(disk: Any) -> DiskInfo:
    return DiskInfo(
        id=str(disk.id),
        name=str(disk.name) if disk.name is not None else None,
        size_bytes=int(disk.size),
        ready=bool(disk.ready),
        failed=str(disk.failed) if disk.failed is not None else None,
        labels=dict(disk.labels),
    )


def _sanitize_name(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", raw.lower()).strip("-")
    return (cleaned or "drill")[:60]


class VirtaxAdapter:
    """Real adapter backed by `virtax.AsyncClient`."""

    def __init__(
        self,
        *,
        api: str | None = None,
        api_key: str | None = None,
    ) -> None:
        if api_key is not None:
            os.environ["VIRTAX_API_KEY"] = api_key
        self._client = virtax.AsyncClient(api=api)

    async def cluster_snapshot(self) -> ClusterSnapshot:
        version = await self._client.cluster.version()
        pool = await self._client.cluster.pool()
        totals = await self._client.cluster.totals()
        nodes = await self._client.cluster.nodes()
        alive_workers = sum(
            1
            for m in nodes.members
            if isinstance(m, virtax.Worker) and getattr(m, "health", None) == "alive"
        )
        volumes = tuple(
            PoolVolumeInfo(
                name=str(v.volume),
                size_bytes=int(v.size),
                used_bytes=int(v.used),
                handed_bytes=int(v.handed),
            )
            for v in pool.volumes
        )
        return ClusterSnapshot(
            build=str(version.build),
            rules=int(version.rules),
            alive_workers=alive_workers,
            total_workers=int(totals.workers),
            memory_total_bytes=int(totals.memory),
            memory_used_bytes=int(totals.memory_used),
            pool_total_bytes=int(totals.pool),
            pool_used_bytes=int(totals.pool_used),
            volumes=volumes,
        )

    async def get_machine(self, machine_ref: str) -> MachineInfo:
        if machine_ref.startswith("mch_"):
            return _to_machine_info(await self._client.machine.get(machine_ref))
        try:
            return _to_machine_info(await self._client.machine.get(machine_ref))
        except virtax.Missing:
            for machine in await self._client.machine.list():
                if machine.name == machine_ref:
                    return _to_machine_info(machine)
            raise

    async def list_machines(self, *, labels: Mapping[str, str] | None = None) -> list[MachineInfo]:
        machines = await self._client.machine.list(labels=labels)
        return [_to_machine_info(m) for m in machines]

    async def capture_point(
        self,
        machine_id: str,
        *,
        name: str,
        labels: Mapping[str, str],
        tags: Sequence[str] = (),
        wait: bool = True,
    ) -> PointInfo:
        point = await self._client.machine.capture(
            machine_id,
            name=_sanitize_name(name),
            labels=labels,
            tags=list(tags),
            wait=wait,
        )
        info = _to_point_info(point)
        if info.failed is not None:
            raise RuntimeError(f"Point capture failed for {machine_id}: {info.failed}")
        return info

    async def get_point(self, point_ref: str) -> PointInfo:
        if point_ref.startswith("pnt_"):
            return _to_point_info(await self._client.point.get(point_ref))
        try:
            return _to_point_info(await self._client.point.get(point_ref))
        except virtax.Missing:
            for point in await self._client.point.list():
                if point.name == point_ref:
                    return _to_point_info(point)
            raise

    async def list_points(
        self,
        *,
        of: str | None = None,
        labels: Mapping[str, str] | None = None,
    ) -> list[PointInfo]:
        points = await self._client.point.list(of=of, labels=labels)
        return [_to_point_info(p) for p in points]

    async def remove_point(self, point_id: str) -> None:
        info = await self.get_point(point_id)
        if info.pinned:
            await self._client.point.unpin(point_id)
        await self._client.point.remove(point_id)

    async def copy_disk(
        self,
        disk_id: str,
        *,
        name: str,
        labels: Mapping[str, str],
        wait: bool = True,
    ) -> DiskInfo:
        disk = await self._client.disk.copy(
            disk_id,
            name=_sanitize_name(name),
            labels=labels,
            wait=wait,
        )
        info = _to_disk_info(disk)
        if info.failed is not None:
            raise RuntimeError(f"Disk copy failed for {disk_id}: {info.failed}")
        return info

    async def list_disks(self, *, labels: Mapping[str, str] | None = None) -> list[DiskInfo]:
        disks = await self._client.disk.list(labels=labels)
        return [_to_disk_info(d) for d in disks]

    async def remove_disk(self, disk_id: str) -> None:
        await self._client.disk.remove(disk_id)

    async def create_network(
        self,
        *,
        name: str,
        labels: Mapping[str, str],
    ) -> NetworkInfo:
        net = await self._client.network.create(name=_sanitize_name(name), labels=labels)
        return NetworkInfo(
            id=str(net.id),
            name=str(net.name) if net.name is not None else None,
            labels=dict(net.labels),
        )

    async def list_networks(self, *, labels: Mapping[str, str] | None = None) -> list[NetworkInfo]:
        nets = await self._client.network.list(labels=labels)
        return [
            NetworkInfo(
                id=str(n.id),
                name=str(n.name) if n.name is not None else None,
                labels=dict(n.labels),
            )
            for n in nets
        ]

    async def remove_network(self, network_id: str) -> None:
        await self._client.network.remove(network_id)

    async def create_boot_disk_from_oci(
        self,
        image: str,
        *,
        name: str,
        labels: Mapping[str, str],
    ) -> DiskInfo:
        disk = await self._client.disk.from_image(
            image,
            name=_sanitize_name(name),
            labels=labels,
            wait=True,
        )
        info = _to_disk_info(disk)
        if info.failed is not None:
            raise RuntimeError(f"OCI boot disk failed for {image}: {info.failed}")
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
        # Fresh empty machine with zero egress from packet #1
        result = await self._client.machine.create(
            virtax.FromOci(disk=boot_disk_id),
            cpus=cpus,
            memory=memory_bytes,
            command=list(command),
            devices=[virtax.NetDevice(name="eth0", network=isolated_network_id, egress=False)],
            name=_sanitize_name(name),
            labels=labels,
            wait=True,
        )
        placed = getattr(result, "machine", result)
        return _to_machine_info(placed)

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
        start = await self._client.image.point(point.id, disk=boot_disk_id)
        devices: list[virtax.BlockDevice | virtax.NetDevice] = [
            virtax.BlockDevice(name=dev_name, disk=disk_id)
            for dev_name, disk_id in data_disks.items()
        ]
        # Re-bind every NIC from the Point onto the isolated air-gapped network with egress=False
        nic_names = [n.name for n in point.nets] or ["eth0"]
        for nic in nic_names:
            devices.append(virtax.NetDevice(name=nic, network=isolated_network_id, egress=False))
        result = await self._client.machine.create(
            start,
            devices=devices,
            name=_sanitize_name(name),
            labels=labels,
            wait=True,
        )
        placed = getattr(result, "machine", result)
        return _to_machine_info(placed)

    async def stop_and_remove_machine(
        self,
        machine_id: str,
        *,
        remove_disks: bool = False,
    ) -> None:
        try:
            await self._client.machine.stop(machine_id, force=True, wait=True)
        except virtax.Missing:
            return
        try:
            if remove_disks:
                await self._client.machine.remove(machine_id, disks="all")
            else:
                await self._client.machine.remove(machine_id)
        except virtax.Missing:
            return

    async def exec_command(
        self,
        machine_id: str,
        command: Sequence[str],
        *,
        timeout_s: float = 30.0,
    ) -> ExecResult:
        started = time.perf_counter()
        stdout_buf = bytearray()
        stderr_buf = bytearray()
        truncated = False
        exit_code = -1

        cmd = await self._client.inside.exec(
            machine_id,
            list(command),
            timeout=timedelta(seconds=max(1.0, timeout_s)),
        )
        async with cmd:
            await cmd.end()
            async for chunk in cmd:
                if isinstance(chunk, virtax.Output):
                    if len(stdout_buf) < MAX_OUTPUT_BYTES:
                        stdout_buf.extend(chunk.bytes[: MAX_OUTPUT_BYTES - len(stdout_buf)])
                        if len(chunk.bytes) > MAX_OUTPUT_BYTES - len(stdout_buf):
                            truncated = True
                    else:
                        truncated = True
                elif isinstance(chunk, virtax.Errors):
                    if len(stderr_buf) < MAX_OUTPUT_BYTES:
                        stderr_buf.extend(chunk.bytes[: MAX_OUTPUT_BYTES - len(stderr_buf)])
                        if len(chunk.bytes) > MAX_OUTPUT_BYTES - len(stderr_buf):
                            truncated = True
                    else:
                        truncated = True
                elif isinstance(chunk, virtax.Exited):
                    exit_code = int(chunk.code)

        return ExecResult(
            exit_code=exit_code,
            stdout=stdout_buf.decode("utf-8", errors="replace"),
            stderr=stderr_buf.decode("utf-8", errors="replace"),
            duration_ms=(time.perf_counter() - started) * 1000.0,
            truncated=truncated,
        )

    async def fs_read(self, machine_id: str, path: str, *, max_bytes: int = 1024 * 1024) -> bytes:
        buf = bytearray()
        stream = await self._client.fs.read(machine_id, path, length=max_bytes)
        async with stream:
            async for item in stream:
                data = getattr(item, "bytes", None)
                if isinstance(data, (bytes, bytearray)):
                    buf.extend(data[: max_bytes - len(buf)])
                    if len(buf) >= max_bytes:
                        break
        return bytes(buf)

    async def fs_write(
        self,
        machine_id: str,
        path: str,
        data: bytes,
        *,
        mode: int = 0o644,
    ) -> None:
        chunk_size = 256 * 1024

        async def _chunks() -> Any:
            for offset in range(0, len(data), chunk_size):
                yield data[offset : offset + chunk_size]

        await self._client.fs.write(
            machine_id,
            path,
            data if len(data) <= chunk_size else _chunks(),
            mode=mode,
            size=len(data),
        )

    async def fs_mkdir(self, machine_id: str, path: str, *, mode: int = 0o755) -> None:
        try:
            await self._client.fs.mkdir(machine_id, path, mode=mode)
        except virtax.Conflict:
            return

    async def fs_list(self, machine_id: str, path: str) -> list[FsEntryInfo]:
        entries: list[FsEntryInfo] = []
        stream = await self._client.fs.list(machine_id, path)
        async with stream:
            async for item in stream:
                entries.append(
                    FsEntryInfo(
                        path=str(item.path),
                        name=str(item.name),
                        entry_type=str(item.type),
                        size=int(item.size),
                        mode=int(item.mode),
                    )
                )
        return entries

    async def close(self) -> None:
        await self._client.aclose()
