"""Backend-agnostic domain models for RehearseOps."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any


class RunKind(StrEnum):
    VERIFY = "verify"
    CANARY = "canary"
    CAPTURE = "capture"


class RunState(StrEnum):
    INIT = "INIT"
    ADMITTED = "ADMITTED"
    POINT_READY = "POINT_READY"
    RESOURCES_ALLOCATED = "RESOURCES_ALLOCATED"
    CLONE_BOOTED = "CLONE_BOOTED"
    AIRGAP_VERIFIED = "AIRGAP_VERIFIED"
    BASELINE_PROBED = "BASELINE_PROBED"
    ACTION_EXECUTED = "ACTION_EXECUTED"
    POST_PROBED = "POST_PROBED"
    DIFFED = "DIFFED"
    TEARING_DOWN = "TEARING_DOWN"
    PROOF_SIGNED = "PROOF_SIGNED"
    DONE = "DONE"
    FAILED = "FAILED"
    ABORTED = "ABORTED"


class Verdict(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    ABORTED = "aborted"
    ERROR = "error"


@dataclass(frozen=True)
class NetInfo:
    name: str
    network_id: str
    address: str | None = None
    egress: bool | list[dict[str, Any]] | None = None


@dataclass(frozen=True)
class MachineInfo:
    id: str
    name: str | None
    phase: str
    cpus: int
    memory_bytes: int
    nets: tuple[NetInfo, ...] = ()
    labels: dict[str, str] = field(default_factory=dict)
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class PointDiskInfo:
    name: str
    disk_id: str


@dataclass(frozen=True)
class PointInfo:
    id: str
    of_machine_id: str
    name: str | None
    ready: bool
    failed: str | None
    made: datetime
    disks: tuple[PointDiskInfo, ...]
    nets: tuple[NetInfo, ...]
    cpus: int
    memory_bytes: int
    labels: dict[str, str] = field(default_factory=dict)
    tags: tuple[str, ...] = ()
    pinned: bool = False


@dataclass(frozen=True)
class DiskInfo:
    id: str
    name: str | None
    size_bytes: int
    ready: bool
    failed: str | None
    labels: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class NetworkInfo:
    id: str
    name: str | None
    labels: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class PoolVolumeInfo:
    name: str
    size_bytes: int
    used_bytes: int
    handed_bytes: int


@dataclass(frozen=True)
class ClusterSnapshot:
    build: str
    rules: int
    alive_workers: int
    total_workers: int
    memory_total_bytes: int
    memory_used_bytes: int
    pool_total_bytes: int
    pool_used_bytes: int
    volumes: tuple[PoolVolumeInfo, ...]


@dataclass(frozen=True)
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: float
    truncated: bool = False


@dataclass(frozen=True)
class FsEntryInfo:
    path: str
    name: str
    entry_type: str
    size: int
    mode: int


@dataclass(frozen=True)
class AirgapCheckResult:
    target: str
    kind: str  # tcp | http | dns | loopback
    expected: str  # blocked | reachable
    actual: str  # blocked | reachable | error
    passed: bool
    duration_ms: float
    detail: str = ""


@dataclass(frozen=True)
class SecretIsolationCheckResult:
    target: str
    kind: str  # broker_lease | inherited_file | scrub_receipt
    expected: str  # denied | absent | scrubbed
    actual: str  # denied | leaked | absent | present | scrubbed | missing | error
    passed: bool
    duration_ms: float
    detail: str = ""


@dataclass(frozen=True)
class ProbeResult:
    phase: str  # airgap | baseline | post_change
    name: str
    kind: str
    passed: bool
    duration_ms: float
    exit_code: int | None = None
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class DiffReport:
    fs_added: list[str]
    fs_removed: list[str]
    fs_modified: list[dict[str, str]]
    ports_added: list[int]
    ports_removed: list[int]
    sql_changes: dict[str, Any]
    http_latency_delta_pct: float | None
    probe_regressions: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "fs_added": self.fs_added,
            "fs_removed": self.fs_removed,
            "fs_modified": self.fs_modified,
            "ports_added": self.ports_added,
            "ports_removed": self.ports_removed,
            "sql_changes": self.sql_changes,
            "http_latency_delta_pct": self.http_latency_delta_pct,
            "probe_regressions": self.probe_regressions,
        }
