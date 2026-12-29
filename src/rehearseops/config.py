"""Pydantic v2 policy schema and YAML configuration loader."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, Field, model_validator


class ClusterConfig(BaseModel):
    api_env: str = "VIRTAX_API"
    key_env: str = "VIRTAX_API_KEY"
    pool_max_used_pct: float = Field(default=85.0, gt=0.0, le=100.0)
    pool_min_free_bytes: int = Field(default=2 * 1024 * 1024 * 1024, ge=0)
    min_worker_memory_headroom_bytes: int = Field(default=0, ge=0)
    max_concurrent_drills: int = Field(default=1, ge=1, le=32)
    label_prefix: str = Field(default="rehearseops", min_length=2, max_length=40)


class SigningConfig(BaseModel):
    key_path: Path = Path("data/keys/rehearseops.key")
    public_key_path: Path = Path("data/keys/rehearseops.pub")
    proofs_dir: Path = Path("proofs")


class NotificationConfig(BaseModel):
    discord_webhook_env: str | None = "DISCORD_WEBHOOK_URL"
    webhook_url_env: str | None = None
    notify_on_pass: bool = False
    notify_on_fail: bool = True


class RetentionPolicy(BaseModel):
    keep_last: int = Field(default=5, ge=1)
    keep_daily: int = Field(default=7, ge=0)
    keep_weekly: int = Field(default=4, ge=0)
    protect_tags: list[str] = Field(default_factory=lambda: ["pinned", "pre-release"])


class AirgapPolicy(BaseModel):
    verify_enabled: bool = True
    probe_urls: list[str] = Field(default_factory=lambda: ["http://1.1.1.1/"])
    forbidden_tcp: list[str] = Field(default_factory=lambda: ["1.1.1.1:443"])
    dns_server: str = "1.1.1.1"
    dns_name: str = "example.com"
    check_source_machine_ip: bool = True
    check_loopback: bool = True
    timeout_s: float = Field(default=5.0, gt=0.5, le=60.0)


class ExecProbe(BaseModel):
    name: str
    kind: Literal["exec"] = "exec"
    command: list[str] = Field(min_length=1)
    expected_exit_code: int = 0
    stdout_contains: str | None = None
    stdout_regex: str | None = None
    timeout_s: float = Field(default=30.0, gt=0.0, le=600.0)


class HttpProbe(BaseModel):
    name: str
    kind: Literal["http"] = "http"
    url: str
    expected_status: int = Field(default=200, ge=100, le=599)
    body_contains: str | None = None
    timeout_s: float = Field(default=15.0, gt=0.0, le=120.0)


class PostgresQueryProbe(BaseModel):
    name: str
    kind: Literal["postgres_query"] = "postgres_query"
    sql: str
    dsn: str | None = None
    user: str | None = None
    database: str | None = None
    expected_value: str | None = None
    min_int_value: int | None = None
    timeout_s: float = Field(default=30.0, gt=0.0, le=300.0)


class FsExistsProbe(BaseModel):
    name: str
    kind: Literal["fs_exists"] = "fs_exists"
    path: str


class FsSha256Probe(BaseModel):
    name: str
    kind: Literal["fs_sha256"] = "fs_sha256"
    path: str
    expected_sha256: str = Field(min_length=64, max_length=64)


class PortListeningProbe(BaseModel):
    name: str
    kind: Literal["port_listening"] = "port_listening"
    port: int = Field(ge=1, le=65535)
    timeout_s: float = Field(default=10.0, gt=0.0, le=60.0)


ProbeConfig = Annotated[
    ExecProbe | HttpProbe | PostgresQueryProbe | FsExistsProbe | FsSha256Probe | PortListeningProbe,
    Field(discriminator="kind"),
]


class CanaryPolicy(BaseModel):
    watch_paths: list[str] = Field(default_factory=list)
    watch_ports: bool = True
    sql_schema_check: str | None = None
    sql_dsn: str | None = None
    sql_user: str | None = None
    sql_database: str | None = None
    http_latency_probe_name: str | None = None
    http_regression_max_pct: float = Field(default=50.0, ge=0.0)
    command_timeout_s: float = Field(default=300.0, gt=0.0, le=1800.0)


class TimeoutsConfig(BaseModel):
    capture_s: float = Field(default=120.0, gt=0.0)
    copy_s: float = Field(default=180.0, gt=0.0)
    boot_s: float = Field(default=120.0, gt=0.0)
    probe_s: float = Field(default=60.0, gt=0.0)
    teardown_s: float = Field(default=60.0, gt=0.0)


class TargetConfig(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    machine: str = Field(min_length=1)
    kind: Literal["postgres", "http", "custom"] = "custom"
    retention: RetentionPolicy = Field(default_factory=RetentionPolicy)
    airgap: AirgapPolicy = Field(default_factory=AirgapPolicy)
    probes: list[ProbeConfig] = Field(default_factory=list)
    canary: CanaryPolicy = Field(default_factory=CanaryPolicy)
    timeouts: TimeoutsConfig = Field(default_factory=TimeoutsConfig)

    @model_validator(mode="after")
    def unique_probe_names(self) -> TargetConfig:
        seen: set[str] = set()
        for probe in self.probes:
            if probe.name in seen:
                raise ValueError(f"Duplicate probe name '{probe.name}' in target '{self.name}'")
            seen.add(probe.name)
        return self


class RehearseOpsConfig(BaseModel):
    db_path: Path = Path("data/rehearseops.db")
    cluster: ClusterConfig = Field(default_factory=ClusterConfig)
    signing: SigningConfig = Field(default_factory=SigningConfig)
    notifications: NotificationConfig = Field(default_factory=NotificationConfig)
    targets: list[TargetConfig] = Field(min_length=1)

    @model_validator(mode="after")
    def unique_target_names(self) -> RehearseOpsConfig:
        seen: set[str] = set()
        for target in self.targets:
            if target.name in seen:
                raise ValueError(f"Duplicate target name '{target.name}'")
            seen.add(target.name)
        return self

    def get_target(self, name: str | None = None) -> TargetConfig:
        if name is None:
            return self.targets[0]
        for target in self.targets:
            if target.name == name:
                return target
        available = ", ".join(t.name for t in self.targets)
        raise KeyError(f"Target '{name}' not found. Available: {available}")


def load_config(path: Path | str) -> RehearseOpsConfig:
    """Load and strictly validate a RehearseOps YAML policy file."""
    cfg_path = Path(path)
    raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Configuration file {cfg_path} must be a YAML mapping")
    return RehearseOpsConfig.model_validate(raw)
