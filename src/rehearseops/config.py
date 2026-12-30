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


class SecretIsolationPolicy(BaseModel):
    """Optional fork-safe HostService + GuestService secret isolation verification."""

    verify_enabled: bool = True
    broker_url: str = "http://169.254.170.2/lease"
    expect_denied_status: int = Field(default=403, ge=400, le=599)
    expect_denied_error: str | None = "EPHEMERAL_CLONE_DENIED"
    forbidden_paths: list[str] = Field(default_factory=lambda: ["/run/rehearseops/lease.json"])
    expect_scrub_receipt: str | None = "/run/rehearseops/scrub-receipt.json"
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


class OffsiteConfig(BaseModel):
    """Optional cold-DR verification restoring an offsite backup into a fresh air-gapped microVM."""

    kind: Literal["pg_dump_file", "pg_dump_encrypted", "restic_repo"] = "pg_dump_encrypted"
    image: str = "docker.io/library/postgres:16-bookworm"
    cpus: int = Field(default=2, ge=1, le=32)
    memory_mib: int = Field(default=2048, ge=256, le=65536)
    command: list[str] = Field(default_factory=lambda: ["sh", "-c", "sleep infinity"])
    # For pg_dump_file / pg_dump_encrypted
    backup_path: Path | None = None
    expected_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    # For restic_repo (supports local, S3, OCI, GCS, B2, SFTP via restic CLI)
    restic_repo: str | None = None
    restic_snapshot: str = "latest"
    restic_dump_path: str | None = None
    # Passphrase env var (used for pg_dump_encrypted openssl PBKDF2 OR RESTIC_PASSWORD)
    password_env: str = "REHEARSEOPS_BACKUP_PASSWORD"
    remote_backup_path: str = "/tmp/backup.artifact"
    # Commands run inside the clean air-gapped microVM
    setup_cmd: list[str] | None = None
    restore_cmd: list[str] = Field(min_length=1)
    bootstrap_files: dict[str, Path] = Field(default_factory=dict)
    restore_timeout_s: float = Field(default=300.0, gt=0.0, le=1800.0)

    @model_validator(mode="after")
    def check_source_fields(self) -> OffsiteConfig:
        if self.kind in ("pg_dump_file", "pg_dump_encrypted") and self.backup_path is None:
            raise ValueError(f"offsite.backup_path is required when kind='{self.kind}'")
        if self.kind == "restic_repo" and (not self.restic_repo or not self.restic_dump_path):
            raise ValueError(
                "offsite.restic_repo and offsite.restic_dump_path are required "
                "when kind='restic_repo'"
            )
        return self


class TargetConfig(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    machine: str = Field(min_length=1)
    kind: Literal["postgres", "http", "custom"] = "custom"
    retention: RetentionPolicy = Field(default_factory=RetentionPolicy)
    airgap: AirgapPolicy = Field(default_factory=AirgapPolicy)
    secret_isolation: SecretIsolationPolicy | None = None
    probes: list[ProbeConfig] = Field(default_factory=list)
    canary: CanaryPolicy = Field(default_factory=CanaryPolicy)
    offsite: OffsiteConfig | None = None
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
