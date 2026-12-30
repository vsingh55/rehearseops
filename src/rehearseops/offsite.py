"""Offsite cold-DR backup staging and verification inside a fresh air-gapped microVM.

Design principles:
- The restore microVM is booted from a clean base OCI image with `egress=False` from packet #1.
- The runner fetches/stages the backup artifact so the untrusted restore VM NEVER holds cloud/S3
  credentials and NEVER touches production or the public internet.
- For `pg_dump_encrypted`, ciphertext is uploaded via `fs.write()`, decrypted INSIDE the
  air-gapped guest with a temporary `0600` key file (never in process argv!), and both the key
  file and plaintext staging artifact are immediately removed in a `finally` shell trap.
"""

from __future__ import annotations

import hashlib
import os
import shlex
import shutil
import subprocess
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rehearseops.config import OffsiteConfig
from rehearseops.virtax_adapter import ClusterAdapter


@dataclass(frozen=True)
class StagedBackup:
    kind: str
    data: bytes
    sha256: str
    size_bytes: int
    snapshot_id: str | None
    backup_age_seconds: float | None
    source_desc: str
    encrypted: bool

    def to_metadata(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "artifact_sha256": self.sha256,
            "artifact_bytes": self.size_bytes,
            "snapshot_id": self.snapshot_id,
            "backup_age_seconds": (
                round(self.backup_age_seconds, 1) if self.backup_age_seconds is not None else None
            ),
            "source_desc": self.source_desc,
            "encrypted": self.encrypted,
        }


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stage_offsite_backup(cfg: OffsiteConfig) -> StagedBackup:
    """Load/dump the offsite backup artifact locally and verify its SHA-256 checksum."""
    if cfg.kind in ("pg_dump_file", "pg_dump_encrypted"):
        assert cfg.backup_path is not None
        if not cfg.backup_path.exists():
            raise FileNotFoundError(f"Offsite backup file not found: {cfg.backup_path}")
        data = cfg.backup_path.read_bytes()
        digest = _sha256_hex(data)
        if cfg.expected_sha256 and digest != cfg.expected_sha256.lower():
            raise ValueError(
                f"Offsite backup SHA-256 mismatch: expected {cfg.expected_sha256}, got {digest}"
            )
        mtime = datetime.fromtimestamp(cfg.backup_path.stat().st_mtime, tz=UTC)
        age_s = max(0.0, (datetime.now(UTC) - mtime).total_seconds())
        return StagedBackup(
            kind=cfg.kind,
            data=data,
            sha256=digest,
            size_bytes=len(data),
            snapshot_id=None,
            backup_age_seconds=age_s,
            source_desc=str(cfg.backup_path),
            encrypted=(cfg.kind == "pg_dump_encrypted"),
        )

    # restic_repo: supports any backend restic handles (local, S3, OCI, GCS, B2, SFTP)
    assert cfg.restic_repo is not None and cfg.restic_dump_path is not None
    if shutil.which("restic") is None:
        raise RuntimeError(
            "restic binary not found in PATH. Install restic to verify restic_repo backups."
        )
    password = os.environ.get(cfg.password_env)
    if not password:
        raise RuntimeError(
            f"Missing passphrase in environment variable '{cfg.password_env}' for restic_repo."
        )
    env = {**os.environ, "RESTIC_PASSWORD": password}
    # Resolve exact snapshot ID & timestamp for the signed audit proof
    snaps = subprocess.run(
        ["restic", "-r", cfg.restic_repo, "snapshots", "--json", cfg.restic_snapshot],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    snap_id = cfg.restic_snapshot
    restic_age_s: float | None = None
    if snaps.returncode == 0 and snaps.stdout.strip():
        import json

        parsed = json.loads(snaps.stdout)
        if isinstance(parsed, list) and parsed:
            latest = parsed[-1]
            snap_id = str(latest.get("short_id") or latest.get("id") or snap_id)
            ts = latest.get("time")
            if isinstance(ts, str):
                try:
                    snap_dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                    restic_age_s = max(0.0, (datetime.now(UTC) - snap_dt).total_seconds())
                except ValueError:
                    pass

    dumped = subprocess.run(
        ["restic", "-r", cfg.restic_repo, "dump", snap_id, cfg.restic_dump_path],
        env=env,
        capture_output=True,
        timeout=180,
        check=False,
    )
    if dumped.returncode != 0:
        err = dumped.stderr.decode("utf-8", errors="replace").strip()[:300]
        raise RuntimeError(f"restic dump failed ({dumped.returncode}): {err}")

    data = dumped.stdout
    digest = _sha256_hex(data)
    if cfg.expected_sha256 and digest != cfg.expected_sha256.lower():
        raise ValueError(
            f"Restic dumped artifact SHA-256 mismatch: expected {cfg.expected_sha256}, got {digest}"
        )
    return StagedBackup(
        kind=cfg.kind,
        data=data,
        sha256=digest,
        size_bytes=len(data),
        snapshot_id=snap_id,
        backup_age_seconds=restic_age_s,
        source_desc=f"restic:{cfg.restic_repo}:{cfg.restic_dump_path}",
        encrypted=True,
    )


async def inject_and_restore(
    adapter: ClusterAdapter,
    machine_id: str,
    cfg: OffsiteConfig,
    staged: StagedBackup,
) -> tuple[float, int, str]:
    """Upload bootstrap files & backup artifact, decrypt inside guest, and execute restore_cmd.

    Returns `(duration_ms, exit_code, stderr_tail)`.
    """
    t0 = time.perf_counter()

    # Upload optional bootstrap files (e.g. demo app.py, entrypoint)
    for remote_path, local_path in cfg.bootstrap_files.items():
        parent = str(Path(remote_path).parent)
        if parent and parent != "/":
            await adapter.fs_mkdir(machine_id, parent)
        mode = 0o755 if str(remote_path).endswith(".sh") else 0o644
        await adapter.fs_write(machine_id, remote_path, local_path.read_bytes(), mode=mode)

    # Optional guest prep command (e.g., install python3/openssl)
    if cfg.setup_cmd:
        prep = await adapter.exec_command(
            machine_id, cfg.setup_cmd, timeout_s=cfg.restore_timeout_s
        )
        if prep.exit_code != 0:
            return (time.perf_counter() - t0) * 1000.0, prep.exit_code, prep.stderr[-400:]

    # Upload backup artifact (ciphertext for pg_dump_encrypted!)
    artifact_parent = str(Path(cfg.remote_backup_path).parent)
    if artifact_parent and artifact_parent != "/":
        await adapter.fs_mkdir(machine_id, artifact_parent)
    await adapter.fs_write(machine_id, cfg.remote_backup_path, staged.data, mode=0o600)

    if cfg.kind == "pg_dump_encrypted":
        password = os.environ.get(cfg.password_env)
        if not password:
            raise RuntimeError(
                f"Missing passphrase in environment variable '{cfg.password_env}' "
                "for pg_dump_encrypted."
            )
        key_file = "/tmp/.rehearseops-bk.key"
        dec_file = f"{cfg.remote_backup_path}.sql"
        await adapter.fs_write(machine_id, key_file, password.encode("utf-8"), mode=0o600)
        decrypt_and_restore = (
            f"trap 'rm -f {shlex.quote(key_file)} {shlex.quote(dec_file)} "
            f"{shlex.quote(cfg.remote_backup_path)}' EXIT; "
            f"openssl enc -d -aes-256-cbc -pbkdf2 -in {shlex.quote(cfg.remote_backup_path)} "
            f"-out {shlex.quote(dec_file)} -pass file:{shlex.quote(key_file)} && "
            f"RESTORE_FILE={shlex.quote(dec_file)} "
            + " ".join(shlex.quote(part) for part in cfg.restore_cmd)
        )
        res = await adapter.exec_command(
            machine_id, ["sh", "-c", decrypt_and_restore], timeout_s=cfg.restore_timeout_s
        )
    else:
        run_restore = (
            f"trap 'rm -f {shlex.quote(cfg.remote_backup_path)}' EXIT; "
            f"RESTORE_FILE={shlex.quote(cfg.remote_backup_path)} "
            + " ".join(shlex.quote(part) for part in cfg.restore_cmd)
        )
        res = await adapter.exec_command(
            machine_id, ["sh", "-c", run_restore], timeout_s=cfg.restore_timeout_s
        )

    return (time.perf_counter() - t0) * 1000.0, res.exit_code, res.stderr[-400:]
