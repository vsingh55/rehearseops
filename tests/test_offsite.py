"""Tests for optional offsite cold-DR backup verification (T1-A)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from rehearseops.cli import app
from rehearseops.config import (
    ClusterConfig,
    FsSha256Probe,
    HttpProbe,
    OffsiteConfig,
    PortListeningProbe,
    PostgresQueryProbe,
    RehearseOpsConfig,
    SigningConfig,
    TargetConfig,
)
from rehearseops.db import StateStore
from rehearseops.engine import execute_drill, execute_offsite_drill
from rehearseops.fake import FakeFaults, FakeVirtaxAdapter
from rehearseops.models import RunKind, Verdict
from rehearseops.offsite import stage_offsite_backup
from rehearseops.proofs import generate_keypair, verify_proof_bundle

runner = CliRunner()


def _make_offsite_cfg(
    tmp_path: Path,
    *,
    kind: str = "pg_dump_encrypted",
    backup_path: Path | None = None,
    expected_sha256: str | None = None,
    password_env: str = "REHEARSEOPS_TEST_PW",
    restic_repo: str | None = None,
    restic_dump_path: str | None = None,
) -> RehearseOpsConfig:
    priv = tmp_path / "keys" / "sign.key"
    pub = tmp_path / "keys" / "sign.pub"
    if not priv.exists():
        generate_keypair(priv, pub)
    marker_sha = hashlib.sha256(b"rehearseops-ok\n").hexdigest()
    offsite = OffsiteConfig(
        kind=kind,  # type: ignore[arg-type]
        backup_path=backup_path,
        expected_sha256=expected_sha256,
        password_env=password_env,
        restic_repo=restic_repo,
        restic_dump_path=restic_dump_path,
        restore_cmd=["sh", "-c", "echo restored $RESTORE_FILE"],
    )
    return RehearseOpsConfig(
        db_path=tmp_path / "state.db",
        cluster=ClusterConfig(pool_min_free_bytes=1024),
        signing=SigningConfig(key_path=priv, public_key_path=pub, proofs_dir=tmp_path / "proofs"),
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
                offsite=offsite,
            )
        ],
    )


def test_offsite_config_validation() -> None:
    with pytest.raises(ValidationError, match=r"offsite\.backup_path"):
        OffsiteConfig(kind="pg_dump_file", restore_cmd=["echo", "ok"])
    with pytest.raises(ValidationError, match=r"offsite\.backup_path"):
        OffsiteConfig(kind="pg_dump_encrypted", restore_cmd=["echo", "ok"])
    with pytest.raises(ValidationError, match=r"offsite\.restic_repo"):
        OffsiteConfig(kind="restic_repo", restore_cmd=["echo", "ok"])
    with pytest.raises(ValidationError, match=r"offsite\.restic_repo"):
        OffsiteConfig(kind="restic_repo", restic_repo="/tmp/repo", restore_cmd=["echo", "ok"])


def test_db_idempotent_schema_migration(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE runs (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            target TEXT NOT NULL,
            point_id TEXT,
            state TEXT NOT NULL,
            verdict TEXT,
            started_at TEXT NOT NULL,
            ended_at TEXT,
            capture_ms REAL,
            copy_ms REAL,
            boot_ms REAL,
            airgap_ms REAL,
            probe_ms REAL,
            action_ms REAL,
            teardown_ms REAL,
            rto_ms REAL,
            pool_used_before INTEGER,
            pool_used_after INTEGER,
            pool_delta_bytes INTEGER,
            cleanup_verified INTEGER NOT NULL DEFAULT 0,
            error TEXT,
            proof_id TEXT,
            canary_command TEXT
        )
        """
    )
    conn.execute(
        "INSERT INTO runs (id, kind, target, state, verdict, started_at, rto_ms) "
        "VALUES ('legacy-1', 'verify', 'demo-pg', 'done', 'pass', "
        "'2026-12-28T00:00:00+00:00', 9200.0)"
    )
    conn.commit()
    conn.close()

    # Opening twice must be idempotent and preserve existing rows with source_mode='point'
    with StateStore(db_path) as store:
        row = store.get_run("legacy-1")
        assert row is not None
        assert row["source_mode"] == "point"
        assert row["offsite_meta_json"] is None
        assert store.latest_point_rto_ms("demo-pg") == 9200.0

    with StateStore(db_path) as store:
        assert store.latest_point_rto_ms("demo-pg") == 9200.0


def test_stage_offsite_backup_plain_and_sha_mismatch(tmp_path: Path) -> None:
    dump = tmp_path / "backup.sql"
    dump.write_bytes(b"CREATE TABLE t(id int);\n")
    good_sha = hashlib.sha256(dump.read_bytes()).hexdigest()

    cfg = OffsiteConfig(
        kind="pg_dump_file",
        backup_path=dump,
        expected_sha256=good_sha,
        restore_cmd=["true"],
    )
    staged = stage_offsite_backup(cfg)
    assert staged.sha256 == good_sha
    assert staged.encrypted is False
    assert staged.size_bytes == len(dump.read_bytes())

    bad_cfg = OffsiteConfig(
        kind="pg_dump_file",
        backup_path=dump,
        expected_sha256="0" * 64,
        restore_cmd=["true"],
    )
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        stage_offsite_backup(bad_cfg)

    missing_cfg = OffsiteConfig(
        kind="pg_dump_file",
        backup_path=tmp_path / "does-not-exist.sql",
        restore_cmd=["true"],
    )
    with pytest.raises(FileNotFoundError):
        stage_offsite_backup(missing_cfg)


def test_stage_offsite_backup_restic_mocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = OffsiteConfig(
        kind="restic_repo",
        restic_repo="s3:https://example.invalid/bucket",
        restic_dump_path="/backups/demo.sql",
        password_env="TEST_RESTIC_PW",
        restore_cmd=["true"],
    )

    monkeypatch.setattr("shutil.which", lambda _: None)
    with pytest.raises(RuntimeError, match="restic binary not found"):
        stage_offsite_backup(cfg)

    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/restic")
    monkeypatch.delenv("TEST_RESTIC_PW", raising=False)
    with pytest.raises(RuntimeError, match="TEST_RESTIC_PW"):
        stage_offsite_backup(cfg)

    monkeypatch.setenv("TEST_RESTIC_PW", "dummy-pass-for-unit-test")
    payload = b"SELECT 1;\n"

    def _fake_run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[Any]:
        if "snapshots" in cmd:
            out = json.dumps([{"short_id": "abc12345", "time": "2026-12-30T10:00:00Z"}])
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        if "dump" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=payload, stderr=b"")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr("subprocess.run", _fake_run)
    staged = stage_offsite_backup(cfg)
    assert staged.snapshot_id == "abc12345"
    assert staged.encrypted is True
    assert staged.sha256 == hashlib.sha256(payload).hexdigest()
    assert staged.backup_age_seconds is not None and staged.backup_age_seconds >= 0.0

    def _fail_dump(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[Any]:
        if "snapshots" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"wrong password")

    monkeypatch.setattr("subprocess.run", _fail_dump)
    with pytest.raises(RuntimeError, match="restic dump failed"):
        stage_offsite_backup(cfg)


async def test_execute_offsite_drill_encrypted_and_rto_comparison(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    enc_file = tmp_path / "demo.sql.enc"
    enc_file.write_bytes(b"Salted__fake_ciphertext_bytes")
    cfg = _make_offsite_cfg(
        tmp_path,
        kind="pg_dump_encrypted",
        backup_path=enc_file,
        expected_sha256=hashlib.sha256(enc_file.read_bytes()).hexdigest(),
    )
    monkeypatch.setenv("REHEARSEOPS_TEST_PW", "unit-test-secret")
    adapter = FakeVirtaxAdapter()
    adapter.seed_prod_machine()

    with StateStore(cfg.db_path) as store:
        pt_outcome = await execute_drill(adapter, store, cfg, cfg.targets[0], kind=RunKind.VERIFY)
        assert pt_outcome.verdict == Verdict.PASS

        dr_outcome = await execute_offsite_drill(adapter, store, cfg, cfg.targets[0])
        assert dr_outcome.verdict == Verdict.PASS
        assert dr_outcome.source_mode == "offsite"
        assert dr_outcome.point_id is None
        assert dr_outcome.offsite_meta is not None
        assert dr_outcome.offsite_meta["encrypted"] is True
        assert dr_outcome.cleanup_verified is True
        assert dr_outcome.proof is not None
        assert store.uncleaned_resources(dr_outcome.run_id) == []

        bundle = json.loads(dr_outcome.proof.bundle_path.read_text(encoding="utf-8"))
        assert bundle["source_mode"] == "offsite"
        assert (
            bundle["offsite_metadata"]["artifact_sha256"]
            == dr_outcome.offsite_meta["artifact_sha256"]
        )
        assert bundle["rto_comparison"] is not None
        assert bundle["rto_comparison"]["latest_point_rto_ms"] is not None

        verified = verify_proof_bundle(dr_outcome.proof.bundle_dir, cfg.signing.public_key_path)
        assert verified.valid is True

    # Ensure key file decryption happened via -pass file: (not argv passphrase leak!)
    restore_cmds = [
        " ".join(cmd) for _, cmd in adapter.exec_calls if "openssl enc -d" in " ".join(cmd)
    ]
    assert len(restore_cmds) == 1
    assert "-pass file:/tmp/.rehearseops-bk.key" in restore_cmds[0]
    assert "unit-test-secret" not in restore_cmds[0]
    assert adapter.created_ephemeral_count == adapter.removed_ephemeral_count


async def test_execute_offsite_drill_airgap_breach_blocks_secret_upload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    enc_file = tmp_path / "demo.sql.enc"
    enc_file.write_bytes(b"Salted__ciphertext")
    cfg = _make_offsite_cfg(tmp_path, kind="pg_dump_encrypted", backup_path=enc_file)
    monkeypatch.setenv("REHEARSEOPS_TEST_PW", "must-never-upload")

    adapter = FakeVirtaxAdapter(faults=FakeFaults(airgap_breach=True))
    adapter.seed_prod_machine()

    with StateStore(cfg.db_path) as store:
        outcome = await execute_offsite_drill(adapter, store, cfg, cfg.targets[0])

    assert outcome.verdict == Verdict.FAIL
    assert outcome.error is not None and "AIRGAP_BREACH" in outcome.error
    assert outcome.cleanup_verified is True
    assert adapter.created_ephemeral_count == adapter.removed_ephemeral_count
    assert not any("openssl enc -d" in " ".join(cmd) for _, cmd in adapter.exec_calls)


async def test_execute_offsite_drill_missing_password_and_restore_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    enc_file = tmp_path / "demo.sql.enc"
    enc_file.write_bytes(b"Salted__ciphertext")
    cfg = _make_offsite_cfg(tmp_path, kind="pg_dump_encrypted", backup_path=enc_file)
    monkeypatch.delenv("REHEARSEOPS_TEST_PW", raising=False)

    adapter = FakeVirtaxAdapter()
    adapter.seed_prod_machine()
    with StateStore(cfg.db_path) as store:
        missing_pw = await execute_offsite_drill(adapter, store, cfg, cfg.targets[0])
    assert missing_pw.verdict == Verdict.ERROR
    assert missing_pw.error is not None and "REHEARSEOPS_TEST_PW" in missing_pw.error
    assert missing_pw.cleanup_verified is True

    monkeypatch.setenv("REHEARSEOPS_TEST_PW", "ok-pass")
    fail_adapter = FakeVirtaxAdapter(faults=FakeFaults(fail_on_exec_contains="openssl enc -d"))
    fail_adapter.seed_prod_machine()
    with StateStore(cfg.db_path) as store:
        bad_restore = await execute_offsite_drill(fail_adapter, store, cfg, cfg.targets[0])
    assert bad_restore.verdict == Verdict.ERROR
    assert bad_restore.error is not None and "Offsite restore command failed" in bad_restore.error
    assert bad_restore.cleanup_verified is True
    assert fail_adapter.created_ephemeral_count == fail_adapter.removed_ephemeral_count


def test_cli_verify_invalid_source(tmp_path: Path) -> None:
    cfg_path = tmp_path / "rehearseops.yaml"
    cfg_path.write_text("targets:\n  - name: app\n    machine: mch_1\n", encoding="utf-8")
    res = runner.invoke(app, ["verify", "--config", str(cfg_path), "--source", "bogus"])
    assert res.exit_code == 2
    assert "Invalid --source" in res.stdout
