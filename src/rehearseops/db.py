"""SQLite WAL state store for crash-safe runs, ephemeral tracking, proofs, and locks."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from rehearseops.models import (
    AirgapCheckResult,
    DiffReport,
    ProbeResult,
    RunKind,
    RunState,
    SecretIsolationCheckResult,
    Verdict,
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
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
    canary_command TEXT,
    source_mode TEXT NOT NULL DEFAULT 'point',
    offsite_meta_json TEXT
);

CREATE TABLE IF NOT EXISTS run_resources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    resource_kind TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    ephemeral INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    cleaned_at TEXT,
    UNIQUE(run_id, resource_kind, resource_id)
);

CREATE TABLE IF NOT EXISTS run_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    ts TEXT NOT NULL,
    step TEXT NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS probe_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    phase TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    passed INTEGER NOT NULL,
    duration_ms REAL NOT NULL,
    exit_code INTEGER,
    detail_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS diffs (
    run_id TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
    summary_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS proofs (
    proof_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    bundle_path TEXT NOT NULL,
    signature_b64 TEXT NOT NULL,
    pubkey_fingerprint TEXT NOT NULL,
    created_at TEXT NOT NULL,
    verdict TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS locks (
    target TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    pid INTEGER NOT NULL,
    acquired_at TEXT NOT NULL,
    heartbeat_at TEXT NOT NULL
);
"""


def _utcnow_iso() -> str:
    return datetime.now(UTC).isoformat()


class StateStore:
    """Thread-safe-enough single-node SQLite WAL store for RehearseOps."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), timeout=30.0)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._conn.executescript(SCHEMA_SQL)
        self._migrate_schema()
        self._conn.commit()

    def _migrate_schema(self) -> None:
        cols = {str(r["name"]) for r in self._conn.execute("PRAGMA table_info(runs)").fetchall()}
        if "source_mode" not in cols:
            self._conn.execute(
                "ALTER TABLE runs ADD COLUMN source_mode TEXT NOT NULL DEFAULT 'point'"
            )
        if "offsite_meta_json" not in cols:
            self._conn.execute("ALTER TABLE runs ADD COLUMN offsite_meta_json TEXT")

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> StateStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # --- Runs & events ---

    def create_run(
        self,
        run_id: str,
        kind: RunKind,
        target: str,
        *,
        point_id: str | None = None,
        canary_command: str | None = None,
        source_mode: str = "point",
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO runs
                (id, kind, target, point_id, state, started_at, canary_command, source_mode)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                kind.value,
                target,
                point_id,
                RunState.INIT.value,
                _utcnow_iso(),
                canary_command,
                source_mode,
            ),
        )
        self._conn.commit()

    def set_run_state(
        self,
        run_id: str,
        state: RunState,
        *,
        point_id: str | None = None,
        error: str | None = None,
    ) -> None:
        fields = ["state = ?"]
        params: list[Any] = [state.value]
        if point_id is not None:
            fields.append("point_id = ?")
            params.append(point_id)
        if error is not None:
            fields.append("error = ?")
            params.append(error)
        params.append(run_id)
        self._conn.execute(f"UPDATE runs SET {', '.join(fields)} WHERE id = ?", params)
        self._conn.commit()

    def finalize_run(
        self,
        run_id: str,
        state: RunState,
        verdict: Verdict,
        *,
        timings_ms: dict[str, float | None] | None = None,
        pool_used_before: int | None = None,
        pool_used_after: int | None = None,
        pool_delta_bytes: int | None = None,
        cleanup_verified: bool = False,
        error: str | None = None,
        proof_id: str | None = None,
        offsite_meta: dict[str, Any] | None = None,
    ) -> None:
        t = timings_ms or {}
        self._conn.execute(
            """
            UPDATE runs SET
                state = ?, verdict = ?, ended_at = ?,
                capture_ms = ?, copy_ms = ?, boot_ms = ?, airgap_ms = ?,
                probe_ms = ?, action_ms = ?, teardown_ms = ?, rto_ms = ?,
                pool_used_before = ?, pool_used_after = ?, pool_delta_bytes = ?,
                cleanup_verified = ?, error = ?, proof_id = ?,
                offsite_meta_json = ?
            WHERE id = ?
            """,
            (
                state.value,
                verdict.value,
                _utcnow_iso(),
                t.get("capture"),
                t.get("copy"),
                t.get("boot"),
                t.get("airgap"),
                t.get("probe"),
                t.get("action"),
                t.get("teardown"),
                t.get("rto"),
                pool_used_before,
                pool_used_after,
                pool_delta_bytes,
                1 if cleanup_verified else 0,
                error,
                proof_id,
                json.dumps(offsite_meta) if offsite_meta is not None else None,
                run_id,
            ),
        )
        self._conn.commit()

    def append_event(
        self,
        run_id: str,
        step: str,
        message: str,
        *,
        level: str = "info",
        payload: dict[str, Any] | None = None,
    ) -> None:
        row = self._conn.execute(
            "SELECT COALESCE(MAX(seq), 0) + 1 AS next_seq FROM run_events WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        seq = int(row["next_seq"])
        self._conn.execute(
            """
            INSERT INTO run_events (run_id, seq, ts, step, level, message, payload_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (run_id, seq, _utcnow_iso(), step, level, message, json.dumps(payload or {})),
        )
        self._conn.commit()

    # --- Ephemeral resource tracking ---

    def record_resource(
        self,
        run_id: str,
        resource_kind: str,
        resource_id: str,
        *,
        ephemeral: bool = True,
    ) -> None:
        self._conn.execute(
            """
            INSERT OR IGNORE INTO run_resources
                (run_id, resource_kind, resource_id, ephemeral, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (run_id, resource_kind, resource_id, 1 if ephemeral else 0, _utcnow_iso()),
        )
        self._conn.commit()

    def mark_resource_cleaned(self, run_id: str, resource_kind: str, resource_id: str) -> None:
        self._conn.execute(
            """
            UPDATE run_resources SET cleaned_at = ?
            WHERE run_id = ? AND resource_kind = ? AND resource_id = ?
            """,
            (_utcnow_iso(), run_id, resource_kind, resource_id),
        )
        self._conn.commit()

    def uncleaned_resources(self, run_id: str | None = None) -> list[dict[str, Any]]:
        if run_id is not None:
            rows = self._conn.execute(
                """
                SELECT * FROM run_resources
                WHERE run_id = ? AND ephemeral = 1 AND cleaned_at IS NULL
                ORDER BY id DESC
                """,
                (run_id,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT * FROM run_resources
                WHERE ephemeral = 1 AND cleaned_at IS NULL
                ORDER BY id DESC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    # --- Probes, airgap, diffs, proofs ---

    def record_probe(self, run_id: str, result: ProbeResult) -> None:
        self._conn.execute(
            """
            INSERT INTO probe_results
                (run_id, phase, name, kind, passed, duration_ms, exit_code, detail_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                result.phase,
                result.name,
                result.kind,
                1 if result.passed else 0,
                result.duration_ms,
                result.exit_code,
                json.dumps(result.detail),
            ),
        )
        self._conn.commit()

    def record_airgap_results(self, run_id: str, checks: list[AirgapCheckResult]) -> None:
        for check in checks:
            self.record_probe(
                run_id,
                ProbeResult(
                    phase="airgap",
                    name=f"{check.kind}:{check.target}",
                    kind=check.kind,
                    passed=check.passed,
                    duration_ms=check.duration_ms,
                    detail={
                        "expected": check.expected,
                        "actual": check.actual,
                        "detail": check.detail,
                    },
                ),
            )

    def record_secret_isolation_results(
        self, run_id: str, checks: list[SecretIsolationCheckResult]
    ) -> None:
        for check in checks:
            self.record_probe(
                run_id,
                ProbeResult(
                    phase="secret_isolation",
                    name=f"{check.kind}:{check.target}",
                    kind=check.kind,
                    passed=check.passed,
                    duration_ms=check.duration_ms,
                    detail={
                        "expected": check.expected,
                        "actual": check.actual,
                        "detail": check.detail,
                    },
                ),
            )

    def record_diff(self, run_id: str, diff: DiffReport) -> None:
        self._conn.execute(
            """
            INSERT OR REPLACE INTO diffs (run_id, summary_json)
            VALUES (?, ?)
            """,
            (run_id, json.dumps(diff.to_dict())),
        )
        self._conn.commit()

    def record_proof(
        self,
        proof_id: str,
        run_id: str,
        bundle_path: str,
        signature_b64: str,
        pubkey_fingerprint: str,
        verdict: Verdict,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO proofs
                (proof_id, run_id, bundle_path, signature_b64, pubkey_fingerprint,
                 created_at, verdict)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                proof_id,
                run_id,
                bundle_path,
                signature_b64,
                pubkey_fingerprint,
                _utcnow_iso(),
                verdict.value,
            ),
        )
        self._conn.commit()

    # --- Locking ---

    def acquire_lock(self, target: str, run_id: str, *, max_concurrent: int = 1) -> bool:
        now = _utcnow_iso()
        active_rows = self._conn.execute("SELECT target, run_id, pid FROM locks").fetchall()
        # Clean stale locks belonging to dead local PIDs
        for row in active_rows:
            if not _pid_alive(int(row["pid"])):
                self._conn.execute("DELETE FROM locks WHERE target = ?", (row["target"],))
        self._conn.commit()

        existing = self._conn.execute(
            "SELECT run_id FROM locks WHERE target = ?", (target,)
        ).fetchone()
        if existing is not None:
            return False

        count_row = self._conn.execute("SELECT COUNT(*) AS cnt FROM locks").fetchone()
        if int(count_row["cnt"]) >= max_concurrent:
            return False

        self._conn.execute(
            """
            INSERT INTO locks (target, run_id, pid, acquired_at, heartbeat_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (target, run_id, os.getpid(), now, now),
        )
        self._conn.commit()
        return True

    def heartbeat_lock(self, target: str, run_id: str) -> None:
        self._conn.execute(
            "UPDATE locks SET heartbeat_at = ? WHERE target = ? AND run_id = ?",
            (_utcnow_iso(), target, run_id),
        )
        self._conn.commit()

    def release_lock(self, target: str, run_id: str) -> None:
        self._conn.execute("DELETE FROM locks WHERE target = ? AND run_id = ?", (target, run_id))
        self._conn.commit()

    def active_run_ids(self, *, stale_after_s: float = 300.0) -> set[str]:
        cutoff = datetime.now(UTC) - timedelta(seconds=stale_after_s)
        rows = self._conn.execute("SELECT run_id, pid, heartbeat_at FROM locks").fetchall()
        active: set[str] = set()
        for row in rows:
            hb = datetime.fromisoformat(str(row["heartbeat_at"]))
            if _pid_alive(int(row["pid"])) and hb >= cutoff:
                active.add(str(row["run_id"]))
        return active

    # --- Queries (CLI & dashboard) ---

    def list_runs(self, *, limit: int = 50, target: str | None = None) -> list[dict[str, Any]]:
        if target is not None:
            rows = self._conn.execute(
                "SELECT * FROM runs WHERE target = ? ORDER BY started_at DESC LIMIT ?",
                (target, limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM runs ORDER BY started_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        return dict(row) if row is not None else None

    def get_run_events(self, run_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM run_events WHERE run_id = ? ORDER BY seq ASC",
            (run_id,),
        ).fetchall()
        result: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["payload"] = json.loads(item.pop("payload_json"))
            result.append(item)
        return result

    def get_run_probes(self, run_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM probe_results WHERE run_id = ? ORDER BY id ASC",
            (run_id,),
        ).fetchall()
        result: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["detail"] = json.loads(item.pop("detail_json"))
            item["passed"] = bool(item["passed"])
            result.append(item)
        return result

    def get_run_diff(self, run_id: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT summary_json FROM diffs WHERE run_id = ?", (run_id,)
        ).fetchone()
        if row is None:
            return None
        loaded: dict[str, Any] = json.loads(str(row["summary_json"]))
        return loaded

    def get_proof(self, proof_id: str) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM proofs WHERE proof_id = ?", (proof_id,)).fetchone()
        return dict(row) if row is not None else None

    def latest_passing_point_id(self, target: str) -> str | None:
        row = self._conn.execute(
            """
            SELECT point_id FROM runs
            WHERE target = ? AND verdict = ? AND point_id IS NOT NULL
            ORDER BY started_at DESC LIMIT 1
            """,
            (target, Verdict.PASS.value),
        ).fetchone()
        return str(row["point_id"]) if row is not None else None

    def latest_point_rto_ms(self, target: str) -> float | None:
        row = self._conn.execute(
            """
            SELECT rto_ms FROM runs
            WHERE target = ? AND source_mode = 'point' AND verdict = ? AND rto_ms IS NOT NULL
            ORDER BY started_at DESC LIMIT 1
            """,
            (target, Verdict.PASS.value),
        ).fetchone()
        return float(row["rto_ms"]) if row is not None else None


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True
