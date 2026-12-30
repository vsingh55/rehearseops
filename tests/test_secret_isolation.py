"""Tests for fork-safe HostService + GuestService secret isolation (T1-B)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from fastapi.testclient import TestClient

from rehearseops.config import (
    ClusterConfig,
    FsSha256Probe,
    HttpProbe,
    RehearseOpsConfig,
    SecretIsolationPolicy,
    SigningConfig,
    TargetConfig,
)
from rehearseops.db import StateStore
from rehearseops.engine import execute_drill
from rehearseops.fake import FakeFaults, FakeVirtaxAdapter
from rehearseops.models import RunKind, Verdict
from rehearseops.proofs import generate_keypair, verify_proof_bundle
from rehearseops.web.app import create_app


def _make_sec_cfg(tmp_path: Path) -> RehearseOpsConfig:
    priv = tmp_path / "keys" / "sign.key"
    pub = tmp_path / "keys" / "sign.pub"
    generate_keypair(priv, pub)
    marker_sha = hashlib.sha256(b"rehearseops-ok\n").hexdigest()
    return RehearseOpsConfig(
        db_path=tmp_path / "state.db",
        cluster=ClusterConfig(pool_min_free_bytes=1024),
        signing=SigningConfig(key_path=priv, public_key_path=pub, proofs_dir=tmp_path / "proofs"),
        targets=[
            TargetConfig(
                name="demo-pg",
                machine="demo-app",
                kind="postgres",
                secret_isolation=SecretIsolationPolicy(
                    verify_enabled=True,
                    broker_url="http://169.254.170.2/lease",
                    expect_denied_status=403,
                    expect_denied_error="EPHEMERAL_CLONE_DENIED",
                    forbidden_paths=["/run/rehearseops/lease.json"],
                    expect_scrub_receipt="/run/rehearseops/scrub-receipt.json",
                ),
                probes=[
                    HttpProbe(name="api-health", url="http://127.0.0.1:8000/health"),
                    FsSha256Probe(
                        name="marker", path="/etc/rehearseops-marker", expected_sha256=marker_sha
                    ),
                ],
            )
        ],
    )


async def test_secret_isolation_pass_signed_and_dashboard(tmp_path: Path) -> None:
    cfg = _make_sec_cfg(tmp_path)
    adapter = FakeVirtaxAdapter()
    adapter.base_files["/run/rehearseops/scrub-receipt.json"] = json.dumps(
        {
            "moment": "after-start-from-point",
            "machine_id": "mch_clone_test",
            "removed_count": 1,
        }
    ).encode("utf-8")
    adapter.seed_prod_machine()

    with StateStore(cfg.db_path) as store:
        outcome = await execute_drill(adapter, store, cfg, cfg.targets[0], kind=RunKind.VERIFY)

    assert outcome.verdict == Verdict.PASS
    assert len(outcome.secret_isolation_checks) == 3
    assert all(c.passed for c in outcome.secret_isolation_checks)
    assert outcome.proof is not None
    assert verify_proof_bundle(outcome.proof.bundle_dir, cfg.signing.public_key_path).valid is True

    bundle = json.loads(outcome.proof.bundle_path.read_text(encoding="utf-8"))
    assert len(bundle["secret_isolation_evidence"]) == 3
    assert "Secret Isolation Verification" in outcome.proof.report_md_path.read_text(
        encoding="utf-8"
    )

    client = TestClient(create_app(cfg, adapter_factory=lambda _: adapter))
    overview = client.get("/")
    assert overview.status_code == 200
    assert "Secret Isolation" in overview.text
    assert "VERIFIED" in overview.text

    detail = client.get(f"/runs/{outcome.run_id}")
    assert detail.status_code == 200
    assert "Fork-Safe Secret Isolation Matrix" in detail.text
    assert "EPHEMERAL_CLONE_DENIED" in detail.text


async def test_secret_leak_aborts_before_canary_and_cleans_up(tmp_path: Path) -> None:
    cfg = _make_sec_cfg(tmp_path)
    adapter = FakeVirtaxAdapter(faults=FakeFaults(secret_leak=True))
    adapter.base_files["/run/rehearseops/scrub-receipt.json"] = json.dumps(
        {"moment": "after-start-from-point", "removed_count": 1}
    ).encode("utf-8")
    adapter.seed_prod_machine()

    with StateStore(cfg.db_path) as store:
        outcome = await execute_drill(
            adapter,
            store,
            cfg,
            cfg.targets[0],
            kind=RunKind.CANARY,
            canary_command=["echo", "should-never-run"],
        )

    assert outcome.verdict == Verdict.FAIL
    assert outcome.error is not None and "SECRET_LEAK" in outcome.error
    assert outcome.baseline_probes == []
    assert outcome.cleanup_verified is True
    assert adapter.created_ephemeral_count == adapter.removed_ephemeral_count
    assert not any("should-never-run" in " ".join(cmd) for _, cmd in adapter.exec_calls)


async def test_inherited_lease_file_present_fails_secret_isolation(tmp_path: Path) -> None:
    cfg = _make_sec_cfg(tmp_path)
    adapter = FakeVirtaxAdapter()
    # Simulate missing scrub hook leaving parent lease behind!
    adapter.base_files["/run/rehearseops/lease.json"] = b'{"token":"rxlease_parent"}'
    adapter.seed_prod_machine()

    with StateStore(cfg.db_path) as store:
        outcome = await execute_drill(adapter, store, cfg, cfg.targets[0], kind=RunKind.VERIFY)

    assert outcome.verdict == Verdict.FAIL
    assert outcome.error is not None and "SECRET_LEAK" in outcome.error
    assert any(
        c.kind == "inherited_file" and c.actual == "present" and not c.passed
        for c in outcome.secret_isolation_checks
    )
    assert any(
        c.kind == "scrub_receipt" and c.actual == "missing" and not c.passed
        for c in outcome.secret_isolation_checks
    )
    assert outcome.cleanup_verified is True
