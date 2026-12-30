"""Tests for the hardened local FastAPI dashboard and JSON API."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi.testclient import TestClient

from rehearseops.config import (
    CanaryPolicy,
    ClusterConfig,
    FsSha256Probe,
    HttpProbe,
    OffsiteConfig,
    RehearseOpsConfig,
    SigningConfig,
    TargetConfig,
)
from rehearseops.db import StateStore
from rehearseops.engine import execute_drill, execute_offsite_drill
from rehearseops.fake import FakeVirtaxAdapter
from rehearseops.models import RunKind
from rehearseops.proofs import generate_keypair
from rehearseops.web.app import create_app


def _make_cfg(tmp_path: Path) -> RehearseOpsConfig:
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
                probes=[
                    HttpProbe(name="api-health", url="http://127.0.0.1:8000/health"),
                    FsSha256Probe(
                        name="marker", path="/etc/rehearseops-marker", expected_sha256=marker_sha
                    ),
                ],
                canary=CanaryPolicy(watch_paths=["/app"], watch_ports=True),
            )
        ],
    )


async def test_dashboard_pages_security_headers_and_downloads(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    adapter = FakeVirtaxAdapter()
    adapter.seed_prod_machine()

    with StateStore(cfg.db_path) as store:
        outcome = await execute_drill(
            adapter,
            store,
            cfg,
            cfg.targets[0],
            kind=RunKind.CANARY,
            canary_command=["sh", "-c", "psql -f migrate_v2_good.sql"],
        )

    assert outcome.proof is not None
    app = create_app(cfg, adapter_factory=lambda _: adapter)
    client = TestClient(app)

    # Overview + strict security headers
    res = client.get("/")
    assert res.status_code == 200
    assert "script-src 'none'" in res.headers["content-security-policy"]
    assert res.headers["x-frame-options"] == "DENY"
    assert res.headers["x-content-type-options"] == "nosniff"
    assert outcome.run_id in res.text
    assert "VERIFIED" in res.text

    # Run detail + Ed25519 badge + diff viewer
    detail = client.get(f"/runs/{outcome.run_id}")
    assert detail.status_code == 200
    assert "SIGNATURE VALID" in detail.text
    assert "/app/v2.marker" in detail.text

    # Proof download + traversal blocked
    dl = client.get(f"/proofs/{outcome.proof.proof_id}/bundle.json")
    assert dl.status_code == 200
    traversal = client.get(f"/proofs/{outcome.proof.proof_id}/../sign.key")
    assert traversal.status_code == 404

    # Points page
    pts = client.get("/points")
    assert pts.status_code == 200
    assert "Managed Points" in pts.text

    # JSON API
    assert client.get("/api/health").json()["status"] == "ok"
    assert len(client.get("/api/runs").json()["runs"]) == 1
    assert client.get(f"/api/proofs/{outcome.proof.proof_id}").json()["valid"] is True

    # Cross-site POST rejected
    csrf = client.post(
        "/actions/reap",
        headers={"Sec-Fetch-Site": "cross-site"},
        follow_redirects=False,
    )
    assert csrf.status_code == 403

    # Same-origin trigger verify succeeds and redirects
    trig = client.post(
        "/actions/verify",
        data={"target": "demo-pg"},
        headers={"Sec-Fetch-Site": "same-origin"},
        follow_redirects=False,
    )
    assert trig.status_code == 303
    assert trig.headers["location"].startswith("/runs/verify-")


async def test_dashboard_renders_offsite_badges_and_rto_comparison(tmp_path: Path) -> None:
    dump = tmp_path / "backup.sql"
    dump.write_bytes(b"SELECT 1;\n")
    cfg = _make_cfg(tmp_path)
    cfg.targets[0].offsite = OffsiteConfig(
        kind="pg_dump_file",
        backup_path=dump,
        restore_cmd=["sh", "-c", "echo restored"],
    )
    adapter = FakeVirtaxAdapter()
    adapter.seed_prod_machine()

    with StateStore(cfg.db_path) as store:
        await execute_drill(adapter, store, cfg, cfg.targets[0], kind=RunKind.VERIFY)
        offsite_out = await execute_offsite_drill(adapter, store, cfg, cfg.targets[0])

    app = create_app(cfg, adapter_factory=lambda _: adapter)
    client = TestClient(app)

    overview = client.get("/")
    assert overview.status_code == 200
    assert "Median Point RTO" in overview.text
    assert "Median Cold-DR RTO" in overview.text
    assert "OFFSITE" in overview.text
    assert "POINT" in overview.text

    detail = client.get(f"/runs/{offsite_out.run_id}")
    assert detail.status_code == 200
    assert "Offsite Cold-DR Backup Metadata" in detail.text
    assert "Cold-DR vs Point-Clone RTO" in detail.text
    assert "pg_dump_file" in detail.text

    api_detail = client.get(f"/api/runs/{offsite_out.run_id}").json()
    assert api_detail["source_mode"] == "offsite"
    assert api_detail["offsite_meta"]["kind"] == "pg_dump_file"
    assert api_detail["rto_comparison"]["ratio"] is not None
