"""Tests for Ed25519 + SHA-256 content-addressed proof bundles."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from rehearseops.proofs import (
    generate_keypair,
    verify_proof_bundle,
    write_signed_bundle,
)


def test_keygen_permissions_and_overwrite_guard(tmp_path: Path) -> None:
    priv = tmp_path / "keys" / "sign.key"
    pub = tmp_path / "keys" / "sign.pub"
    info = generate_keypair(priv, pub)
    assert len(info.fingerprint) == 64
    assert stat.S_IMODE(priv.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        generate_keypair(priv, pub)
    generate_keypair(priv, pub, overwrite=True)


def test_sign_verify_and_tamper_detection(tmp_path: Path) -> None:
    priv = tmp_path / "sign.key"
    pub = tmp_path / "sign.pub"
    other_priv = tmp_path / "other.key"
    other_pub = tmp_path / "other.pub"
    generate_keypair(priv, pub)
    generate_keypair(other_priv, other_pub)

    bundle = write_signed_bundle(
        {
            "run_id": "verify-1",
            "kind": "verify",
            "target": "demo-app",
            "verdict": "pass",
            "timings_ms": {"capture": 12.0, "boot": 95.0, "rto": 140.0},
            "pool_telemetry": {"used_before": 100, "used_after": 104, "delta_bytes": 4},
            "airgap_evidence": [
                {
                    "kind": "tcp",
                    "target": "1.1.1.1:443",
                    "expected": "blocked",
                    "actual": "blocked",
                    "passed": True,
                }
            ],
            "probes": [
                {
                    "phase": "baseline",
                    "name": "ok",
                    "kind": "exec",
                    "passed": True,
                    "duration_ms": 5.0,
                }
            ],
            "cleanup_verified": True,
        },
        proofs_dir=tmp_path / "proofs",
        private_key_path=priv,
    )
    assert bundle.report_md_path.exists()
    assert bundle.report_html_path.exists()

    ok = verify_proof_bundle(bundle.bundle_dir, pub)
    assert ok.valid is True
    assert ok.proof_id == bundle.proof_id

    # Wrong public key rejected
    wrong = verify_proof_bundle(bundle.bundle_dir, other_pub)
    assert wrong.valid is False

    # Flip 1 byte in bundle.json -> rejected
    raw = bytearray(bundle.bundle_path.read_bytes())
    raw[10] ^= 0x01
    bundle.bundle_path.write_bytes(bytes(raw))
    tampered = verify_proof_bundle(bundle.bundle_dir, pub)
    assert tampered.valid is False
    assert "mismatch" in tampered.reason.lower() or "invalid" in tampered.reason.lower()
