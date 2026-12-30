"""Ed25519 + SHA-256 content-addressed, offline-verifiable proof bundles."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

PROOF_SCHEMA_VERSION = "v1"


@dataclass(frozen=True)
class KeyPairInfo:
    private_key_path: Path
    public_key_path: Path
    fingerprint: str


@dataclass(frozen=True)
class ProofBundleInfo:
    proof_id: str
    bundle_dir: Path
    bundle_path: Path
    signature_path: Path
    report_md_path: Path
    report_html_path: Path
    signature_b64: str
    pubkey_fingerprint: str


@dataclass(frozen=True)
class ProofVerification:
    valid: bool
    proof_id: str
    pubkey_fingerprint: str
    reason: str


def canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    """Serialize payload into deterministic canonical JSON UTF-8 bytes."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pubkey_fingerprint(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return sha256_hex(raw)


def generate_keypair(
    private_key_path: Path,
    public_key_path: Path,
    *,
    overwrite: bool = False,
) -> KeyPairInfo:
    """Generate an Ed25519 signing keypair with 0600 permissions on the private key."""
    if not overwrite and (private_key_path.exists() or public_key_path.exists()):
        raise FileExistsError(
            f"Key file already exists ({private_key_path} or {public_key_path}). "
            "Pass --force to overwrite."
        )

    private_key_path.parent.mkdir(parents=True, exist_ok=True)
    public_key_path.parent.mkdir(parents=True, exist_ok=True)

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()

    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    private_key_path.write_bytes(priv_pem)
    os.chmod(private_key_path, 0o600)
    public_key_path.write_bytes(pub_pem)
    os.chmod(public_key_path, 0o644)

    return KeyPairInfo(
        private_key_path=private_key_path,
        public_key_path=public_key_path,
        fingerprint=pubkey_fingerprint(pub),
    )


def load_private_key(path: Path) -> Ed25519PrivateKey:
    loaded = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise TypeError(f"Expected Ed25519 private key in {path}")
    return loaded


def load_public_key(path: Path) -> Ed25519PublicKey:
    loaded = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(loaded, Ed25519PublicKey):
        raise TypeError(f"Expected Ed25519 public key in {path}")
    return loaded


def write_signed_bundle(
    payload: dict[str, Any],
    *,
    proofs_dir: Path,
    private_key_path: Path,
) -> ProofBundleInfo:
    """Hash canonical JSON, sign with Ed25519, and write content-addressed bundle files."""
    full_payload = {"schema_version": PROOF_SCHEMA_VERSION, **payload}
    raw = canonical_json_bytes(full_payload)
    proof_id = sha256_hex(raw)

    priv = load_private_key(private_key_path)
    pub_fp = pubkey_fingerprint(priv.public_key())
    signature = priv.sign(raw)
    sig_b64 = base64.b64encode(signature).decode("ascii")

    bundle_dir = proofs_dir / proof_id
    bundle_dir.mkdir(parents=True, exist_ok=True)
    bundle_path = bundle_dir / "bundle.json"
    sig_path = bundle_dir / "bundle.sig"
    md_path = bundle_dir / "report.md"
    html_path = bundle_dir / "report.html"

    bundle_path.write_bytes(raw)
    sig_path.write_text(sig_b64 + "\n", encoding="utf-8")
    md_path.write_text(render_markdown_report(full_payload, proof_id, pub_fp), encoding="utf-8")
    html_path.write_text(render_html_report(full_payload, proof_id, pub_fp), encoding="utf-8")

    return ProofBundleInfo(
        proof_id=proof_id,
        bundle_dir=bundle_dir,
        bundle_path=bundle_path,
        signature_path=sig_path,
        report_md_path=md_path,
        report_html_path=html_path,
        signature_b64=sig_b64,
        pubkey_fingerprint=pub_fp,
    )


def verify_proof_bundle(
    bundle_path: Path,
    public_key_path: Path,
    *,
    signature_path: Path | None = None,
    expected_proof_id: str | None = None,
) -> ProofVerification:
    """Offline-verify SHA-256 content ID and Ed25519 signature of a proof bundle."""
    if bundle_path.is_dir():
        bundle_dir = bundle_path
        bundle_path = bundle_dir / "bundle.json"
        if signature_path is None:
            signature_path = bundle_dir / "bundle.sig"
        if expected_proof_id is None and len(bundle_dir.name) == 64:
            expected_proof_id = bundle_dir.name
    elif signature_path is None:
        signature_path = bundle_path.with_suffix(".sig")

    if not bundle_path.exists():
        return ProofVerification(False, "", "", f"Bundle file not found: {bundle_path}")
    if not signature_path.exists():
        return ProofVerification(False, "", "", f"Signature file not found: {signature_path}")
    if not public_key_path.exists():
        return ProofVerification(False, "", "", f"Public key file not found: {public_key_path}")

    raw = bundle_path.read_bytes()
    actual_id = sha256_hex(raw)

    try:
        pub = load_public_key(public_key_path)
    except Exception as exc:
        return ProofVerification(False, actual_id, "", f"Invalid public key: {exc}")

    pub_fp = pubkey_fingerprint(pub)

    if expected_proof_id is not None and actual_id != expected_proof_id:
        return ProofVerification(
            False,
            actual_id,
            pub_fp,
            f"Content hash mismatch: expected {expected_proof_id}, got {actual_id}",
        )

    try:
        sig = base64.b64decode(signature_path.read_text(encoding="utf-8").strip(), validate=True)
    except Exception as exc:
        return ProofVerification(False, actual_id, pub_fp, f"Malformed base64 signature: {exc}")

    try:
        pub.verify(sig, raw)
    except InvalidSignature:
        return ProofVerification(False, actual_id, pub_fp, "Ed25519 signature invalid (tampered)")

    return ProofVerification(True, actual_id, pub_fp, "SHA-256 and Ed25519 signature valid")


def render_markdown_report(payload: dict[str, Any], proof_id: str, pub_fp: str) -> str:
    verdict = str(payload.get("verdict", "unknown")).upper()
    timings = payload.get("timings_ms", {})
    pool = payload.get("pool_telemetry", {})
    lines = [
        f"# RehearseOps Proof Report — `{verdict}`",
        "",
        f"- **Proof ID (SHA-256):** `{proof_id}`",
        f"- **Signer Key Fingerprint:** `{pub_fp}`",
        f"- **Run ID:** `{payload.get('run_id')}`",
        f"- **Kind:** `{payload.get('kind')}`",
        f"- **Source Mode:** `{payload.get('source_mode', 'point')}`",
        f"- **Target:** `{payload.get('target')}`",
        f"- **Source Machine:** `{payload.get('source_machine_id')}`",
        f"- **Point ID:** `{payload.get('point_id')}`",
        f"- **Cleanup Verified:** `{payload.get('cleanup_verified')}`",
        f"- **Virtax Build:** `{payload.get('virtax_cluster_version')}`",
        "",
    ]
    offsite_meta = payload.get("offsite_metadata")
    if isinstance(offsite_meta, dict):
        lines.extend(
            [
                "## Offsite Cold-DR Backup Metadata",
                "",
                f"- Backup Kind: `{offsite_meta.get('kind')}`",
                f"- Encrypted: `{offsite_meta.get('encrypted')}`",
                f"- Artifact SHA-256: `{offsite_meta.get('artifact_sha256')}`",
                f"- Artifact Bytes: `{offsite_meta.get('artifact_bytes')}`",
                f"- Snapshot ID: `{offsite_meta.get('snapshot_id')}`",
                f"- Backup Age (s): `{offsite_meta.get('backup_age_seconds')}`",
                "",
            ]
        )
    rto_cmp = payload.get("rto_comparison")
    if isinstance(rto_cmp, dict) and rto_cmp.get("latest_point_rto_ms") is not None:
        lines.extend(
            [
                "## Cold-DR vs Point-Clone RTO",
                "",
                f"- Latest Point-Clone RTO: `{rto_cmp.get('latest_point_rto_ms')} ms`",
                f"- This Offsite Cold-DR RTO: `{rto_cmp.get('this_rto_ms')} ms`",
                f"- Ratio: `{rto_cmp.get('ratio')}x`",
                "",
            ]
        )
    lines.extend(
        [
            "## Timings (ms)",
            "",
            "| Stage | Duration (ms) |",
            "| :--- | ---: |",
        ]
    )
    for key in (
        "capture",
        "copy",
        "boot",
        "airgap",
        "baseline",
        "action",
        "post",
        "teardown",
        "rto",
    ):
        val = timings.get(key)
        if val is not None:
            lines.append(f"| `{key}` | {val:.1f} |")

    lines.extend(
        [
            "",
            "## Pool Telemetry",
            "",
            f"- Used before: `{pool.get('used_before')}` bytes",
            f"- Used after: `{pool.get('used_after')}` bytes",
            f"- Delta: `{pool.get('delta_bytes')}` bytes",
            "",
            "## Air-Gap Verification",
            "",
            "| Check | Expected | Actual | Result |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for item in payload.get("airgap_evidence", []):
        res = "PASS" if item.get("passed") else "FAIL"
        lines.append(
            f"| `{item.get('kind')}:{item.get('target')}` | {item.get('expected')} "
            f"| {item.get('actual')} | **{res}** |"
        )

    sec_items = payload.get("secret_isolation_evidence") or []
    if sec_items:
        lines.extend(
            [
                "",
                "## Secret Isolation Verification (HostService + GuestService)",
                "",
                "| Check | Expected | Actual | Result |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for item in sec_items:
            res = "PASS" if item.get("passed") else "FAIL"
            lines.append(
                f"| `{item.get('kind')}:{item.get('target')}` | {item.get('expected')} "
                f"| {item.get('actual')} | **{res}** |"
            )

    lines.extend(
        [
            "",
            "## Probes",
            "",
            "| Phase | Probe | Kind | Result | Duration (ms) |",
            "| :--- | :--- | :--- | :--- | ---: |",
        ]
    )
    for probe in payload.get("probes", []):
        res = "PASS" if probe.get("passed") else "FAIL"
        lines.append(
            f"| `{probe.get('phase')}` | `{probe.get('name')}` | `{probe.get('kind')}` "
            f"| **{res}** | {float(probe.get('duration_ms', 0.0)):.1f} |"
        )

    diff = payload.get("diff_summary")
    if isinstance(diff, dict):
        lines.extend(
            [
                "",
                "## Upgrade Canary Diff Summary",
                "",
                f"- Files added: `{len(diff.get('fs_added', []))}`",
                f"- Files removed: `{len(diff.get('fs_removed', []))}`",
                f"- Files modified: `{len(diff.get('fs_modified', []))}`",
                f"- Ports added: `{diff.get('ports_added', [])}`",
                f"- Ports removed: `{diff.get('ports_removed', [])}`",
                f"- HTTP latency delta (%): `{diff.get('http_latency_delta_pct')}`",
                f"- Probe regressions: `{diff.get('probe_regressions', [])}`",
            ]
        )

    return "\n".join(lines) + "\n"


def render_html_report(payload: dict[str, Any], proof_id: str, pub_fp: str) -> str:
    md_text = render_markdown_report(payload, proof_id, pub_fp)
    verdict = str(payload.get("verdict", "unknown")).upper()
    badge_color = "#10b981" if verdict == "PASS" else "#ef4444"
    escaped = html.escape(md_text)
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>RehearseOps Proof {html.escape(proof_id[:12])}</title>"
        "<style>body{font-family:ui-monospace,monospace;background:#0b1020;color:#e5e7eb;"
        "padding:2rem;line-height:1.5}pre{background:#111827;padding:1.5rem;"
        "border-radius:10px;overflow-x:auto;border:1px solid #1f2937}"
        f".badge{{display:inline-block;padding:.25rem .75rem;border-radius:999px;"
        f"background:{badge_color};color:#052e16;font-weight:700}}</style></head>"
        f"<body><span class='badge'>{html.escape(verdict)}</span>"
        f"<h1>RehearseOps Signed Proof</h1><pre>{escaped}</pre></body></html>\n"
    )
