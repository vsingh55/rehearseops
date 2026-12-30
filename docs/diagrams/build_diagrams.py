#!/usr/bin/env python3
# ruff: noqa: E501, RUF001
"""Generate dark-themed, high-contrast vector architecture diagrams for RehearseOps (stdlib only).

Outputs 3 XML-validated SVGs into docs/diagrams/:
  1. rehearseops-architecture.svg    - Full system topology, isolation gates, and proof pipeline
  2. rehearseops-isolation-flows.svg - 4 animated live-verified flows (Verify, Canary, Cold-DR, T1-B)
  3. rehearseops-lifecycle.svg       - Crash-safe state machine, teardown order, and reaper guardrails

Design rules:
  - Explicit width/height matching viewBox so browsers/GitHub render true natural dimensions.
  - High-contrast text (#f8fafc / #e2e8f0 / #cbd5e1 on #0b1120-#1e293b plates), >= 11px body text.
  - All connectors and animated dots are drawn BEFORE opaque boxes and label pills.
  - Zero real cloud public IPs, tokens, or secrets appear in outputs.
"""

from __future__ import annotations

import pathlib
import xml.etree.ElementTree as ET

OUT_DIR = pathlib.Path(__file__).resolve().parent


def _defs(prefix: str) -> str:
    return f"""  <defs>
    <linearGradient id="{prefix}bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0b1120"/>
      <stop offset="100%" stop-color="#0f172a"/>
    </linearGradient>
    <marker id="{prefix}arrowSky" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 0 L 10 5 L 0 10 z" fill="#38bdf8"/>
    </marker>
    <marker id="{prefix}arrowIndigo" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 0 L 10 5 L 0 10 z" fill="#818cf8"/>
    </marker>
    <marker id="{prefix}arrowEmerald" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 0 L 10 5 L 0 10 z" fill="#34d399"/>
    </marker>
    <marker id="{prefix}arrowAmber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 0 L 10 5 L 0 10 z" fill="#fbbf24"/>
    </marker>
    <marker id="{prefix}arrowRose" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 0 L 10 5 L 0 10 z" fill="#fb7185"/>
    </marker>
    <marker id="{prefix}arrowSlate" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 0 L 10 5 L 0 10 z" fill="#cbd5e1"/>
    </marker>
  </defs>"""


def build_architecture_svg() -> str:
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="1340" height="824" viewBox="0 0 1340 824" font-family="Inter, ui-sans-serif, system-ui, sans-serif">
{_defs("a_")}
  <rect width="1340" height="824" rx="16" fill="url(#a_bg)"/>
  <text x="40" y="44" fill="#f8fafc" font-size="25" font-weight="700">RehearseOps — Full System Architecture (Virtax 0.1.27)</text>
  <text x="40" y="69" fill="#cbd5e1" font-size="13.5" font-weight="500">CoW Live Point Clones (9.24s p50) • Encrypted Offsite Cold-DR (14.16s) • Empirical eBPF Air-Gap • Hosted.WhoIs + Guest Scrub • Ed25519 Proofs</text>

  <!-- === Outer Virtax Cluster Container (drawn FIRST so internal arrows stay visible!) === -->
  <rect x="504" y="96" width="796" height="534" rx="14" fill="#0f172a" stroke="#10b981" stroke-width="2.2"/>
  <text x="526" y="124" fill="#a7f3d0" font-size="14" font-weight="700">VIRTAX 0.1.27 CLUSTER — SINGLE-NODE NESTED KVM (Ubuntu 24.04 • DKMS ABI 2 • 48 GiB Pool)</text>
  <text x="526" y="143" fill="#cbd5e1" font-size="11.5">Control (:7400) • Worker (eBPF data plane + overlay) • Ingress (:7480) • Zero SSH keys or custom agents baked in</text>

  <!-- === Connectors (drawn BEFORE inner opaque boxes/pills) === -->
  <!-- Orchestrator -> Virtax Cluster -->
  <path d="M 384 192 L 502 192" stroke="#38bdf8" stroke-width="2.6" fill="none" marker-end="url(#a_arrowSky)"/>
  <!-- Orchestrator -> SQLite/Dashboard (left gutter) -->
  <path d="M 82 288 L 82 329 L 212 329 L 212 652" stroke="#818cf8" stroke-width="1.8" stroke-dasharray="5,4" fill="none" marker-end="url(#a_arrowIndigo)"/>
  <!-- Offsite -> Sandbox (wide gutter with pill!) -->
  <path d="M 384 534 L 528 534" stroke="#fbbf24" stroke-width="2.5" stroke-dasharray="6,4" fill="none" marker-end="url(#a_arrowAmber)"/>
  <!-- Prod -> Point (CoW capture) -->
  <path d="M 696 288 L 696 314" stroke="#38bdf8" stroke-width="2.5" fill="none" marker-end="url(#a_arrowSky)"/>
  <!-- Prod -> Broker (200 OK prod lease) -->
  <path d="M 872 204 L 930 204" stroke="#34d399" stroke-width="2.4" fill="none" marker-end="url(#a_arrowEmerald)"/>
  <!-- Local Registry -> Broker -->
  <path d="M 1106 316 L 1106 290" stroke="#cbd5e1" stroke-width="1.8" stroke-dasharray="5,4" fill="none" marker-end="url(#a_arrowSlate)"/>
  <!-- Point -> Sandbox (CoW disks) -->
  <path d="M 696 396 L 696 424" stroke="#818cf8" stroke-width="2.6" fill="none" marker-end="url(#a_arrowIndigo)"/>
  <!-- Sandbox -> Broker (403 DENIED, clean vertical gutter at x=902!) -->
  <path d="M 872 478 L 902 478 L 902 258 L 930 258" stroke="#fb7185" stroke-width="2.3" stroke-dasharray="5,4" fill="none" marker-end="url(#a_arrowRose)"/>
  <!-- Sandbox -> Blocked External Box -->
  <path d="M 872 532 L 1034 532" stroke="#fb7185" stroke-width="2.2" stroke-dasharray="4,4" fill="none" marker-end="url(#a_arrowRose)"/>
  <!-- Sandbox -> Teardown -->
  <path d="M 696 612 L 696 650" stroke="#cbd5e1" stroke-width="2.3" fill="none" marker-end="url(#a_arrowSlate)"/>
  <!-- Teardown -> SQLite/Dashboard -->
  <path d="M 528 714 L 386 714" stroke="#38bdf8" stroke-width="2.4" fill="none" marker-end="url(#a_arrowSky)"/>
  <!-- Teardown -> Proof Bundle (cleanup_verified included in signed bundle!) -->
  <path d="M 872 714 L 926 714" stroke="#34d399" stroke-width="2.4" fill="none" marker-end="url(#a_arrowEmerald)"/>

  <!-- === Top-Left: RehearseOps Runner === -->
  <rect x="40" y="96" width="344" height="192" rx="12" fill="#0f172a" stroke="#38bdf8" stroke-width="2.2"/>
  <text x="58" y="124" fill="#bae6fd" font-size="13.5" font-weight="700">REHEARSEOPS RUNNER (Python 3.15 + SDK)</text>
  <rect x="58" y="138" width="308" height="32" rx="6" fill="#1e293b"/>
  <text x="70" y="159" fill="#f8fafc" font-size="12">CLI: verify • canary • reap • retention • serve</text>
  <rect x="58" y="176" width="308" height="32" rx="6" fill="#1e293b"/>
  <text x="70" y="197" fill="#f8fafc" font-size="12">Admission Guard: pool &lt;85%, alive workers ≥1</text>
  <rect x="58" y="214" width="308" height="32" rx="6" fill="#1e293b"/>
  <text x="70" y="235" fill="#f8fafc" font-size="12">ClusterAdapter Protocol (Live + FakeVirtax)</text>
  <rect x="58" y="252" width="308" height="24" rx="6" fill="#062c22"/>
  <text x="70" y="268" fill="#a7f3d0" font-size="11.5" font-weight="600">Ed25519 Key (0600) • Policy YAML (Pydantic v2)</text>

  <!-- === Mid-Left: Offsite Cold-DR Staging === -->
  <rect x="40" y="370" width="344" height="242" rx="12" fill="#0f172a" stroke="#fbbf24" stroke-width="2.2"/>
  <text x="58" y="398" fill="#fde68a" font-size="13.5" font-weight="700">OPTIONAL OFFSITE COLD-DR (--source offsite)</text>
  <text x="58" y="418" fill="#cbd5e1" font-size="11.5">Restore VM NEVER holds cloud / S3 credentials</text>
  <rect x="58" y="432" width="308" height="38" rx="6" fill="#1e293b"/>
  <text x="70" y="456" fill="#f8fafc" font-size="12">• pg_dump_file (plain local SQL dump)</text>
  <rect x="58" y="476" width="308" height="44" rx="6" fill="#1e293b"/>
  <text x="70" y="496" fill="#f8fafc" font-size="12">• pg_dump_encrypted (AES-256-CBC / PBKDF2)</text>
  <text x="70" y="512" fill="#fde68a" font-size="11">  key via 0600 file • EXIT-trapped shred</text>
  <rect x="58" y="526" width="308" height="38" rx="6" fill="#1e293b"/>
  <text x="70" y="550" fill="#f8fafc" font-size="12">• restic_repo (local / S3 / GCS / B2 / SFTP)</text>
  <rect x="58" y="570" width="308" height="28" rx="6" fill="#1c1917" stroke="#fbbf24" stroke-width="1"/>
  <text x="70" y="589" fill="#fef3c7" font-size="11.5" font-weight="600">SHA-256 verified BEFORE allocating VM disks</text>

  <!-- === Main Container Contents: Virtax Cluster === -->

  <!-- Prod MicroVM -->
  <rect x="528" y="158" width="344" height="130" rx="10" fill="#111c2d" stroke="#38bdf8" stroke-width="1.8"/>
  <text x="544" y="182" fill="#bae6fd" font-size="13" font-weight="700">PRODUCTION MICROVM (role=prod)</text>
  <text x="544" y="204" fill="#f8fafc" font-size="12">• Postgres 16 + HTTP API (10,000 rows, v1)</text>
  <text x="544" y="224" fill="#f8fafc" font-size="12">• egress = True (public net reachable)</text>
  <text x="544" y="244" fill="#a7f3d0" font-size="12">• GuestService: rehearseops-scrub attached</text>
  <text x="544" y="264" fill="#cbd5e1" font-size="11.5">• /run/rehearseops/lease.json kept intact</text>
  <rect x="770" y="167" width="88" height="22" rx="11" fill="#064e3b"/>
  <text x="814" y="182" text-anchor="middle" fill="#a7f3d0" font-size="10.5" font-weight="700">UNTOUCHED</text>

  <!-- HostService Broker -->
  <rect x="932" y="158" width="348" height="130" rx="10" fill="#1e293b" stroke="#34d399" stroke-width="1.8"/>
  <text x="948" y="182" fill="#a7f3d0" font-size="13" font-weight="700">HOST EXTENSION LAYER (Static Go)</text>
  <text x="948" y="204" fill="#f8fafc" font-size="12">• rehearseops-broker @ 169.254.170.2:80</text>
  <text x="948" y="224" fill="#f8fafc" font-size="12">• Calls Hosted.WhoIs(remoteIP) via worker.sock</text>
  <text x="948" y="246" fill="#34d399" font-size="11.5" font-weight="600">  prod → 200 OK (HMAC rxlease_…)</text>
  <text x="948" y="266" fill="#fb7185" font-size="11.5" font-weight="600">  ephemeral clone → 403 DENIED (or sandbox)</text>

  <!-- Local OCI Registry -->
  <rect x="932" y="316" width="348" height="80" rx="10" fill="#1e293b" stroke="#64748b" stroke-width="1.4"/>
  <text x="948" y="340" fill="#e2e8f0" font-size="12.5" font-weight="700">LOCAL OCI v2 REGISTRY (127.0.0.1:5000)</text>
  <text x="948" y="361" fill="#cbd5e1" font-size="11.5">• rehearseops-broker (7.2 MB • CGO_ENABLED=0)</text>
  <text x="948" y="381" fill="#cbd5e1" font-size="11.5">• rehearseops-scrub (6.4 MB • after-start-from-point)</text>

  <!-- CoW Point & Disks -->
  <rect x="528" y="316" width="344" height="80" rx="10" fill="#1e1b4b" stroke="#818cf8" stroke-width="1.8"/>
  <text x="544" y="340" fill="#c7d2fe" font-size="13" font-weight="700">CoW POINT + ALL ATTACHED DISKS</text>
  <text x="544" y="361" fill="#f8fafc" font-size="12">• Live RAM + PG16 capture: 604 ms p50</text>
  <text x="544" y="381" fill="#e0e7ff" font-size="11.5">• disk.copy (boot + data): 634 ms • 320 MiB delta</text>

  <!-- Ephemeral Air-Gapped Sandbox -->
  <rect x="528" y="426" width="344" height="186" rx="10" fill="#172033" stroke="#fb7185" stroke-width="2.2"/>
  <text x="544" y="450" fill="#fecdd3" font-size="13" font-weight="700">AIR-GAPPED SANDBOX (egress = False)</text>
  <text x="544" y="468" fill="#cbd5e1" font-size="11">Isolated Net • labels: managed=true, ephemeral=true</text>
  <rect x="544" y="478" width="312" height="28" rx="5" fill="#0f172a" stroke="#38bdf8" stroke-width="1"/>
  <text x="556" y="497" fill="#bae6fd" font-size="11.5" font-weight="600">Gate 1: eBPF Air-Gap (5/5 blocked + lo OK)</text>
  <rect x="544" y="512" width="312" height="28" rx="5" fill="#0f172a" stroke="#fb7185" stroke-width="1"/>
  <text x="556" y="531" fill="#fecdd3" font-size="11.5" font-weight="600">Gate 2: Secret Scrub + 403 Lease Check (3/3)</text>
  <rect x="544" y="546" width="312" height="28" rx="5" fill="#0f172a" stroke="#34d399" stroke-width="1"/>
  <text x="556" y="565" fill="#a7f3d0" font-size="11.5" font-weight="600">Gate 3: Probes (HTTP, SQL, SHA-256, ports)</text>
  <rect x="544" y="580" width="312" height="24" rx="5" fill="#0f172a" stroke="#818cf8" stroke-width="1"/>
  <text x="556" y="596" fill="#e0e7ff" font-size="11.5">Canary: cmd → Post Probes → Diff (fs/SQL/Δ%)</text>

  <!-- Blocked External Box -->
  <rect x="1038" y="482" width="242" height="100" rx="10" fill="#2a1019" stroke="#fb7185" stroke-width="1.8" stroke-dasharray="5,4"/>
  <text x="1159" y="508" text-anchor="middle" fill="#fecdd3" font-size="12.5" font-weight="700">BLOCKED BY eBPF</text>
  <text x="1159" y="530" text-anchor="middle" fill="#ffe4e6" font-size="11.5">✗ Internet HTTP / TCP (:80, :443)</text>
  <text x="1159" y="549" text-anchor="middle" fill="#ffe4e6" font-size="11.5">✗ External DNS (1.1.1.1:53)</text>
  <text x="1159" y="568" text-anchor="middle" fill="#ffe4e6" font-size="11.5">✗ Prod MicroVM IP (:5432)</text>

  <!-- Connector Pills (ZERO overlap!) -->
  <rect x="396" y="176" width="94" height="32" rx="8" fill="#0b1120" stroke="#38bdf8" stroke-width="1.2"/>
  <text x="443" y="190" text-anchor="middle" fill="#bae6fd" font-size="10.5" font-weight="600">gRPC API</text>
  <text x="443" y="203" text-anchor="middle" fill="#cbd5e1" font-size="10">exec + fs</text>

  <rect x="394" y="514" width="98" height="40" rx="8" fill="#0b1120" stroke="#fbbf24" stroke-width="1.3"/>
  <text x="443" y="531" text-anchor="middle" fill="#fde68a" font-size="10.5" font-weight="700">fs.write()</text>
  <text x="443" y="546" text-anchor="middle" fill="#fef3c7" font-size="10">cipher + 0600</text>

  <rect x="875" y="193" width="54" height="22" rx="11" fill="#064e3b" stroke="#34d399" stroke-width="1.2"/>
  <text x="902" y="208" text-anchor="middle" fill="#a7f3d0" font-size="10.5" font-weight="700">200 OK</text>

  <rect x="910" y="467" width="84" height="22" rx="11" fill="#4c0519" stroke="#fb7185" stroke-width="1.2"/>
  <text x="952" y="482" text-anchor="middle" fill="#fecdd3" font-size="10.5" font-weight="700">403 DENIED</text>

  <rect x="916" y="521" width="92" height="22" rx="11" fill="#4c0519" stroke="#fb7185" stroke-width="1.2"/>
  <text x="962" y="536" text-anchor="middle" fill="#fecdd3" font-size="10.5" font-weight="700">5/5 BLOCKED</text>

  <!-- === Bottom Row: State/UI, Teardown, Proof Bundle === -->
  <rect x="40" y="652" width="344" height="128" rx="12" fill="#0f172a" stroke="#38bdf8" stroke-width="2"/>
  <text x="58" y="680" fill="#bae6fd" font-size="13.5" font-weight="700">SQLITE WAL + LOCAL DASHBOARD</text>
  <text x="58" y="704" fill="#f8fafc" font-size="12">• 127.0.0.1:8787 (FastAPI + Jinja2 + SVG)</text>
  <text x="58" y="725" fill="#f8fafc" font-size="12">• Strict CSP: script-src 'none', zero CDN</text>
  <text x="58" y="746" fill="#cbd5e1" font-size="11.5">• KPIs: Point vs Cold-DR RTO, Air-Gap,</text>
  <text x="58" y="764" fill="#cbd5e1" font-size="11.5">  Secret Isolation, Orphans, JSON API</text>

  <rect x="528" y="652" width="344" height="128" rx="12" fill="#1e293b" stroke="#cbd5e1" stroke-width="1.8"/>
  <text x="546" y="680" fill="#f8fafc" font-size="13.5" font-weight="700">TEARDOWN &amp; REAPER (CRASH-SAFE)</text>
  <text x="546" y="704" fill="#f8fafc" font-size="12">• finally: machine → disks → network</text>
  <text x="546" y="725" fill="#f8fafc" font-size="12">• SIGKILL tested: reap clears exact 3</text>
  <text x="546" y="746" fill="#a7f3d0" font-size="11.5" font-weight="600">• Guard: managed=true &amp; ephemeral=true</text>
  <text x="546" y="764" fill="#cbd5e1" font-size="11.5">• GFS retention keeps latest passing Point</text>

  <rect x="928" y="652" width="372" height="128" rx="12" fill="#062c22" stroke="#34d399" stroke-width="2"/>
  <text x="946" y="680" fill="#a7f3d0" font-size="13.5" font-weight="700">TAMPER-EVIDENT PROOF BUNDLE</text>
  <text x="946" y="704" fill="#ecfdf5" font-size="12">• bundle.json (canonical SHA-256 ID)</text>
  <text x="946" y="725" fill="#ecfdf5" font-size="12">• bundle.sig (Ed25519) + report.md/.html</text>
  <text x="946" y="746" fill="#a7f3d0" font-size="11.5" font-weight="600">• Offline verify-proof (zero Virtax access)</text>
  <text x="946" y="764" fill="#cbd5e1" font-size="11.5">• 1-byte flip → INVALID / TAMPERED</text>

  <text x="40" y="804" fill="#94a3b8" font-size="11.5">Generated by docs/diagrams/build_diagrams.py • Single-host Point ≠ offsite DR — pair with --source offsite for 3-2-1 recovery proof.</text>
</svg>
"""


def build_isolation_flows_svg() -> str:
    return """<svg xmlns="http://www.w3.org/2000/svg" width="1220" height="532" viewBox="0 0 1220 532" font-family="Inter, ui-sans-serif, system-ui, sans-serif">
  <defs>
    <linearGradient id="tf_bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0b1120"/>
      <stop offset="100%" stop-color="#0f172a"/>
    </linearGradient>
    <filter id="dotGlow" x="-100%" y="-100%" width="300%" height="300%">
      <feGaussianBlur stdDeviation="2.5" result="b"/>
      <feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>
    </filter>
  </defs>

  <rect width="1220" height="532" rx="16" fill="url(#tf_bg)"/>
  <text x="40" y="44" fill="#f8fafc" font-size="24" font-weight="700">RehearseOps — 4 Live-Verified Execution &amp; Isolation Flows</text>
  <text x="40" y="68" fill="#cbd5e1" font-size="13" font-weight="500">Measured on GCP nested KVM (Virtax 0.1.26 / 0.1.27) against live Postgres 16 + HTTP API (10,000 rows)</text>

  <!-- Animated flow tracks (drawn BEHIND node cards) -->
  <path id="f1" d="M 190 148 L 1030 148" stroke="#38bdf8" stroke-width="2.6" stroke-opacity="0.7" fill="none"/>
  <circle r="4.5" fill="#38bdf8" filter="url(#dotGlow)"><animateMotion dur="3.6s" repeatCount="indefinite"><mpath href="#f1"/></animateMotion></circle>

  <path id="f2" d="M 190 248 L 1030 248" stroke="#fb7185" stroke-width="2.6" stroke-opacity="0.7" fill="none"/>
  <circle r="4.5" fill="#fb7185" filter="url(#dotGlow)"><animateMotion dur="4.0s" repeatCount="indefinite"><mpath href="#f2"/></animateMotion></circle>

  <path id="f3" d="M 190 348 L 1030 348" stroke="#fbbf24" stroke-width="2.6" stroke-opacity="0.7" fill="none"/>
  <circle r="4.5" fill="#fbbf24" filter="url(#dotGlow)"><animateMotion dur="4.4s" repeatCount="indefinite"><mpath href="#f3"/></animateMotion></circle>

  <path id="f4" d="M 190 448 L 1030 448" stroke="#34d399" stroke-width="2.6" stroke-opacity="0.7" fill="none"/>
  <circle r="4.5" fill="#34d399" filter="url(#dotGlow)"><animateMotion dur="3.2s" repeatCount="indefinite"><mpath href="#f4"/></animateMotion></circle>

  <!-- Row 1: Point Verify -->
  <text x="40" y="112" fill="#bae6fd" font-size="13" font-weight="700">1. POINT VERIFY DRILL — 9.24s p50 RTO (10/10 PASS, 320 MiB CoW delta)</text>
  <rect x="40" y="122" width="180" height="52" rx="8" fill="#1e293b" stroke="#38bdf8" stroke-width="1.6"/>
  <text x="130" y="145" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="600">Prod MicroVM</text>
  <text x="130" y="162" text-anchor="middle" fill="#cbd5e1" font-size="11">egress=True • PG16</text>

  <rect x="275" y="122" width="190" height="52" rx="8" fill="#1e293b" stroke="#818cf8" stroke-width="1.6"/>
  <text x="370" y="145" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="600">Capture + CoW Copy</text>
  <text x="370" y="162" text-anchor="middle" fill="#c7d2fe" font-size="11">604ms + 634ms</text>

  <rect x="520" y="122" width="210" height="52" rx="8" fill="#1e293b" stroke="#38bdf8" stroke-width="1.6"/>
  <text x="625" y="145" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="600">eBPF Air-Gap (5/5)</text>
  <text x="625" y="162" text-anchor="middle" fill="#bae6fd" font-size="11">1.3s boot • 2.57s checks</text>

  <rect x="785" y="122" width="185" height="52" rx="8" fill="#1e293b" stroke="#34d399" stroke-width="1.6"/>
  <text x="877" y="145" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="600">6/6 Probes + Tear</text>
  <text x="877" y="162" text-anchor="middle" fill="#a7f3d0" font-size="11">2.38s + 1.98s</text>

  <rect x="1020" y="122" width="160" height="52" rx="8" fill="#062c22" stroke="#34d399" stroke-width="1.8"/>
  <text x="1100" y="145" text-anchor="middle" fill="#a7f3d0" font-size="12" font-weight="700">Ed25519 VALID</text>
  <text x="1100" y="162" text-anchor="middle" fill="#ecfdf5" font-size="11">0 orphans left</text>

  <!-- Row 2: Bad Migration Canary -->
  <text x="40" y="212" fill="#fecdd3" font-size="13" font-weight="700">2. UPGRADE CANARY (BAD MIGRATION CAUGHT — SQL exited 0, API broke 500)</text>
  <rect x="40" y="222" width="180" height="52" rx="8" fill="#1e293b" stroke="#818cf8" stroke-width="1.6"/>
  <text x="130" y="245" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="600">Live Point Clone</text>
  <text x="130" y="262" text-anchor="middle" fill="#cbd5e1" font-size="11">egress=False</text>

  <rect x="275" y="222" width="190" height="52" rx="8" fill="#1e293b" stroke="#fbbf24" stroke-width="1.6"/>
  <text x="370" y="245" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="600">migrate_v2_bad.sql</text>
  <text x="370" y="262" text-anchor="middle" fill="#fde68a" font-size="11">renames title • rc = 0</text>

  <rect x="520" y="222" width="210" height="52" rx="8" fill="#2a1019" stroke="#fb7185" stroke-width="1.8"/>
  <text x="625" y="245" text-anchor="middle" fill="#fecdd3" font-size="12" font-weight="700">Diff Engine Caught!</text>
  <text x="625" y="262" text-anchor="middle" fill="#ffe4e6" font-size="11">v1 → v2-broken • 500</text>

  <rect x="785" y="222" width="185" height="52" rx="8" fill="#1e293b" stroke="#fb7185" stroke-width="1.6"/>
  <text x="877" y="245" text-anchor="middle" fill="#fecdd3" font-size="12" font-weight="600">FAIL + Teardown</text>
  <text x="877" y="262" text-anchor="middle" fill="#ffe4e6" font-size="11">proof signed</text>

  <rect x="1020" y="222" width="160" height="52" rx="8" fill="#062c22" stroke="#34d399" stroke-width="1.8"/>
  <text x="1100" y="245" text-anchor="middle" fill="#a7f3d0" font-size="12" font-weight="700">Prod Untouched</text>
  <text x="1100" y="262" text-anchor="middle" fill="#ecfdf5" font-size="11">10k rows • v1 • 200</text>

  <!-- Row 3: Offsite Cold-DR -->
  <text x="40" y="312" fill="#fde68a" font-size="13" font-weight="700">3. OFFSITE COLD-DR (--source offsite — 14.16s vs 9.73s Point-Clone = 1.45×)</text>
  <rect x="40" y="322" width="180" height="52" rx="8" fill="#1e293b" stroke="#fbbf24" stroke-width="1.6"/>
  <text x="130" y="345" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="600">Encrypted pg_dump</text>
  <text x="130" y="362" text-anchor="middle" fill="#fde68a" font-size="11">668 KB • SHA-256 ok</text>

  <rect x="275" y="322" width="190" height="52" rx="8" fill="#1e293b" stroke="#fbbf24" stroke-width="1.6"/>
  <text x="370" y="345" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="600">Fresh Empty VM</text>
  <text x="370" y="362" text-anchor="middle" fill="#cbd5e1" font-size="11">PG16 • 2.85s boot</text>

  <rect x="520" y="322" width="210" height="52" rx="8" fill="#1e293b" stroke="#38bdf8" stroke-width="1.6"/>
  <text x="625" y="345" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="600">Air-Gap BEFORE Key</text>
  <text x="625" y="362" text-anchor="middle" fill="#bae6fd" font-size="11">5/5 bash/perl • 2.37s</text>

  <rect x="785" y="322" width="185" height="52" rx="8" fill="#1e293b" stroke="#34d399" stroke-width="1.6"/>
  <text x="877" y="345" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="600">Decrypt + Restore</text>
  <text x="877" y="362" text-anchor="middle" fill="#a7f3d0" font-size="11">5.55s • key shredded</text>

  <rect x="1020" y="322" width="160" height="52" rx="8" fill="#062c22" stroke="#34d399" stroke-width="1.8"/>
  <text x="1100" y="345" text-anchor="middle" fill="#a7f3d0" font-size="12" font-weight="700">3/3 Cold-DR PASS</text>
  <text x="1100" y="362" text-anchor="middle" fill="#ecfdf5" font-size="11">10,000 rows • v1</text>

  <!-- Row 4: Fork-Safe Secret Broker (T1-B) -->
  <text x="40" y="412" fill="#a7f3d0" font-size="13" font-weight="700">4. FORK-SAFE IDENTITY &amp; SECRET BROKER (HostService WhoIs + GuestService Hook)</text>
  <rect x="40" y="422" width="180" height="52" rx="8" fill="#062c22" stroke="#34d399" stroke-width="1.6"/>
  <text x="130" y="445" text-anchor="middle" fill="#a7f3d0" font-size="12" font-weight="600">Prod → /lease</text>
  <text x="130" y="462" text-anchor="middle" fill="#ecfdf5" font-size="11">200 OK • rxlease_…</text>

  <rect x="275" y="422" width="190" height="52" rx="8" fill="#1e293b" stroke="#818cf8" stroke-width="1.6"/>
  <text x="370" y="445" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="600">Point Fork Boot</text>
  <text x="370" y="462" text-anchor="middle" fill="#c7d2fe" font-size="11">inherits lease.json</text>

  <rect x="520" y="422" width="210" height="52" rx="8" fill="#1e293b" stroke="#34d399" stroke-width="1.6"/>
  <text x="625" y="445" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="600">rehearseops-scrub</text>
  <text x="625" y="462" text-anchor="middle" fill="#a7f3d0" font-size="11">after-start-from-point</text>

  <rect x="785" y="422" width="185" height="52" rx="8" fill="#2a1019" stroke="#fb7185" stroke-width="1.8"/>
  <text x="877" y="445" text-anchor="middle" fill="#fecdd3" font-size="12" font-weight="700">Clone → /lease</text>
  <text x="877" y="462" text-anchor="middle" fill="#ffe4e6" font-size="11">403 CLONE DENIED</text>

  <rect x="1020" y="422" width="160" height="52" rx="8" fill="#062c22" stroke="#34d399" stroke-width="1.8"/>
  <text x="1100" y="445" text-anchor="middle" fill="#a7f3d0" font-size="12" font-weight="700">Zero Secret Leak</text>
  <text x="1100" y="462" text-anchor="middle" fill="#ecfdf5" font-size="11">prod lease intact</text>

  <text x="40" y="510" fill="#94a3b8" font-size="11.5">Every flow emits canonical SHA-256 JSON + Ed25519 signature • Offline verifiable via rehearseops verify-proof without cluster access.</text>
</svg>
"""


def build_lifecycle_svg() -> str:
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="1220" height="400" viewBox="0 0 1220 400" font-family="Inter, ui-sans-serif, system-ui, sans-serif">
{_defs("l_")}
  <rect width="1220" height="400" rx="16" fill="url(#l_bg)"/>
  <text x="40" y="44" fill="#f8fafc" font-size="24" font-weight="700">Crash-Safe State Machine &amp; SIGKILL Reaper Guardrails</text>
  <text x="40" y="68" fill="#cbd5e1" font-size="13" font-weight="500">Every ephemeral ID is checkpointed to SQLite WAL immediately upon creation and removed in strict dependency order</text>

  <!-- Connectors -->
  <path d="M 164 132 L 194 132" stroke="#38bdf8" stroke-width="2.2" fill="none" marker-end="url(#l_arrowSky)"/>
  <path d="M 332 132 L 362 132" stroke="#38bdf8" stroke-width="2.2" fill="none" marker-end="url(#l_arrowSky)"/>
  <path d="M 508 132 L 538 132" stroke="#818cf8" stroke-width="2.2" fill="none" marker-end="url(#l_arrowIndigo)"/>
  <path d="M 690 132 L 720 132" stroke="#34d399" stroke-width="2.2" fill="none" marker-end="url(#l_arrowEmerald)"/>
  <path d="M 874 132 L 904 132" stroke="#34d399" stroke-width="2.2" fill="none" marker-end="url(#l_arrowEmerald)"/>
  <path d="M 904 132 L 904 132" stroke="none" fill="none"/>

  <!-- Fail-closed drop arrows to TEARING_DOWN, then TEARING_DOWN -> SIGN -->
  <path d="M 614 160 L 614 227 L 718 227" stroke="#fb7185" stroke-width="2" stroke-dasharray="5,4" fill="none" marker-end="url(#l_arrowRose)"/>
  <path d="M 797 160 L 797 194" stroke="#fb7185" stroke-width="2" stroke-dasharray="5,4" fill="none" marker-end="url(#l_arrowRose)"/>
  <path d="M 979 160 L 979 194" stroke="#34d399" stroke-width="2.2" fill="none" marker-end="url(#l_arrowEmerald)"/>
  <path d="M 1044 227 L 1137 227 L 1137 162" stroke="#34d399" stroke-width="2.2" fill="none" marker-end="url(#l_arrowEmerald)"/>

  <!-- Top happy path states -->
  <rect x="40" y="104" width="124" height="56" rx="8" fill="#1e293b" stroke="#38bdf8" stroke-width="1.6"/>
  <text x="102" y="128" text-anchor="middle" fill="#f8fafc" font-size="11.5" font-weight="700">INIT / ADMIT</text>
  <text x="102" y="145" text-anchor="middle" fill="#bae6fd" font-size="10.5">pool &lt;85% + lock</text>

  <rect x="194" y="104" width="138" height="56" rx="8" fill="#1e293b" stroke="#818cf8" stroke-width="1.6"/>
  <text x="263" y="128" text-anchor="middle" fill="#f8fafc" font-size="11.5" font-weight="700">POINT / STAGE</text>
  <text x="263" y="145" text-anchor="middle" fill="#c7d2fe" font-size="10.5">capture or sha256</text>

  <rect x="362" y="104" width="146" height="56" rx="8" fill="#1e293b" stroke="#818cf8" stroke-width="1.6"/>
  <text x="435" y="128" text-anchor="middle" fill="#f8fafc" font-size="11.5" font-weight="700">ALLOC + BOOT</text>
  <text x="435" y="145" text-anchor="middle" fill="#c7d2fe" font-size="10.5">IDs saved in WAL</text>

  <rect x="538" y="104" width="152" height="56" rx="8" fill="#172033" stroke="#fb7185" stroke-width="1.8"/>
  <text x="614" y="128" text-anchor="middle" fill="#fecdd3" font-size="11.5" font-weight="700">AIRGAP VERIFY</text>
  <text x="614" y="145" text-anchor="middle" fill="#ffe4e6" font-size="10.5">fail-closed 5/5</text>

  <rect x="720" y="104" width="154" height="56" rx="8" fill="#172033" stroke="#fb7185" stroke-width="1.8"/>
  <text x="797" y="128" text-anchor="middle" fill="#fecdd3" font-size="11.5" font-weight="700">SECRET ISOLATE</text>
  <text x="797" y="145" text-anchor="middle" fill="#ffe4e6" font-size="10.5">403 + scrub (opt)</text>

  <rect x="904" y="104" width="150" height="56" rx="8" fill="#1e293b" stroke="#34d399" stroke-width="1.6"/>
  <text x="979" y="128" text-anchor="middle" fill="#f8fafc" font-size="11.5" font-weight="700">PROBE / DIFF</text>
  <text x="979" y="145" text-anchor="middle" fill="#a7f3d0" font-size="10.5">verify or canary</text>

  <rect x="1084" y="104" width="106" height="56" rx="8" fill="#062c22" stroke="#34d399" stroke-width="1.8"/>
  <text x="1137" y="128" text-anchor="middle" fill="#a7f3d0" font-size="11.5" font-weight="700">SIGN &amp; DONE</text>
  <text x="1137" y="145" text-anchor="middle" fill="#ecfdf5" font-size="10.5">Ed25519 proof</text>

  <!-- Teardown & Reaper boxes -->
  <rect x="720" y="196" width="324" height="62" rx="10" fill="#1e293b" stroke="#34d399" stroke-width="1.8"/>
  <text x="882" y="221" text-anchor="middle" fill="#a7f3d0" font-size="13" font-weight="700">TEARING_DOWN (finally: runs before sign)</text>
  <text x="882" y="242" text-anchor="middle" fill="#f8fafc" font-size="11.5">Strict order:  1. machine  →  2. disks  →  3. network</text>

  <!-- SIGKILL / Reaper Safety Boundary -->
  <rect x="40" y="286" width="600" height="84" rx="10" fill="#2a1019" stroke="#fb7185" stroke-width="1.8"/>
  <text x="60" y="311" fill="#fecdd3" font-size="13" font-weight="700">HARD CRASH (kill -9 / SIGKILL) → rehearseops reap</text>
  <text x="60" y="333" fill="#ffe4e6" font-size="11.5">• Live tested Dec 30: killed mid-drill → listed exact 3 orphaned resources</text>
  <text x="60" y="352" fill="#ffe4e6" font-size="11.5">• Skips active heartbeating PID locks • Deletes in order → 0 orphans left</text>

  <rect x="668" y="286" width="522" height="84" rx="10" fill="#062c22" stroke="#34d399" stroke-width="1.8"/>
  <text x="688" y="311" fill="#a7f3d0" font-size="13" font-weight="700">REAPER SAFETY INVARIANT (NEVER TOUCHES PROD)</text>
  <text x="688" y="333" fill="#ecfdf5" font-size="11.5">• MUST have BOTH labels: rehearseops.managed=true AND ephemeral=true</text>
  <text x="688" y="352" fill="#ecfdf5" font-size="11.5">• Missing either label? Ignored unconditionally (prod, Points, user VMs)</text>
</svg>
"""


def _validate_svg(path: pathlib.Path, content: str) -> None:
    root = ET.fromstring(content)
    if not root.tag.endswith("svg"):
        raise ValueError(f"{path.name}: root element is {root.tag}, expected svg")
    if not (root.attrib.get("width") and root.attrib.get("height") and root.attrib.get("viewBox")):
        raise ValueError(f"{path.name}: missing width/height/viewBox")


def main() -> None:
    diagrams = {
        "rehearseops-architecture.svg": build_architecture_svg(),
        "rehearseops-isolation-flows.svg": build_isolation_flows_svg(),
        "rehearseops-lifecycle.svg": build_lifecycle_svg(),
    }
    for filename, svg_content in diagrams.items():
        target = OUT_DIR / filename
        _validate_svg(target, svg_content)
        target.write_text(svg_content, encoding="utf-8")
        print(f"wrote & validated {target.name} ({len(svg_content)} bytes)")


if __name__ == "__main__":
    main()
