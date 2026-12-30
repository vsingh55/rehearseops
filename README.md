# RehearseOps

**Crash-safe, air-gapped recovery proof and upgrade rehearsal engine for [Virtax](https://virtax.dev) microVMs — with Ed25519-signed evidence.**

[![CI](https://github.com/vsingh55/rehearseops/actions/workflows/ci.yml/badge.svg)](https://github.com/vsingh55/rehearseops/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Python](https://img.shields.io/badge/python-%3E%3D3.11-blue)](pyproject.toml)
[![Virtax](https://img.shields.io/badge/virtax-0.1.26-teal)](https://virtax.dev)

---

## Pain Points We Built RehearseOps to Solve

Small teams, self-hosters, and growing engineering orgs hit the same four operational failures over and over again:

| # | Pain Point | What Actually Goes Wrong in Real Life | How RehearseOps Solves It |
| :-: | :--- | :--- | :--- |
| **1** | **Green backup checkmarks lie** | Block/chunk checksums prove bytes sit on disk — not that PostgreSQL actually boots, passes integrity checks, and serves real API queries. Teams discover corrupt or misconfigured backups *during* an outage. | Restores live `Point` clones **and** encrypted offsite backups (`pg_dump`, `restic`) into isolated microVMs and runs real SQL, HTTP, `fs` SHA-256, and port probes automatically. |
| **2** | **Upgrades and migrations are terrifying** | Without fast, disposable staging clones matching real production RAM and data, teams postpone OS patches, runtime upgrades, and SQL migrations for months until a CVE or outage forces a risky Friday rollout. | Forks live prod RAM + disks into a CoW clone (`~1.3s` boot), runs the upgrade/migration, diffs `fs` hashes, ports, SQL schema, and HTTP latency Δ%, and catches breaking changes (even when `psql` exits `0`!) without touching prod. |
| **3** | **Naive staging clones leak production side effects and secrets** | Booting a copy of a live app with outbound access or inherited tokens immediately fires duplicate emails, webhooks, writes to prod databases, or reuses prod credentials inside a test sandbox. | Enforces **two independent isolation layers**: (a) Virtax eBPF `egress=False` with empirical blocked-traffic checks, and (b) Virtax `HostService` (`Hosted.WhoIs`) + `GuestService` (`after-start-from-point`) denying prod leases (`403`) and scrubbing inherited tokens automatically on fork. |
| **4** | **DIY drill scripts fail silently and leak storage** | Ad-hoc Bash scripts leave orphaned disks/VMs behind after a crash or `kill -9`, silently fill the storage pool, and produce zero tamper-evident proof when an auditor asks *"prove your DR works."* | Persists every ephemeral ID in SQLite WAL with a label-scoped reaper, enforces pool-watermark admission guards (`>= 85%` refused), and signs every drill as an offline-verifiable **SHA-256 + Ed25519 proof bundle**. |

### Four Modes in One Engine

1. **Verify (`rehearseops verify`):** Capture (or reuse) a live `Point`, copy **all** attached disks (CoW), boot an isolated eBPF air-gapped clone (`egress=False`), **empirically verify** outbound & prod-IP traffic is blocked, run agentless HTTP/SQL/`fs` SHA-256/port probes, tear everything down, and write an **offline-verifiable Ed25519 + SHA-256 proof bundle**.
2. **Optional Offsite Cold-DR (`rehearseops verify --source offsite`):** Stage a plain `pg_dump`, AES-256-CBC/PBKDF2 encrypted `pg_dump`, or `restic` repository dump; boot a **fresh empty `egress=False` microVM** (no prod `Point` reused); verify air-gap *before* uploading ciphertext or decryption key; decrypt in-guest via `0600` temp keyfile (`EXIT`-trapped shred); restore and probe; compare **Cold-DR RTO vs Point-Clone RTO**; and sign the proof labeled `source_mode: "offsite"`.
3. **Optional Fork-Safe Secret Isolation (`secret_isolation:`):** Uses **both** Virtax extension APIs (`services/rehearseops-broker` `HostService` calling `Hosted.WhoIs(remoteIP)` + `services/rehearseops-scrub` `GuestService` running `after-start-from-point`). Prod gets `200 OK` HMAC-signed leases; forked ephemeral clones have inherited lease files scrubbed automatically and receive **`403 EPHEMERAL_CLONE_DENIED`** (aborting immediately with `SECRET_LEAK` if anything ever leaks).
4. **Canary (`rehearseops canary`):** Fork live running RAM + disks into the same air-gapped sandbox, execute a candidate upgrade or SQL migration, diff before/after state (`fs` hashes, ports, SQL schema, HTTP latency Δ%, probe regressions), catch failures **without touching production**, and sign the proof.

---

## How It Compares

| Capability | Veeam SureBackup | Proxmox Backup Server `verify` | Datto Screenshot | DIY Scripts | **RehearseOps (on Virtax)** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Checks actual app + DB queries | Yes | No (hashes only) | No (login screenshot) | Custom per app | **Yes (agentless `exec` + `fs`)** |
| Live RAM + disk clone speed | Minutes (cold boot) | N/A | Minutes | Slow / manual | **`~1.3s` clone boot, `~9.2s` full RTO** |
| Built-in kernel air-gap (no lab router VM) | Separate virtual lab VM | N/A | Isolated host | Easy to misconfigure | **Native eBPF `egress=False` + empirical check** |
| Pre-change upgrade/migration canary diff | No | No | No | Custom | **Built-in (`fs`, SQL, ports, HTTP Δ%)** |
| Fork-safe identity & secret scrubbing | No | N/A | No | Manual | **Native Virtax `HostService` + `GuestService`** |
| Tamper-evident offline-verifiable proof | Proprietary | Checksum log | Dashboard screenshot | None | **Canonical JSON + SHA-256 + Ed25519** |
| Crash-safe orphan cleanup | Built-in | N/A | Built-in | Rare | **Label-scoped reaper + pool guard** |

---

## Architecture

```mermaid
flowchart LR
    P["Prod MicroVM\n(egress=True, PG16 + API)"] -->|"1. machine.capture"| PT["Point\n(CoW RAM + Disks)"]
    G["Pool Admission Guard"] -.->|"refuse if >= 85%"| PT
    PT -->|"2. disk.copy (all disks)"| DC["CoW Disk Copies"]
    DC -->|"3. isolated net + egress=False"| CL["Shadow Clone"]
    CL -->|"4. Parallel Air-Gap Proof"| AG{"Blocked?"}
    AG -->|"Breach → ABORT"| TD["Teardown\n(machine → disks → net)"]
    AG -->|"5/5 Pass"| PR["5. Baseline Probes"]
    PR -->|"canary"| CMD["6. Upgrade / SQL Migration"] --> POST["7. Post Probes + Diff"] --> TD
    PR -->|"verify"| TD
    TD --> SG["8. SHA-256 + Ed25519 Proof"] --> UI["Local Dashboard\n(127.0.0.1:8787)"]
```

See [docs/architecture.md](docs/architecture.md) and [docs/policy-reference.md](docs/policy-reference.md) for details.

---

## Real Live Results (Virtax `0.1.26`, Nested KVM)

Measured on **December 29, 2026** on GCP `n2-standard-4` (Ubuntu 24.04, kernel `7.0.0-1022-gcp`, Virtax build `8879778c328afbbf`, rules `14`) against a live **2 vCPU / 2 GiB RAM / 10 GiB disk** PostgreSQL 16 + HTTP API microVM seeded with `10,000` rows — see [benchmarks/README.md](benchmarks/README.md) and [benchmarks/results.json](benchmarks/results.json):

| Stage (10 consecutive runs, 10/10 PASS, 0 orphans) | p50 (ms) | p95 / p99 (ms) |
| :--- | ---: | ---: |
| `capture` (live 2 GiB RAM + PG16 `Point`) | `604.3` | `616.0` |
| `copy` (10 GiB CoW boot disk) | `634.2` | `721.9` |
| `boot` (clone from `Point`, `egress=False`) | `1,299.7` | `1,530.2` |
| `airgap` (5 parallel checks, `2s` timeout) | `2,573.4` | `2,691.4` |
| `baseline` (6 probes: 2 HTTP, SQL 10k, SHA-256, 2 ports) | `2,379.8` | `2,485.0` |
| `teardown` (`machine → disks → network`) | `1,983.7` | `2,191.8` |
| **Total Clone RTO** *(capture → verified healthy)* | **`9,240.9`** | **`9,867.0`** |
| **Live CoW Pool Delta** | **`320 MiB`** | `320 MiB` max |

### Live Encrypted Offsite Cold-DR Proof (`--source offsite`, Dec 30, 2026)

Restored a real `668,096 B` AES-256-CBC/PBKDF2 encrypted `pg_dump` (`SHA-256: 93a28375…`) into a fresh empty `egress=False` stock `postgres:16-bookworm` microVM (no `Point` reused, pure `bash /dev/tcp` + `perl` `Socket` air-gap fallbacks with zero `apt-get` or internet access):

| Metric (`verify-20261230T141204Z-fcdef838`) | Measured Value |
| :--- | ---: |
| Boot empty air-gapped VM | `2,845.8 ms` |
| Parallel eBPF air-gap verification (5/5 blocked/loopback ok) | `2,371.7 ms` |
| In-guest decrypt + PG16 `initdb` + restore `10,000` rows | `5,548.2 ms` |
| Probes (3/3: row count `10,000`, schema `v1`, port `5432`) | `1,000.8 ms` |
| **Cold-DR RTO** vs latest Point-Clone RTO (`9,733.7 ms`) | **`14,155.9 ms` (`1.45×`)** |
| CoW pool delta / cleanup / offline proof verify | `64 MiB` / `True` / **`VALID`** (`91e3272d…`) |

### Live `SIGKILL` Crash-Recovery Proof (Dec 30, 2026)

Sent `kill -9` to `verify-20261230T141317Z-69415eeb` right after `Booted air-gapped clone mch_eca2d5f3248424fa758f` (bypassing Python `finally:`):

- `rehearseops reap --dry-run` listed only the 3 ephemeral resources (`mch_eca2d5f3248424fa758f`, `dsk_cb69912d299cc7a0d9a7`, `net_457dcbf3fee6aac0d7a6`) — production was never listed.
- `rehearseops reap` removed all 3 cleanly; follow-up `reap --dry-run` reported `Zero orphaned ephemeral resources found.`
- Live prod `mch_8b43a6082f79c784ddc5` stayed `running` with `10000|v1`.

### Live Fork-Safe Identity & Secret Isolation Proof (`T1-B`, Virtax `0.1.27`, Dec 30, 2026)

Deployed both Go static Virtax extension services (`rehearseops-broker` on `169.254.170.2:80` + `rehearseops-scrub` with `hooks = ["after-start-from-point"]`) on Virtax `0.1.27` (build `c4473dc9b62ba4b2`) and attached `rehearseops-scrub` to `rehearseops-demo-prod`:

- **Production (`mch_8b43a6082f79c784ddc5`, `role=prod`):** `GET http://169.254.170.2/lease` → **`200 OK`** (`scope: "prod"`, `rxlease_…`), written to `/run/rehearseops/lease.json`.
- **Shadow Clone (`verify-20261230T145726Z-e934bf14` → `mch_1610b6aeefec5e97d400`):**
  - `airgap`: **5/5 passed** (`1.1.1.1:80/443/53` and prod `10.64.0.2:5432` blocked, loopback ok).
  - `broker_lease`: `GET http://169.254.170.2/lease` → **`403 EPHEMERAL_CLONE_DENIED`** (worker's `Hosted.WhoIs` resolved the clone's real `mch_1610b6aeefec5e97d400` + `rehearseops.ephemeral=true`).
  - `inherited_file`: `/run/rehearseops/lease.json` → **`absent`** (wiped by `rehearseops-scrub` on boot).
  - `scrub_receipt`: `moment=after-start-from-point`, `removed=1`, `receipt_machine=mch_1610b6aeefec5e97d400` (exact clone ID match!).
  - **Probes: 6/6 passed**, RTO `11,734.9 ms`, cleanup `True`, `0` orphans, prod `/run/rehearseops/lease.json` remained intact, offline proof `13a40236f8f262a5…` → **`VALID`**.

### Live Bad-Migration Canary Caught (Zero Production Impact)

- **Prod started with `egress=True`:** `PROD → 1.1.1.1:443` = `REACHABLE`, while shadow clone (`egress=False`) reported `1.1.1.1:443` = `BLOCKED`, `PROD 10.64.0.2:80` = `BLOCKED`, `127.0.0.1` = `REACHABLE`.
- **`migrate_v2_bad.sql`** (renames `title` column queried by `/items`): SQL exited `0`, yet RehearseOps caught **`sql_changes: v1 → v2-broken`** and **`probe_regressions: ["api-items"]`** → **`Verdict: FAIL`**, clone destroyed, proof signed.
- **`migrate_v2_good.sql`** (backward-compatible column + index): **`sql_changes: v1 → v2`**, `regressions=[]` → **`Verdict: PASS`**.
- **Production remained untouched:** `/items` returned `10,000` rows, `/schema-version` stayed `"v1"`, `reap --dry-run` reported `0` orphans.
- **Offline proof verification:** Original bundle → `VALID`; flipping 1 byte in `bundle.json` → `INVALID / TAMPERED`.

---

## Quickstart

```bash
git clone https://github.com/vsingh55/rehearseops.git
cd rehearseops
uv sync --dev

# Point at your Virtax cluster
export VIRTAX_API=127.0.0.1
export VIRTAX_API_KEY="$(cat /path/to/.virtax-state/api-key)"

# 1. Generate Ed25519 signing keypair (private key chmod 0600, gitignored)
uv run rehearseops keygen

# 2. Boot the self-contained demo microVM (stock postgres:16-bookworm, zero custom registry needed)
uv run python demo/seed_demo.py

# 3. Verify restore + eBPF air-gap + sign proof
uv run rehearseops verify --config demo/rehearseops.demo.yaml

# 3b. Optional: restore encrypted offsite pg_dump into a fresh empty air-gapped VM
export REHEARSEOPS_BACKUP_PASSWORD="<passphrase>"
uv run rehearseops verify --source offsite --config demo/rehearseops.offsite.yaml

# 3c. Optional: verify fork-safe secret isolation (requires broker + scrub services; see services/README.md)
uv run rehearseops verify --config demo/rehearseops.security.yaml

# 4. Rehearse a breaking migration safely (expect FAIL, prod untouched!)
uv run rehearseops canary --config demo/rehearseops.demo.yaml \
  --cmd "psql -h 127.0.0.1 -U demo -d demo -v ON_ERROR_STOP=1 -f /app/migrate_v2_bad.sql"

# 5. Rehearse a safe migration (expect PASS!)
uv run rehearseops canary --config demo/rehearseops.demo.yaml \
  --cmd "psql -h 127.0.0.1 -U demo -d demo -v ON_ERROR_STOP=1 -f /app/migrate_v2_good.sql"

# 6. Verify proof offline (works with zero Virtax access)
uv run rehearseops verify-proof proofs/<proof-sha256> --pubkey data/keys/rehearseops.pub

# 7. Prune expired Points (GFS) & check for orphans
uv run rehearseops retention --config demo/rehearseops.demo.yaml --dry-run
uv run rehearseops reap --config demo/rehearseops.demo.yaml --dry-run

# 8. Open hardened local dashboard (zero JS, zero CDN, 127.0.0.1 only)
uv run rehearseops serve --config demo/rehearseops.demo.yaml
```

---

## Development & Tests

```bash
uv run ruff format --check .
uv run ruff check .
uv run mypy src
uv run pytest -v --cov=rehearseops
```

CI runs all checks offline against `FakeVirtaxAdapter` (`28 passed`, `81%` coverage, `mypy --strict`, zero-leak check). Go services pass `go test ./...` with `CGO_ENABLED=0`.

## Honest Caveat

A `Point` on the same host protects against bad upgrades, broken migrations, human mistakes, and logical corruption — **not** physical host failure, dead NVMe storage, or fire. Use `--source offsite` (`pg_dump_file`, `pg_dump_encrypted`, or `restic_repo`) alongside immutable 3-2-1 offsite backups to verify real cold disaster recovery end to end.

## What Was Built During the Hackathon

Everything in this repository was built from scratch between **December 29, 2026 and January 2, 2027** for the [Virtax Holiday Hackathon](https://virtax.dev/hackathon/):

- Full async core engine (`virtax_adapter.py`, `guards.py`, `reaper.py`, `airgap.py`, `offsite.py`, `secret_isolation.py`, `probes.py`, `diff_engine.py`, `proofs.py`, `retention.py`, `engine.py`, `notify.py`, `db.py`, `config.py`, `cli.py`)
- Two zero-protoc static Go Virtax extension services (`services/rehearseops-broker` `HostService` using `Hosted.WhoIs`, `services/rehearseops-scrub` `GuestService` using `after-start-from-point`, plus `services/local_registry.py`)
- Hardened zero-JS local web dashboard (`FastAPI`, `Jinja2`, server-rendered SVG charts, strict CSP `script-src 'none'`, responsive `@container` tables)
- Self-contained PostgreSQL 16 + HTTP API demo workload (`demo/`) and benchmark runner (`benchmarks/`)
- Deterministic `FakeVirtaxAdapter` + offline test suite & GitHub Actions CI

Third-party runtime dependencies: `virtax` (Apache-2.0), `typer`, `rich`, `pyyaml`, `pydantic`, `cryptography`, `fastapi`, `uvicorn`, `jinja2`, `httpx`; Go services: `golang.org/x/net`.

## Roadmap

- Additional backup backends (`CloudNativePG` / `barman`, `pgBackRest`, `WAL-G`, `Borg`)
- Additional backend adapters (Proxmox VE / PBS) via the `ClusterAdapter` protocol
- Cloud proof vault & compliance PDF exports (SOC 2 CC9.1 / ISO 27001 evidence helpers)

## License

[Apache-2.0](LICENSE) — © 2026 Vijay Kumar Singh
