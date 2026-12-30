# Benchmarks

Measured on **December 29, 2026** across **10 consecutive `verify` drills** (`10/10 PASS`, `0` orphaned ephemeral resources) against a live **2 vCPU / 2 GiB RAM / 10 GiB boot disk** PostgreSQL 16 + HTTP API microVM seeded with `10,000` rows.

## Test Environment

- **Host:** GCP `n2-standard-4` (4 vCPU, 16 GiB RAM, 80 GiB `pd-balanced`, nested KVM enabled, `us-central1-a`)
- **Guest/Host OS:** Ubuntu 24.04 LTS, kernel `7.0.0-1022-gcp`, file-backed pool (`48 GiB`)
- **Virtax:** release `0.1.26`, build `8879778c328afbbf`, rules `14`
- **Client:** Python `3.15.3`, `virtax==0.1.26` SDK calling control API over a remote IAP SSH tunnel *(adds ~200–300 ms RTT per RPC; co-located runs inside the same VPC will be lower)*

## Results (`benchmarks/results.json`)

| Stage | p50 (ms) | p95 / p99 (ms) | Mean (ms) |
| :--- | ---: | ---: | ---: |
| `capture` (live 2 GiB RAM + PG16 `Point`) | 604.26 | 616.02 | 606.90 |
| `copy` (10 GiB CoW boot disk) | 634.16 | 721.89 | 649.57 |
| `boot` (clone from `Point`, `egress=False`) | 1,299.68 | 1,530.21 | 1,346.74 |
| `airgap` (5 parallel empirical checks, `2s` timeout) | 2,573.39 | 2,691.41 | 2,592.71 |
| `baseline` (6 probes: 2 HTTP, SQL 10k rows, SHA-256, 2 ports) | 2,379.76 | 2,485.03 | 2,390.90 |
| `teardown` (`machine → disks → network`) | 1,983.74 | 2,191.77 | 2,000.33 |
| **Total Clone RTO** *(capture → verified healthy)* | **9,240.92** | **9,867.01** | **9,264.43** |
| **Live CoW Pool Delta** *(vs 10 GiB disk + 2 GiB RAM)* | **320 MiB** (`335,544,320 B`) | **320 MiB** max | — |

## Positive & Negative eBPF Isolation Proof

Measured against a live prod microVM started with `egress=True` (`net.ipv4.ip_forward=1`, `rp_filter=2`) and a shadow clone booted from its `Point` with `NetDevice(..., egress=False)` on an isolated network:

- `PROD  → 1.1.1.1:443` : `REACHABLE`
- `CLONE → 1.1.1.1:443` : `BLOCKED`
- `CLONE → PROD 10.64.0.2:80` : `BLOCKED`
- `CLONE → 127.0.0.1` (loopback) : `REACHABLE`

## Offsite Cold-DR Benchmark (`--source offsite`, Dec 30, 2026)

Restored a real `668,096 B` AES-256-CBC/PBKDF2 encrypted `pg_dump` (`SHA-256: 93a28375103c5288a577934f19c5180c289d440202af4d3c5cba12fd448d7b8f`) into a fresh empty stock `postgres:16-bookworm` microVM with `egress=False` from packet #1 (run `verify-20261230T141204Z-fcdef838`, proof `91e3272d53726e252b8483e6babdc28ac8bed0556387ef59aa6965c7134866d8`):

| Stage | Measured (ms) |
| :--- | ---: |
| `copy` (base OCI boot disk) | 830.85 |
| `boot` (fresh empty VM, `egress=False`) | 2,845.82 |
| `airgap` (5 parallel checks via `bash`/`perl` fallbacks) | 2,371.74 |
| `action` (in-guest decrypt + `initdb` + restore `10,000` rows) | 5,548.18 |
| `baseline` (3/3 probes: row count, schema `v1`, port `5432`) | 1,000.81 |
| `teardown` (`machine → disk → network`) | 1,819.62 |
| **Total Cold-DR RTO** *(vs latest Point-Clone `9,733.71 ms`)* | **14,155.91 (`1.45×`)** |
| **Pool Delta** | **64 MiB** (`67,108,864 B`) |

## Fork-Safe Secret Isolation Drill (`T1-B`, Virtax `0.1.27`, Dec 30, 2026)

Run `verify-20261230T145726Z-e934bf14` (Virtax build `c4473dc9b62ba4b2`, proof `13a40236f8f262a59f86284e7eb5ee9c80da9b1c9f47218543dbbfe20398c03b`):

| Stage / Check | Measured Result |
| :--- | :--- |
| `capture` / `copy` / `boot` | `925.06 ms` / `638.65 ms` / `2,708.40 ms` |
| `airgap` (5/5 parallel checks) | `2,548.77 ms` (`PASS`) |
| `broker_lease` (`http://169.254.170.2/lease`) | `408.93 ms` (`403 EPHEMERAL_CLONE_DENIED`, prod got `200 OK`) |
| `inherited_file` (`/run/rehearseops/lease.json`) | `304.70 ms` (`absent`, prod file intact) |
| `scrub_receipt` (`/run/rehearseops/scrub-receipt.json`) | `305.75 ms` (`after-start-from-point`, `removed=1`, matching clone ID) |
| `baseline` (6/6 probes) / `teardown` | `2,280.78 ms` / `2,250.54 ms` |
| **Total RTO** / **Cleanup** | **`11,734.88 ms`** / `True` (`0` orphans) |

## Live `SIGKILL` Crash-Recovery Proof (Dec 30, 2026)

Sent `kill -9` mid-drill to `verify-20261230T141317Z-69415eeb` right after `Booted air-gapped clone mch_eca2d5f3248424fa758f in 1215.5 ms.` (bypassing Python `finally:`):

- `rehearseops reap --dry-run` listed only `mch_eca2d5f3248424fa758f`, `dsk_cb69912d299cc7a0d9a7`, `net_457dcbf3fee6aac0d7a6` (prod excluded).
- `rehearseops reap` removed all 3 cleanly; post-check reported `Zero orphaned ephemeral resources found.`
- Prod `mch_8b43a6082f79c784ddc5` stayed `running` with `10000|v1`.

## Reproduce

```bash
uv run python demo/seed_demo.py
uv run rehearseops keygen
uv run python benchmarks/bench_drills.py --config demo/rehearseops.demo.yaml --runs 10 --out benchmarks/results.json
```
