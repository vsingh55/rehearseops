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

## Reproduce

```bash
uv run python demo/seed_demo.py
uv run rehearseops keygen
uv run python benchmarks/bench_drills.py --config demo/rehearseops.demo.yaml --runs 10 --out benchmarks/results.json
```
