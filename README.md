# RehearseOps

**Crash-safe, air-gapped recovery proof and upgrade rehearsal engine for [Virtax](https://virtax.dev) microVMs — with Ed25519-signed evidence.**

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Python](https://img.shields.io/badge/python-%3E%3D3.11-blue)](pyproject.toml)

> **Status:** Active hackathon build for the [Virtax Holiday Hackathon](https://virtax.dev/hackathon/) (Dec 2026 – Jan 2027). Full architecture, live benchmarks, and demo video coming next.

## Why RehearseOps?

- **Green backup checkmarks lie.** Chunk-hash verification checks files on disk — not whether your OS, PostgreSQL database, and application actually boot and pass real queries.
- **Upgrades scare small teams.** Without safe staging clones, teams delay OS patches and schema migrations for months.
- **RehearseOps uses Virtax's unfair primitives** (`Point` copy-on-write RAM+disk snapshots, CoW `Disk.copy`, kernel eBPF isolated `Network` with `egress=False`, agentless `inside.exec` and `fs` APIs, and `Cluster.pool` telemetry) to rehearse both restores and upgrades in seconds with **zero impact on production**.

## Key Properties

1. **Crash-safe state machine + label-based orphan reaper** (`rehearseops.ephemeral=true` safety guard — never touches prod).
2. **Empirical eBPF air-gap verification** (proves external IPs, DNS, and prod IPs are blocked before running any canary command).
3. **Pool & memory admission guard** (`Cluster.pool` + `Cluster.totals` watermark protection).
4. **Before/after upgrade diff engine** (filesystem hashes, SQL schema/rows, listening ports, HTTP latency regression).
5. **Offline-verifiable Ed25519 + SHA-256 proof bundles** (`rehearseops verify-proof`).
6. **Lightweight local dashboard** (`rehearseops serve` — FastAPI + Jinja2 + HTMX + SQLite, bound to `127.0.0.1` only).

## Development Quickstart

```bash
uv sync --dev
uv run ruff check .
uv run mypy src
uv run pytest -v
```

## Honest Caveat

A `Point` on the same host protects against bad upgrades, broken migrations, human mistakes, and logical corruption — **not** physical host loss or fire. Pair RehearseOps with immutable 3-2-1 offsite backups.

## License

[Apache-2.0](LICENSE) — © 2026 Vijay Kumar Singh
