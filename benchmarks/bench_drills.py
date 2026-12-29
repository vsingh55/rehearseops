"""Benchmark RehearseOps drill latencies (p50 / p95 / p99) and CoW pool delta."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
from datetime import UTC, datetime
from pathlib import Path

from rehearseops.config import load_config
from rehearseops.db import StateStore
from rehearseops.engine import execute_drill
from rehearseops.models import RunKind
from rehearseops.virtax_adapter import VirtaxAdapter


def _pct(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, round((pct / 100.0) * (len(ordered) - 1))))
    return round(ordered[idx], 2)


async def run_benchmarks(
    config_path: Path, target_name: str | None, runs: int, out_path: Path
) -> None:
    cfg = load_config(config_path)
    tgt = cfg.get_target(target_name)
    adapter = VirtaxAdapter(
        api=os.environ.get(cfg.cluster.api_env),
        api_key=os.environ.get(cfg.cluster.key_env),
    )
    stages = ("capture", "copy", "boot", "airgap", "baseline", "teardown", "rto")
    collected: dict[str, list[float]] = {s: [] for s in stages}
    deltas: list[int] = []
    verdicts: list[str] = []

    try:
        with StateStore(cfg.db_path) as store:
            for idx in range(runs):
                outcome = await execute_drill(
                    adapter, store, cfg, tgt, kind=RunKind.VERIFY, reap_first=(idx == 0)
                )
                verdicts.append(outcome.verdict.value)
                for s in stages:
                    val = outcome.timings_ms.get(s)
                    if val is not None:
                        collected[s].append(val)
                if outcome.pool_delta_bytes is not None:
                    deltas.append(outcome.pool_delta_bytes)
                print(
                    f"[{idx + 1}/{runs}] verdict={outcome.verdict.value} "
                    f"rto={outcome.timings_ms.get('rto')}ms delta={outcome.pool_delta_bytes}B"
                )
    finally:
        await adapter.close()

    summary = {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "runs": runs,
        "target": tgt.name,
        "verdicts": verdicts,
        "stages_ms": {
            s: {
                "p50": _pct(vals, 50),
                "p95": _pct(vals, 95),
                "p99": _pct(vals, 99),
                "mean": round(statistics.mean(vals), 2) if vals else None,
            }
            for s, vals in collected.items()
        },
        "pool_delta_bytes": {
            "p50": _pct([float(d) for d in deltas], 50),
            "max": max(deltas) if deltas else None,
        },
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote benchmark results to {out_path}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", "-c", type=Path, default=Path("demo/rehearseops.demo.yaml"))
    parser.add_argument("--target", "-t", default=None)
    parser.add_argument("--runs", "-n", type=int, default=10)
    parser.add_argument("--out", "-o", type=Path, default=Path("benchmarks/results.json"))
    args = parser.parse_args()
    asyncio.run(run_benchmarks(args.config, args.target, args.runs, args.out))


if __name__ == "__main__":
    main()
