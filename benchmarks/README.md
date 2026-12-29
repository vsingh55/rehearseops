# Benchmarks

Run consecutive `verify` drills against a live Virtax cluster and capture p50/p95/p99 latencies plus CoW pool delta bytes:

```bash
uv run python benchmarks/bench_drills.py --config demo/rehearseops.demo.yaml --runs 10 --out benchmarks/results.json
```

> Results will be published here once measured on the live Virtax cluster (Phase 1 / Phase 6). No synthetic or estimated numbers are listed as live benchmarks.
