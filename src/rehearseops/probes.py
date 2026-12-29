"""Agentless probes executed via Virtax inside.exec and fs APIs."""

from __future__ import annotations

import hashlib
import re
import shlex
import time

from rehearseops.config import (
    ExecProbe,
    FsExistsProbe,
    FsSha256Probe,
    HttpProbe,
    PortListeningProbe,
    PostgresQueryProbe,
    ProbeConfig,
)
from rehearseops.models import ProbeResult
from rehearseops.virtax_adapter import ClusterAdapter


async def run_probe(
    adapter: ClusterAdapter,
    machine_id: str,
    probe: ProbeConfig,
    *,
    phase: str,
) -> ProbeResult:
    """Execute a single typed probe and return a structured ProbeResult."""
    started = time.perf_counter()

    if isinstance(probe, ExecProbe):
        res = await adapter.exec_command(machine_id, probe.command, timeout_s=probe.timeout_s)
        passed = res.exit_code == probe.expected_exit_code
        if passed and probe.stdout_contains is not None:
            passed = probe.stdout_contains in res.stdout
        if passed and probe.stdout_regex is not None:
            passed = re.search(probe.stdout_regex, res.stdout) is not None
        return ProbeResult(
            phase=phase,
            name=probe.name,
            kind=probe.kind,
            passed=passed,
            duration_ms=res.duration_ms,
            exit_code=res.exit_code,
            detail={
                "stdout": res.stdout.strip()[:500],
                "stderr": res.stderr.strip()[:300],
                "expected_exit_code": probe.expected_exit_code,
            },
        )

    if isinstance(probe, HttpProbe):
        py_script = (
            "import sys, time, urllib.error, urllib.request\n"
            "url = sys.argv[1]\n"
            "timeout_s = float(sys.argv[2])\n"
            "t0 = time.perf_counter()\n"
            "try:\n"
            "    with urllib.request.urlopen(url, timeout=timeout_s) as r:\n"
            "        body = r.read(4096).decode('utf-8', 'replace')\n"
            "        code = r.status\n"
            "except urllib.error.HTTPError as e:\n"
            "    body = e.read(4096).decode('utf-8', 'replace')\n"
            "    code = e.code\n"
            "ms = (time.perf_counter() - t0) * 1000.0\n"
            "snippet = body.replace('\\n', ' ')[:200]\n"
            "print(f'{code}|{ms:.2f}|{snippet}')\n"
        )
        res = await adapter.exec_command(
            machine_id,
            [
                "python3",
                "-c",
                f"# HTTP_PROBE:{probe.url}\n{py_script}",
                probe.url,
                str(probe.timeout_s),
            ],
            timeout_s=probe.timeout_s + 5.0,
        )
        status: int | None = None
        latency_ms = res.duration_ms
        body = ""
        if res.exit_code == 0 and "|" in res.stdout:
            parts = res.stdout.strip().split("|", 2)
            try:
                status = int(parts[0])
                latency_ms = float(parts[1])
                body = parts[2] if len(parts) > 2 else ""
            except ValueError:
                pass
        passed = status == probe.expected_status
        if passed and probe.body_contains is not None:
            passed = probe.body_contains in body
        detail_dict: dict[str, object] = {
            "url": probe.url,
            "status": status,
            "expected_status": probe.expected_status,
            "body_snippet": body[:200],
        }
        if res.stderr.strip():
            detail_dict["stderr"] = res.stderr.strip()[:200]
        return ProbeResult(
            phase=phase,
            name=probe.name,
            kind=probe.kind,
            passed=passed,
            duration_ms=latency_ms,
            exit_code=res.exit_code,
            detail=detail_dict,
        )

    if isinstance(probe, PostgresQueryProbe):
        cmd = ["psql", "-t", "-A", "-v", "ON_ERROR_STOP=1"]
        if probe.dsn:
            cmd.append(probe.dsn)
        else:
            if probe.user:
                cmd.extend(["-U", probe.user])
            if probe.database:
                cmd.extend(["-d", probe.database])
        cmd.extend(["-c", probe.sql])
        res = await adapter.exec_command(machine_id, cmd, timeout_s=probe.timeout_s)
        value = res.stdout.strip()
        passed = res.exit_code == 0
        if passed and probe.expected_value is not None:
            passed = value == probe.expected_value
        if passed and probe.min_int_value is not None:
            try:
                passed = int(value) >= probe.min_int_value
            except ValueError:
                passed = False
        return ProbeResult(
            phase=phase,
            name=probe.name,
            kind=probe.kind,
            passed=passed,
            duration_ms=res.duration_ms,
            exit_code=res.exit_code,
            detail={
                "value": value[:200],
                "expected_value": probe.expected_value,
                "min_int_value": probe.min_int_value,
                "stderr": res.stderr.strip()[:200],
            },
        )

    if isinstance(probe, FsExistsProbe):
        try:
            data = await adapter.fs_read(machine_id, probe.path, max_bytes=16)
            return ProbeResult(
                phase=phase,
                name=probe.name,
                kind=probe.kind,
                passed=True,
                duration_ms=(time.perf_counter() - started) * 1000.0,
                detail={"path": probe.path, "sample_bytes": len(data)},
            )
        except Exception as exc:
            return ProbeResult(
                phase=phase,
                name=probe.name,
                kind=probe.kind,
                passed=False,
                duration_ms=(time.perf_counter() - started) * 1000.0,
                detail={"path": probe.path, "error": str(exc)},
            )

    if isinstance(probe, FsSha256Probe):
        try:
            data = await adapter.fs_read(machine_id, probe.path, max_bytes=16 * 1024 * 1024)
            digest = hashlib.sha256(data).hexdigest()
            return ProbeResult(
                phase=phase,
                name=probe.name,
                kind=probe.kind,
                passed=digest == probe.expected_sha256.lower(),
                duration_ms=(time.perf_counter() - started) * 1000.0,
                detail={
                    "path": probe.path,
                    "actual_sha256": digest,
                    "expected_sha256": probe.expected_sha256.lower(),
                },
            )
        except Exception as exc:
            return ProbeResult(
                phase=phase,
                name=probe.name,
                kind=probe.kind,
                passed=False,
                duration_ms=(time.perf_counter() - started) * 1000.0,
                detail={"path": probe.path, "error": str(exc)},
            )

    if isinstance(probe, PortListeningProbe):
        hex_port = f"{probe.port:04X}"
        script = (
            "# PORTS_HEX\n"
            'awk \'$4=="0A" {split($2,a,":"); print a[2]}\' /proc/net/tcp /proc/net/tcp6 '
            "2>/dev/null | sort -u"
        )
        res = await adapter.exec_command(
            machine_id, ["sh", "-c", script], timeout_s=probe.timeout_s
        )
        ports = {line.strip().upper() for line in res.stdout.splitlines() if line.strip()}
        listening = hex_port in ports
        return ProbeResult(
            phase=phase,
            name=probe.name,
            kind=probe.kind,
            passed=res.exit_code == 0 and listening,
            duration_ms=res.duration_ms,
            exit_code=res.exit_code,
            detail={"port": probe.port, "listening": listening, "hex": shlex.quote(hex_port)},
        )

    raise TypeError(f"Unsupported probe config: {probe!r}")


async def run_all_probes(
    adapter: ClusterAdapter,
    machine_id: str,
    probes: list[ProbeConfig],
    *,
    phase: str,
) -> list[ProbeResult]:
    results: list[ProbeResult] = []
    for probe in probes:
        results.append(await run_probe(adapter, machine_id, probe, phase=phase))
    return results
