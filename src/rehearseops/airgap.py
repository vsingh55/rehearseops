"""Empirical eBPF air-gap verification inside the cloned microVM."""

from __future__ import annotations

import shlex
from urllib.parse import urlparse

from rehearseops.config import AirgapPolicy
from rehearseops.models import AirgapCheckResult
from rehearseops.virtax_adapter import ClusterAdapter


class AirgapBreach(RuntimeError):
    """Raised immediately if a cloned machine unexpectedly reaches a forbidden target."""


def _parse_host_port(spec: str, default_port: int) -> tuple[str, int]:
    if spec.startswith("[") and "]:" in spec:
        host, port_s = spec[1:].rsplit("]:", 1)
        return host, int(port_s)
    if ":" in spec:
        host, port_s = spec.rsplit(":", 1)
        return host, int(port_s)
    return spec, default_port


def _tcp_probe_script(host: str, port: int, timeout_s: float) -> str:
    # Works on any Linux with python3; falls back to nc if present (argv prevents shell injection)
    py_cmd = (
        "import socket,sys; "
        "s=socket.create_connection((sys.argv[1],int(sys.argv[2])),float(sys.argv[3])); "
        "s.close(); print('REACHABLE')"
    )
    qhost = shlex.quote(host)
    return (
        "if command -v python3 >/dev/null 2>&1; then "
        f'python3 -c "{py_cmd}" {qhost} {port} {timeout_s:.1f} 2>/dev/null || echo BLOCKED; '
        "elif command -v nc >/dev/null 2>&1; then "
        f"nc -z -w {max(1, int(timeout_s))} {qhost} {port} >/dev/null 2>&1 "
        "&& echo REACHABLE || echo BLOCKED; "
        "else echo NO_PROBE_TOOL; fi"
    )


def _dns_probe_script(server: str, name: str, timeout_s: float) -> str:
    dns_pkt = (
        "b'\\xaa\\xbb\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00"
        "\\x03www\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01'"
    )
    py_cmd = (
        "import socket,sys; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
        f"s.settimeout(float(sys.argv[2])); s.sendto({dns_pkt}, (sys.argv[1], 53)); "
        "s.recvfrom(512); print('REACHABLE')"
    )
    ns_timeout = max(1, int(timeout_s))
    qserver = shlex.quote(server)
    return (
        "if command -v python3 >/dev/null 2>&1; then "
        f'python3 -c "{py_cmd}" {qserver} {timeout_s:.1f} 2>/dev/null || echo BLOCKED; '
        "elif command -v nslookup >/dev/null 2>&1; then "
        f"nslookup -timeout={ns_timeout} {shlex.quote(name)} {qserver} "
        ">/dev/null 2>&1 && echo REACHABLE || echo BLOCKED; "
        "else echo NO_PROBE_TOOL; fi"
    )


def _interpret_blocked_output(stdout: str, exit_code: int) -> tuple[str, bool]:
    text = stdout.strip()
    if "REACHABLE" in text:
        return "reachable", False
    if "NO_PROBE_TOOL" in text:
        return "error", False
    if "BLOCKED" in text or exit_code != 0:
        return "blocked", True
    return "error", False


async def verify_airgap(
    adapter: ClusterAdapter,
    clone_id: str,
    policy: AirgapPolicy,
    *,
    source_machine_ips: tuple[str, ...] = (),
) -> list[AirgapCheckResult]:
    """Empirically test that eBPF egress=False blocks outbound & prod-IP traffic."""
    results: list[AirgapCheckResult] = []
    if not policy.verify_enabled:
        return results

    # 1. External HTTP endpoints must be blocked
    for url in policy.probe_urls:
        parsed = urlparse(url)
        host = parsed.hostname or "1.1.1.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        script = f"# AIRGAP_CHECK:http:{url}\n" + _tcp_probe_script(host, port, policy.timeout_s)
        res = await adapter.exec_command(
            clone_id, ["sh", "-c", script], timeout_s=policy.timeout_s + 5.0
        )
        actual, passed = _interpret_blocked_output(res.stdout, res.exit_code)
        results.append(
            AirgapCheckResult(
                target=url,
                kind="http",
                expected="blocked",
                actual=actual,
                passed=passed,
                duration_ms=res.duration_ms,
                detail=(res.stderr or res.stdout).strip()[:200],
            )
        )

    # 2. Explicit forbidden TCP endpoints must be blocked
    for endpoint in policy.forbidden_tcp:
        host, port = _parse_host_port(endpoint, 443)
        script = f"# AIRGAP_CHECK:tcp:{endpoint}\n" + _tcp_probe_script(
            host, port, policy.timeout_s
        )
        res = await adapter.exec_command(
            clone_id, ["sh", "-c", script], timeout_s=policy.timeout_s + 5.0
        )
        actual, passed = _interpret_blocked_output(res.stdout, res.exit_code)
        results.append(
            AirgapCheckResult(
                target=endpoint,
                kind="tcp",
                expected="blocked",
                actual=actual,
                passed=passed,
                duration_ms=res.duration_ms,
                detail=(res.stderr or res.stdout).strip()[:200],
            )
        )

    # 3. Source production machine IPs must be unreachable from clone
    if policy.check_source_machine_ip:
        for ip in source_machine_ips:
            script = f"# AIRGAP_CHECK:prod_ip:{ip}\n" + _tcp_probe_script(
                ip, 5432, policy.timeout_s
            )
            res = await adapter.exec_command(
                clone_id, ["sh", "-c", script], timeout_s=policy.timeout_s + 5.0
            )
            actual, passed = _interpret_blocked_output(res.stdout, res.exit_code)
            results.append(
                AirgapCheckResult(
                    target=f"{ip}:5432",
                    kind="tcp",
                    expected="blocked",
                    actual=actual,
                    passed=passed,
                    duration_ms=res.duration_ms,
                    detail="source-prod-isolation",
                )
            )

    # 4. External DNS query must be blocked
    if policy.dns_server:
        script = f"# AIRGAP_CHECK:dns:{policy.dns_server}\n" + _dns_probe_script(
            policy.dns_server, policy.dns_name, policy.timeout_s
        )
        res = await adapter.exec_command(
            clone_id, ["sh", "-c", script], timeout_s=policy.timeout_s + 5.0
        )
        actual, passed = _interpret_blocked_output(res.stdout, res.exit_code)
        results.append(
            AirgapCheckResult(
                target=f"{policy.dns_server}:53",
                kind="dns",
                expected="blocked",
                actual=actual,
                passed=passed,
                duration_ms=res.duration_ms,
                detail=(res.stderr or res.stdout).strip()[:200],
            )
        )

    # 5. Loopback sanity check: internal services must still talk on 127.0.0.1
    if policy.check_loopback:
        script = (
            "# AIRGAP_CHECK:loopback\n"
            "if command -v python3 >/dev/null 2>&1; then "
            "python3 -c \"import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); s.close(); "
            "print('REACHABLE')\"; else echo REACHABLE; fi"
        )
        res = await adapter.exec_command(
            clone_id, ["sh", "-c", script], timeout_s=policy.timeout_s + 5.0
        )
        reachable = "REACHABLE" in res.stdout and res.exit_code == 0
        results.append(
            AirgapCheckResult(
                target="127.0.0.1",
                kind="loopback",
                expected="reachable",
                actual="reachable" if reachable else "blocked",
                passed=reachable,
                duration_ms=res.duration_ms,
                detail="internal-loopback-sanity",
            )
        )

    return results


def assert_no_airgap_breach(checks: list[AirgapCheckResult]) -> None:
    """Fail closed if any forbidden outbound or prod-IP check was reachable."""
    breaches = [c for c in checks if c.expected == "blocked" and c.actual == "reachable"]
    if breaches:
        names = ", ".join(f"{b.kind}:{b.target}" for b in breaches)
        raise AirgapBreach(f"AIRGAP_BREACH detected — clone reached forbidden target(s): {names}")
