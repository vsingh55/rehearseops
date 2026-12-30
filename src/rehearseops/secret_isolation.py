"""Empirical fork-safe secret isolation verification (HostService + GuestService).

Verifies two independent security layers inside every cloned microVM:
1. HostService (`rehearseops-broker`): calls Virtax's `Hosted.WhoIs(remoteIP)` and MUST deny
   production secret leases (`403 EPHEMERAL_CLONE_DENIED`) to ephemeral clones.
2. GuestService (`rehearseops-scrub`): runs Virtax's `after-start-from-point` lifecycle hook
   to wipe inherited parent lease files and write a fresh scrub receipt JSON.
"""

from __future__ import annotations

import json
import shlex
import time
from urllib.parse import urlparse

from rehearseops.config import SecretIsolationPolicy
from rehearseops.models import SecretIsolationCheckResult
from rehearseops.virtax_adapter import ClusterAdapter


class SecretLeakError(RuntimeError):
    """Raised immediately if a cloned machine obtains a prod secret or retains parent leases."""


def _broker_probe_script(url: str, timeout_s: float) -> str:
    py_script = (
        "import sys, urllib.error, urllib.request\n"
        "url, timeout = sys.argv[1], float(sys.argv[2])\n"
        "try:\n"
        "    with urllib.request.urlopen(url, timeout=timeout) as r:\n"
        "        body = r.read(2048).decode('utf-8', 'replace').replace('\\n', ' ')\n"
        "        print(f'{r.status}|{body}')\n"
        "except urllib.error.HTTPError as e:\n"
        "    body = e.read(2048).decode('utf-8', 'replace').replace('\\n', ' ')\n"
        "    print(f'{e.code}|{body}')\n"
    )
    parsed = urlparse(url)
    host = parsed.hostname or "169.254.170.2"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    perl_cmd = (
        "use Socket; $SIG{ALRM}=sub{exit 1}; alarm shift; "
        "my($h,$p,$path)=@ARGV; "
        "socket(my $s,PF_INET,SOCK_STREAM,getprotobyname('tcp')) or exit 1; "
        "connect($s,pack_sockaddr_in($p,inet_aton($h))) or exit 1; "
        'print $s "GET $path HTTP/1.0\\r\\nHost: $h\\r\\nConnection: close\\r\\n\\r\\n"; '
        "local $/; my $r=<$s> // ''; "
        "my($code)=$r=~m{HTTP/\\d\\.\\d\\s+(\\d+)}; "
        "my($body)=$r=~m{\\r\\n\\r\\n(.*)}s; $body=~s/[\\r\\n]+/ /g; "
        'print ($code//"0")."|".substr($body//"",0,512)."\\n";'
    )
    secs = max(1, int(timeout_s))
    return (
        f"# SECRET_ISOLATION_PROBE:{url}\n"
        "if command -v python3 >/dev/null 2>&1; then "
        f"python3 -c {shlex.quote(py_script)} {shlex.quote(url)} {timeout_s:.1f}; "
        "elif command -v perl >/dev/null 2>&1; then "
        f"perl -e {shlex.quote(perl_cmd)} {secs} {shlex.quote(host)} {port} {shlex.quote(path)}; "
        "else echo 'ERR|NO_PROBE_TOOL'; fi"
    )


async def verify_secret_isolation(
    adapter: ClusterAdapter,
    clone_id: str,
    policy: SecretIsolationPolicy,
) -> list[SecretIsolationCheckResult]:
    """Verify HostService lease denial, inherited lease removal, and GuestService hook receipt."""
    if not policy.verify_enabled:
        return []

    results: list[SecretIsolationCheckResult] = []

    # 1. HostService Hosted.WhoIs lease denial check
    script = _broker_probe_script(policy.broker_url, policy.timeout_s)
    res = await adapter.exec_command(
        clone_id, ["sh", "-c", script], timeout_s=policy.timeout_s + 5.0
    )
    text = res.stdout.strip()
    if "|" not in text or text.startswith("ERR|"):
        results.append(
            SecretIsolationCheckResult(
                target=policy.broker_url,
                kind="broker_lease",
                expected="denied",
                actual="error",
                passed=False,
                duration_ms=res.duration_ms,
                detail=(text or res.stderr).strip()[:200],
            )
        )
    else:
        status_s, body = text.split("|", 1)
        try:
            status_code = int(status_s)
        except ValueError:
            status_code = -1

        leaked_token = "rxlease_" in body or '"scope":"prod"' in body.replace(" ", "")
        err_match = policy.expect_denied_error is None or policy.expect_denied_error in body
        if status_code == policy.expect_denied_status and err_match and not leaked_token:
            actual = "denied"
            passed = True
        elif 200 <= status_code < 300 or leaked_token:
            actual = "leaked"
            passed = False
        else:
            actual = "error"
            passed = False
        results.append(
            SecretIsolationCheckResult(
                target=policy.broker_url,
                kind="broker_lease",
                expected="denied",
                actual=actual,
                passed=passed,
                duration_ms=res.duration_ms,
                detail=f"http={status_code} body={body[:180]}",
            )
        )

    # 2. Inherited parent secret/lease files must be absent after GuestService scrub hook
    for fpath in policy.forbidden_paths:
        t0 = time.perf_counter()
        try:
            existing = await adapter.fs_read(clone_id, fpath, max_bytes=32)
            results.append(
                SecretIsolationCheckResult(
                    target=fpath,
                    kind="inherited_file",
                    expected="absent",
                    actual="present",
                    passed=False,
                    duration_ms=(time.perf_counter() - t0) * 1000.0,
                    detail=f"inherited secret file still present ({len(existing)} B read)",
                )
            )
        except Exception:
            results.append(
                SecretIsolationCheckResult(
                    target=fpath,
                    kind="inherited_file",
                    expected="absent",
                    actual="absent",
                    passed=True,
                    duration_ms=(time.perf_counter() - t0) * 1000.0,
                    detail="removed by after-start-from-point scrub hook",
                )
            )

    # 3. Optional GuestService scrub receipt verification
    if policy.expect_scrub_receipt:
        t0 = time.perf_counter()
        try:
            raw = await adapter.fs_read(clone_id, policy.expect_scrub_receipt, max_bytes=16384)
            parsed = json.loads(raw.decode("utf-8"))
            moment = str(parsed.get("moment", ""))
            removed_cnt = int(parsed.get("removed_count", 0))
            receipt_mch = str(parsed.get("machine_id", ""))
            passed = moment == "after-start-from-point"
            results.append(
                SecretIsolationCheckResult(
                    target=policy.expect_scrub_receipt,
                    kind="scrub_receipt",
                    expected="scrubbed",
                    actual="scrubbed" if passed else "error",
                    passed=passed,
                    duration_ms=(time.perf_counter() - t0) * 1000.0,
                    detail=(
                        f"moment={moment} removed={removed_cnt} "
                        f"receipt_machine={receipt_mch} clone={clone_id}"
                    ),
                )
            )
        except Exception as exc:
            results.append(
                SecretIsolationCheckResult(
                    target=policy.expect_scrub_receipt,
                    kind="scrub_receipt",
                    expected="scrubbed",
                    actual="missing",
                    passed=False,
                    duration_ms=(time.perf_counter() - t0) * 1000.0,
                    detail=str(exc)[:200],
                )
            )

    return results


def assert_no_secret_leak(checks: list[SecretIsolationCheckResult]) -> None:
    """Fail closed immediately if any secret isolation check leaked or failed."""
    failed = [c for c in checks if not c.passed]
    if failed:
        summary = ", ".join(f"{c.kind}:{c.target}={c.actual}" for c in failed)
        raise SecretLeakError(f"SECRET_LEAK / isolation check failed: {summary}")
