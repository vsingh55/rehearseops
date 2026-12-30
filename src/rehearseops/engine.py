"""Crash-safe drill orchestrator for `verify` and `canary` rehearsals."""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from rehearseops.airgap import AirgapBreach, assert_no_airgap_breach, verify_airgap
from rehearseops.config import RehearseOpsConfig, TargetConfig
from rehearseops.db import StateStore
from rehearseops.diff_engine import collect_snapshot, compute_diff
from rehearseops.guards import AdmissionRefused, evaluate_admission
from rehearseops.models import (
    AirgapCheckResult,
    DiffReport,
    PointInfo,
    ProbeResult,
    RunKind,
    RunState,
    SecretIsolationCheckResult,
    Verdict,
)
from rehearseops.notify import send_notification
from rehearseops.offsite import inject_and_restore, stage_offsite_backup
from rehearseops.probes import run_all_probes
from rehearseops.proofs import ProofBundleInfo, write_signed_bundle
from rehearseops.reaper import ephemeral_labels, reap_orphans
from rehearseops.secret_isolation import (
    SecretLeakError,
    assert_no_secret_leak,
    verify_secret_isolation,
)
from rehearseops.virtax_adapter import ClusterAdapter

ProgressCallback = Callable[[str, str], None]


@dataclass(frozen=True)
class DrillOutcome:
    run_id: str
    kind: RunKind
    target: str
    point_id: str | None
    verdict: Verdict
    timings_ms: dict[str, float | None]
    pool_used_before: int | None
    pool_used_after: int | None
    pool_delta_bytes: int | None
    airgap_checks: list[AirgapCheckResult]
    baseline_probes: list[ProbeResult]
    post_probes: list[ProbeResult]
    diff: DiffReport | None
    cleanup_verified: bool
    proof: ProofBundleInfo | None
    source_mode: str = "point"
    offsite_meta: dict[str, Any] | None = None
    secret_isolation_checks: list[SecretIsolationCheckResult] = field(default_factory=list)
    error: str | None = None


def _new_run_id(kind: RunKind) -> str:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"{kind.value}-{stamp}-{uuid.uuid4().hex[:8]}"


def _emit(
    store: StateStore,
    run_id: str,
    step: str,
    message: str,
    on_progress: ProgressCallback | None,
    *,
    level: str = "info",
    payload: dict[str, Any] | None = None,
) -> None:
    store.append_event(run_id, step, message, level=level, payload=payload)
    if on_progress is not None:
        on_progress(step, message)


async def _teardown_resources(
    adapter: ClusterAdapter,
    store: StateStore,
    run_id: str,
    *,
    clone_id: str | None,
    disk_ids: list[str],
    network_id: str | None,
) -> bool:
    """Guaranteed teardown in strict dependency order: machine -> disks -> network."""
    ok = True
    if clone_id is not None:
        try:
            await adapter.stop_and_remove_machine(clone_id, remove_disks=False)
            store.mark_resource_cleaned(run_id, "machine", clone_id)
        except Exception:
            ok = False

    for disk_id in disk_ids:
        try:
            await adapter.remove_disk(disk_id)
            store.mark_resource_cleaned(run_id, "disk", disk_id)
        except Exception:
            ok = False

    if network_id is not None:
        try:
            await adapter.remove_network(network_id)
            store.mark_resource_cleaned(run_id, "network", network_id)
        except Exception:
            ok = False

    return ok


async def execute_drill(
    adapter: ClusterAdapter,
    store: StateStore,
    cfg: RehearseOpsConfig,
    target: TargetConfig,
    *,
    kind: RunKind,
    point_ref: str | None = None,
    canary_command: list[str] | None = None,
    reap_first: bool = True,
    on_progress: ProgressCallback | None = None,
) -> DrillOutcome:
    """Run a crash-safe `verify` or `canary` drill and emit an Ed25519-signed proof."""
    if kind == RunKind.CANARY and not canary_command:
        raise ValueError("canary_command is required when kind=RunKind.CANARY")

    run_id = _new_run_id(kind)
    cmd_display = " ".join(canary_command) if canary_command else None
    store.create_run(run_id, kind, target.name, point_id=point_ref, canary_command=cmd_display)

    prefix = cfg.cluster.label_prefix
    if not store.acquire_lock(
        target.name, run_id, max_concurrent=cfg.cluster.max_concurrent_drills
    ):
        msg = f"Target '{target.name}' is locked or max_concurrent_drills reached."
        store.finalize_run(run_id, RunState.ABORTED, Verdict.ERROR, error=msg)
        return DrillOutcome(
            run_id=run_id,
            kind=kind,
            target=target.name,
            point_id=point_ref,
            verdict=Verdict.ERROR,
            timings_ms={},
            pool_used_before=None,
            pool_used_after=None,
            pool_delta_bytes=None,
            airgap_checks=[],
            baseline_probes=[],
            post_probes=[],
            diff=None,
            cleanup_verified=True,
            proof=None,
            error=msg,
        )

    timings: dict[str, float | None] = {
        "capture": None,
        "copy": None,
        "boot": None,
        "airgap": None,
        "baseline": None,
        "action": None,
        "post": None,
        "teardown": None,
        "rto": None,
    }
    pool_before: int | None = None
    pool_after: int | None = None
    cluster_build = "unknown"
    source_machine_id = target.machine
    point: PointInfo | None = None
    clone_id: str | None = None
    copied_disk_ids: list[str] = []
    network_id: str | None = None
    airgap_checks: list[AirgapCheckResult] = []
    secret_isolation_checks: list[SecretIsolationCheckResult] = []
    baseline_probes: list[ProbeResult] = []
    post_probes: list[ProbeResult] = []
    diff: DiffReport | None = None
    verdict = Verdict.ERROR
    final_state = RunState.FAILED
    error_msg: str | None = None
    cleanup_verified = True
    action_exit_code: int | None = None

    eph_labels = ephemeral_labels(prefix, run_id=run_id, target=target.name)
    point_labels = {
        f"{prefix}.managed": "true",
        f"{prefix}.target": target.name,
        f"{prefix}.run": run_id,
    }

    try:
        # Step 0: Opportunistically clean orphaned resources from prior crashed runs
        if reap_first:
            reap_report = await reap_orphans(adapter, store, label_prefix=prefix)
            if reap_report.removed_count > 0:
                _emit(
                    store,
                    run_id,
                    "reap",
                    f"Reaped {reap_report.removed_count} orphaned ephemeral resource(s).",
                    on_progress,
                    level="warning",
                )

        # Step 1: Admission guard (alive workers + pool watermark + memory headroom)
        snap = await adapter.cluster_snapshot()
        cluster_build = snap.build
        pool_before = snap.pool_used_bytes
        admission = evaluate_admission(snap, cfg.cluster)
        if not admission.allowed:
            raise AdmissionRefused(admission.reason)

        store.set_run_state(run_id, RunState.ADMITTED)
        _emit(
            store,
            run_id,
            "admit",
            f"Admission passed (pool max {admission.max_volume_used_pct:.1f}% used).",
            on_progress,
        )

        # Step 2: Inspect source production machine (for prod-IP air-gap tests)
        source_machine = await adapter.get_machine(target.machine)
        source_machine_id = source_machine.id
        source_ips = tuple(n.address for n in source_machine.nets if n.address is not None)

        # Step 3: Capture a new Point or verify existing Point
        rto_start = time.perf_counter()
        if point_ref is not None:
            point = await adapter.get_point(point_ref)
            if point.failed is not None or not point.ready:
                raise RuntimeError(f"Point {point_ref} is not ready (failed={point.failed}).")
            _emit(store, run_id, "point", f"Using existing Point {point.id}.", on_progress)
        else:
            t0 = time.perf_counter()
            point = await adapter.capture_point(
                source_machine.id,
                name=f"{prefix}-{target.name}-{run_id[-8:]}",
                labels=point_labels,
                wait=True,
            )
            timings["capture"] = (time.perf_counter() - t0) * 1000.0
            store.record_resource(run_id, "point", point.id, ephemeral=False)
            _emit(
                store,
                run_id,
                "capture",
                f"Captured Point {point.id} in {timings['capture']:.1f} ms.",
                on_progress,
            )

        store.set_run_state(run_id, RunState.POINT_READY, point_id=point.id)
        store.heartbeat_lock(target.name, run_id)

        # Step 4: Copy ALL disks attached to the Point (boot + data disks)
        boot_disk_src = next((d.disk_id for d in point.disks if d.name == "boot"), None)
        if boot_disk_src is None:
            raise RuntimeError(f"Point {point.id} has no 'boot' disk attached.")

        t0 = time.perf_counter()
        if point_ref is not None:
            rto_start = t0
        boot_copy = await adapter.copy_disk(
            boot_disk_src,
            name=f"{prefix}-boot-{run_id[-8:]}",
            labels=eph_labels,
            wait=True,
        )
        copied_disk_ids.append(boot_copy.id)
        store.record_resource(run_id, "disk", boot_copy.id, ephemeral=True)

        data_disk_map: dict[str, str] = {}
        for p_disk in point.disks:
            if p_disk.name == "boot":
                continue
            data_copy = await adapter.copy_disk(
                p_disk.disk_id,
                name=f"{prefix}-{p_disk.name}-{run_id[-8:]}",
                labels=eph_labels,
                wait=True,
            )
            copied_disk_ids.append(data_copy.id)
            store.record_resource(run_id, "disk", data_copy.id, ephemeral=True)
            data_disk_map[p_disk.name] = data_copy.id
        timings["copy"] = (time.perf_counter() - t0) * 1000.0

        # Step 5: Create dedicated isolated eBPF network
        net = await adapter.create_network(
            name=f"{prefix}-airgap-{run_id[-8:]}",
            labels=eph_labels,
        )
        network_id = net.id
        store.record_resource(run_id, "network", network_id, ephemeral=True)
        store.set_run_state(run_id, RunState.RESOURCES_ALLOCATED)
        _emit(
            store,
            run_id,
            "allocate",
            f"Copied {len(copied_disk_ids)} disk(s) & created isolated net {network_id}.",
            on_progress,
        )

        # Step 6: Boot shadow clone with ALL NICs bound to isolated network & egress=False
        t0 = time.perf_counter()
        clone = await adapter.create_machine_from_point(
            point,
            boot_disk_id=boot_copy.id,
            data_disks=data_disk_map,
            isolated_network_id=network_id,
            name=f"{prefix}-clone-{run_id[-8:]}",
            labels=eph_labels,
        )
        clone_id = clone.id
        store.record_resource(run_id, "machine", clone_id, ephemeral=True)
        timings["boot"] = (time.perf_counter() - t0) * 1000.0
        store.set_run_state(run_id, RunState.CLONE_BOOTED)
        store.heartbeat_lock(target.name, run_id)
        _emit(
            store,
            run_id,
            "boot",
            f"Booted air-gapped clone {clone_id} in {timings['boot']:.1f} ms.",
            on_progress,
        )

        # Step 7: Empirical eBPF air-gap verification (FAIL CLOSED!)
        t0 = time.perf_counter()
        airgap_checks = await verify_airgap(
            adapter,
            clone_id,
            target.airgap,
            source_machine_ips=source_ips,
        )
        timings["airgap"] = (time.perf_counter() - t0) * 1000.0
        store.record_airgap_results(run_id, airgap_checks)
        assert_no_airgap_breach(airgap_checks)
        if any(not c.passed for c in airgap_checks):
            raise AirgapBreach("One or more air-gap / loopback sanity checks failed.")
        store.set_run_state(run_id, RunState.AIRGAP_VERIFIED)
        _emit(
            store,
            run_id,
            "airgap",
            f"Air-gap verified ({len(airgap_checks)}/{len(airgap_checks)} checks passed).",
            on_progress,
        )

        # Step 7b: Optional fork-safe HostService + GuestService secret isolation check
        if target.secret_isolation is not None and target.secret_isolation.verify_enabled:
            secret_isolation_checks = await verify_secret_isolation(
                adapter, clone_id, target.secret_isolation
            )
            store.record_secret_isolation_results(run_id, secret_isolation_checks)
            assert_no_secret_leak(secret_isolation_checks)
            _emit(
                store,
                run_id,
                "secret_isolation",
                (
                    f"Secret isolation verified ({len(secret_isolation_checks)}/"
                    f"{len(secret_isolation_checks)} checks passed)."
                ),
                on_progress,
            )

        # Measure pool usage while clone is live (captures CoW delta)
        live_snap = await adapter.cluster_snapshot()
        pool_after = live_snap.pool_used_bytes

        # Step 8: Baseline probes
        t0 = time.perf_counter()
        baseline_probes = await run_all_probes(adapter, clone_id, target.probes, phase="baseline")
        timings["baseline"] = (time.perf_counter() - t0) * 1000.0
        timings["probe"] = timings["baseline"]
        timings["rto"] = (time.perf_counter() - rto_start) * 1000.0
        for p_res in baseline_probes:
            store.record_probe(run_id, p_res)
        store.set_run_state(run_id, RunState.BASELINE_PROBED)
        _emit(
            store,
            run_id,
            "baseline",
            (
                f"Baseline probes: {sum(p.passed for p in baseline_probes)}/"
                f"{len(baseline_probes)} passed (RTO {timings['rto']:.1f} ms)."
            ),
            on_progress,
        )

        if kind == RunKind.VERIFY:
            all_ok = all(p.passed for p in baseline_probes)
            verdict = Verdict.PASS if all_ok else Verdict.FAIL
            final_state = RunState.DONE if all_ok else RunState.FAILED
        else:
            # Step 9 (Canary): baseline snapshot -> candidate cmd -> post probes -> diff
            assert canary_command is not None
            before_state = await collect_snapshot(adapter, clone_id, target.canary)
            store.heartbeat_lock(target.name, run_id)

            t0 = time.perf_counter()
            action_res = await adapter.exec_command(
                clone_id,
                canary_command,
                timeout_s=target.canary.command_timeout_s,
            )
            timings["action"] = (time.perf_counter() - t0) * 1000.0
            action_exit_code = action_res.exit_code
            store.set_run_state(run_id, RunState.ACTION_EXECUTED)
            _emit(
                store,
                run_id,
                "canary_cmd",
                f"Candidate command exited {action_res.exit_code} in {timings['action']:.1f} ms.",
                on_progress,
                level="info" if action_res.exit_code == 0 else "error",
                payload={
                    "exit_code": action_res.exit_code,
                    "stdout_tail": action_res.stdout[-500:],
                    "stderr_tail": action_res.stderr[-500:],
                },
            )

            t0 = time.perf_counter()
            post_probes = await run_all_probes(
                adapter, clone_id, target.probes, phase="post_change"
            )
            post_ms = (time.perf_counter() - t0) * 1000.0
            timings["post"] = post_ms
            timings["probe"] = (timings["baseline"] or 0.0) + post_ms
            for p_res in post_probes:
                store.record_probe(run_id, p_res)
            store.set_run_state(run_id, RunState.POST_PROBED)

            after_state = await collect_snapshot(adapter, clone_id, target.canary)
            diff = compute_diff(
                before_state,
                after_state,
                baseline_probes,
                post_probes,
                latency_probe_name=target.canary.http_latency_probe_name,
            )
            store.record_diff(run_id, diff)
            store.set_run_state(run_id, RunState.DIFFED)

            latency_ok = (
                diff.http_latency_delta_pct is None
                or diff.http_latency_delta_pct <= target.canary.http_regression_max_pct
            )
            all_post_ok = all(p.passed for p in post_probes)
            canary_ok = (
                action_res.exit_code == 0
                and all_post_ok
                and not diff.probe_regressions
                and latency_ok
            )
            verdict = Verdict.PASS if canary_ok else Verdict.FAIL
            final_state = RunState.DONE if canary_ok else RunState.FAILED

    except AdmissionRefused as exc:
        verdict = Verdict.ERROR
        final_state = RunState.ABORTED
        error_msg = str(exc)
        _emit(store, run_id, "admit", error_msg, on_progress, level="error")
    except AirgapBreach as exc:
        verdict = Verdict.FAIL
        final_state = RunState.ABORTED
        error_msg = str(exc)
        _emit(store, run_id, "airgap", error_msg, on_progress, level="error")
    except SecretLeakError as exc:
        verdict = Verdict.FAIL
        final_state = RunState.ABORTED
        error_msg = str(exc)
        _emit(store, run_id, "secret_isolation", error_msg, on_progress, level="error")
    except (asyncio.CancelledError, KeyboardInterrupt):
        verdict = Verdict.ABORTED
        final_state = RunState.ABORTED
        error_msg = "Drill interrupted by signal; ephemeral resources cleaned."
        _emit(store, run_id, "interrupt", error_msg, on_progress, level="warning")
    except Exception as exc:
        verdict = Verdict.ERROR
        final_state = RunState.FAILED
        error_msg = f"{type(exc).__name__}: {exc}"
        _emit(store, run_id, "error", error_msg, on_progress, level="error")
    finally:
        store.set_run_state(run_id, RunState.TEARING_DOWN)
        t0 = time.perf_counter()
        cleanup_verified = await _teardown_resources(
            adapter,
            store,
            run_id,
            clone_id=clone_id,
            disk_ids=copied_disk_ids,
            network_id=network_id,
        )
        timings["teardown"] = (time.perf_counter() - t0) * 1000.0
        store.release_lock(target.name, run_id)

    pool_delta = (
        pool_after - pool_before if pool_before is not None and pool_after is not None else None
    )

    # Sign tamper-evident proof bundle if private key exists
    proof_info: ProofBundleInfo | None = None
    if cfg.signing.key_path.exists():
        all_probes_payload = [
            {
                "phase": p.phase,
                "name": p.name,
                "kind": p.kind,
                "passed": p.passed,
                "duration_ms": round(p.duration_ms, 2),
                "exit_code": p.exit_code,
                "detail": p.detail,
            }
            for p in (*baseline_probes, *post_probes)
        ]
        airgap_payload = [
            {
                "target": c.target,
                "kind": c.kind,
                "expected": c.expected,
                "actual": c.actual,
                "passed": c.passed,
                "duration_ms": round(c.duration_ms, 2),
                "detail": c.detail,
            }
            for c in airgap_checks
        ]
        bundle_payload: dict[str, Any] = {
            "run_id": run_id,
            "kind": kind.value,
            "source_mode": "point",
            "target": target.name,
            "timestamp_utc": datetime.now(UTC).isoformat(),
            "virtax_cluster_version": cluster_build,
            "source_machine_id": source_machine_id,
            "point_id": point.id if point is not None else point_ref,
            "disk_ids_verified": [d.disk_id for d in point.disks] if point is not None else [],
            "canary_command": cmd_display,
            "canary_exit_code": action_exit_code,
            "timings_ms": {k: round(v, 2) if v is not None else None for k, v in timings.items()},
            "pool_telemetry": {
                "used_before": pool_before,
                "used_after": pool_after,
                "delta_bytes": pool_delta,
            },
            "airgap_evidence": airgap_payload,
            "secret_isolation_evidence": [
                {
                    "target": c.target,
                    "kind": c.kind,
                    "expected": c.expected,
                    "actual": c.actual,
                    "passed": c.passed,
                    "duration_ms": round(c.duration_ms, 2),
                    "detail": c.detail,
                }
                for c in secret_isolation_checks
            ],
            "probes": all_probes_payload,
            "diff_summary": diff.to_dict() if diff is not None else None,
            "offsite_metadata": None,
            "rto_comparison": None,
            "cleanup_verified": cleanup_verified,
            "verdict": verdict.value,
            "error": error_msg,
        }
        proof_info = write_signed_bundle(
            bundle_payload,
            proofs_dir=cfg.signing.proofs_dir,
            private_key_path=cfg.signing.key_path,
        )
        store.record_proof(
            proof_info.proof_id,
            run_id,
            str(proof_info.bundle_path),
            proof_info.signature_b64,
            proof_info.pubkey_fingerprint,
            verdict,
        )
        store.set_run_state(run_id, RunState.PROOF_SIGNED)
        _emit(
            store,
            run_id,
            "proof",
            f"Signed Ed25519 proof {proof_info.proof_id[:16]}…",
            on_progress,
        )

    store.finalize_run(
        run_id,
        final_state,
        verdict,
        timings_ms=timings,
        pool_used_before=pool_before,
        pool_used_after=pool_after,
        pool_delta_bytes=pool_delta,
        cleanup_verified=cleanup_verified,
        error=error_msg,
        proof_id=proof_info.proof_id if proof_info is not None else None,
    )

    await send_notification(
        cfg.notifications,
        run_id=run_id,
        kind=kind.value,
        target=target.name,
        verdict=verdict,
        rto_ms=timings["rto"],
        proof_id=proof_info.proof_id if proof_info is not None else None,
        error=error_msg,
    )

    return DrillOutcome(
        run_id=run_id,
        kind=kind,
        target=target.name,
        point_id=point.id if point is not None else point_ref,
        verdict=verdict,
        timings_ms=timings,
        pool_used_before=pool_before,
        pool_used_after=pool_after,
        pool_delta_bytes=pool_delta,
        airgap_checks=airgap_checks,
        baseline_probes=baseline_probes,
        post_probes=post_probes,
        diff=diff,
        cleanup_verified=cleanup_verified,
        proof=proof_info,
        source_mode="point",
        secret_isolation_checks=secret_isolation_checks,
        error=error_msg,
    )


async def execute_offsite_drill(
    adapter: ClusterAdapter,
    store: StateStore,
    cfg: RehearseOpsConfig,
    target: TargetConfig,
    *,
    reap_first: bool = True,
    on_progress: ProgressCallback | None = None,
) -> DrillOutcome:
    """Restore an offsite backup (plain/encrypted/restic) into a fresh air-gapped microVM."""
    if target.offsite is None:
        raise ValueError(f"Target '{target.name}' has no 'offsite:' configuration.")
    offsite_cfg = target.offsite

    run_id = _new_run_id(RunKind.VERIFY)
    store.create_run(run_id, RunKind.VERIFY, target.name, source_mode="offsite")

    prefix = cfg.cluster.label_prefix
    if not store.acquire_lock(
        target.name, run_id, max_concurrent=cfg.cluster.max_concurrent_drills
    ):
        msg = f"Target '{target.name}' is locked or max_concurrent_drills reached."
        store.finalize_run(run_id, RunState.ABORTED, Verdict.ERROR, error=msg)
        return DrillOutcome(
            run_id=run_id,
            kind=RunKind.VERIFY,
            target=target.name,
            point_id=None,
            verdict=Verdict.ERROR,
            timings_ms={},
            pool_used_before=None,
            pool_used_after=None,
            pool_delta_bytes=None,
            airgap_checks=[],
            baseline_probes=[],
            post_probes=[],
            diff=None,
            cleanup_verified=True,
            proof=None,
            source_mode="offsite",
            error=msg,
        )

    timings: dict[str, float | None] = {
        "capture": None,
        "copy": None,
        "boot": None,
        "airgap": None,
        "baseline": None,
        "action": None,
        "post": None,
        "teardown": None,
        "rto": None,
    }
    pool_before: int | None = None
    pool_after: int | None = None
    cluster_build = "unknown"
    source_machine_id = target.machine
    boot_disk_id: str | None = None
    network_id: str | None = None
    restore_vm_id: str | None = None
    airgap_checks: list[AirgapCheckResult] = []
    baseline_probes: list[ProbeResult] = []
    offsite_meta: dict[str, Any] | None = None
    verdict = Verdict.ERROR
    final_state = RunState.FAILED
    error_msg: str | None = None
    cleanup_verified = True
    eph_labels = ephemeral_labels(prefix, run_id=run_id, target=target.name)

    try:
        if reap_first:
            reap_report = await reap_orphans(adapter, store, label_prefix=prefix)
            if reap_report.removed_count > 0:
                _emit(
                    store,
                    run_id,
                    "reap",
                    f"Reaped {reap_report.removed_count} orphaned ephemeral resource(s).",
                    on_progress,
                    level="warning",
                )

        snap = await adapter.cluster_snapshot()
        cluster_build = snap.build
        pool_before = snap.pool_used_bytes
        admission = evaluate_admission(snap, cfg.cluster)
        if not admission.allowed:
            raise AdmissionRefused(admission.reason)
        store.set_run_state(run_id, RunState.ADMITTED)
        _emit(
            store,
            run_id,
            "admit",
            f"Admission passed (pool max {admission.max_volume_used_pct:.1f}% used).",
            on_progress,
        )

        # Stage & checksum-verify offsite artifact BEFORE allocating VM resources
        staged = stage_offsite_backup(offsite_cfg)
        offsite_meta = staged.to_metadata()
        _emit(
            store,
            run_id,
            "stage",
            f"Staged {staged.kind} ({staged.size_bytes} B, sha256={staged.sha256[:12]}…).",
            on_progress,
        )

        # Look up prod machine IPs if available (so air-gap check proves isolation from prod)
        source_ips: tuple[str, ...] = ()
        try:
            src_m = await adapter.get_machine(target.machine)
            source_machine_id = src_m.id
            source_ips = tuple(n.address for n in src_m.nets if n.address is not None)
        except Exception:
            source_ips = ()

        rto_start = time.perf_counter()
        t0 = time.perf_counter()
        boot_disk = await adapter.create_boot_disk_from_oci(
            offsite_cfg.image,
            name=f"{prefix}-dr-boot-{run_id[-8:]}",
            labels=eph_labels,
        )
        boot_disk_id = boot_disk.id
        store.record_resource(run_id, "disk", boot_disk_id, ephemeral=True)
        timings["copy"] = (time.perf_counter() - t0) * 1000.0

        net = await adapter.create_network(
            name=f"{prefix}-dr-net-{run_id[-8:]}",
            labels=eph_labels,
        )
        network_id = net.id
        store.record_resource(run_id, "network", network_id, ephemeral=True)
        store.set_run_state(run_id, RunState.RESOURCES_ALLOCATED)

        t0 = time.perf_counter()
        vm = await adapter.create_machine_from_disk(
            boot_disk_id,
            cpus=offsite_cfg.cpus,
            memory_bytes=offsite_cfg.memory_mib * 1024 * 1024,
            command=offsite_cfg.command,
            isolated_network_id=network_id,
            name=f"{prefix}-dr-{run_id[-8:]}",
            labels=eph_labels,
        )
        restore_vm_id = vm.id
        store.record_resource(run_id, "machine", restore_vm_id, ephemeral=True)
        timings["boot"] = (time.perf_counter() - t0) * 1000.0
        store.set_run_state(run_id, RunState.CLONE_BOOTED)
        _emit(
            store,
            run_id,
            "boot",
            f"Booted empty air-gapped cold-DR VM {restore_vm_id} in {timings['boot']:.1f} ms.",
            on_progress,
        )

        # Verify eBPF air-gap BEFORE injecting backup ciphertext / decrypt key
        t0 = time.perf_counter()
        airgap_checks = await verify_airgap(
            adapter, restore_vm_id, target.airgap, source_machine_ips=source_ips
        )
        timings["airgap"] = (time.perf_counter() - t0) * 1000.0
        store.record_airgap_results(run_id, airgap_checks)
        assert_no_airgap_breach(airgap_checks)
        if any(not c.passed for c in airgap_checks):
            raise AirgapBreach("One or more air-gap / loopback sanity checks failed.")
        store.set_run_state(run_id, RunState.AIRGAP_VERIFIED)
        _emit(
            store,
            run_id,
            "airgap",
            f"Air-gap verified ({len(airgap_checks)}/{len(airgap_checks)} checks passed).",
            on_progress,
        )

        # Inject encrypted artifact, decrypt inside guest, and execute restore_cmd
        restore_ms, restore_rc, restore_err = await inject_and_restore(
            adapter, restore_vm_id, offsite_cfg, staged
        )
        timings["action"] = restore_ms
        store.set_run_state(run_id, RunState.ACTION_EXECUTED)
        _emit(
            store,
            run_id,
            "restore",
            f"Cold-DR restore exited {restore_rc} in {restore_ms:.1f} ms.",
            on_progress,
            level="info" if restore_rc == 0 else "error",
            payload={"exit_code": restore_rc, "stderr_tail": restore_err},
        )
        if restore_rc != 0:
            raise RuntimeError(f"Offsite restore command failed (exit {restore_rc}): {restore_err}")

        live_snap = await adapter.cluster_snapshot()
        pool_after = live_snap.pool_used_bytes

        t0 = time.perf_counter()
        baseline_probes = await run_all_probes(
            adapter, restore_vm_id, target.probes, phase="baseline"
        )
        timings["baseline"] = (time.perf_counter() - t0) * 1000.0
        timings["probe"] = timings["baseline"]
        timings["rto"] = (time.perf_counter() - rto_start) * 1000.0
        for p_res in baseline_probes:
            store.record_probe(run_id, p_res)
        store.set_run_state(run_id, RunState.BASELINE_PROBED)
        _emit(
            store,
            run_id,
            "verify",
            (
                f"Cold-DR probes: {sum(p.passed for p in baseline_probes)}/"
                f"{len(baseline_probes)} passed (Cold-DR RTO {timings['rto']:.1f} ms)."
            ),
            on_progress,
        )

        all_ok = all(p.passed for p in baseline_probes)
        verdict = Verdict.PASS if all_ok else Verdict.FAIL
        final_state = RunState.DONE if all_ok else RunState.FAILED

    except AdmissionRefused as exc:
        verdict = Verdict.ERROR
        final_state = RunState.ABORTED
        error_msg = str(exc)
        _emit(store, run_id, "admit", error_msg, on_progress, level="error")
    except AirgapBreach as exc:
        verdict = Verdict.FAIL
        final_state = RunState.ABORTED
        error_msg = str(exc)
        _emit(store, run_id, "airgap", error_msg, on_progress, level="error")
    except SecretLeakError as exc:
        verdict = Verdict.FAIL
        final_state = RunState.ABORTED
        error_msg = str(exc)
        _emit(store, run_id, "secret_isolation", error_msg, on_progress, level="error")
    except (asyncio.CancelledError, KeyboardInterrupt):
        verdict = Verdict.ABORTED
        final_state = RunState.ABORTED
        error_msg = "Offsite drill interrupted by signal; ephemeral resources cleaned."
        _emit(store, run_id, "interrupt", error_msg, on_progress, level="warning")
    except Exception as exc:
        verdict = Verdict.ERROR
        final_state = RunState.FAILED
        error_msg = f"{type(exc).__name__}: {exc}"
        _emit(store, run_id, "error", error_msg, on_progress, level="error")
    finally:
        store.set_run_state(run_id, RunState.TEARING_DOWN)
        t0 = time.perf_counter()
        cleanup_verified = await _teardown_resources(
            adapter,
            store,
            run_id,
            clone_id=restore_vm_id,
            disk_ids=[boot_disk_id] if boot_disk_id else [],
            network_id=network_id,
        )
        timings["teardown"] = (time.perf_counter() - t0) * 1000.0
        store.release_lock(target.name, run_id)

    pool_delta = (
        pool_after - pool_before if pool_before is not None and pool_after is not None else None
    )
    latest_pt_rto = store.latest_point_rto_ms(target.name)
    rto_comparison: dict[str, Any] | None = None
    if latest_pt_rto is not None and timings["rto"] is not None and latest_pt_rto > 0:
        rto_comparison = {
            "latest_point_rto_ms": round(latest_pt_rto, 2),
            "this_rto_ms": round(timings["rto"], 2),
            "ratio": round(timings["rto"] / latest_pt_rto, 2),
        }

    proof_info: ProofBundleInfo | None = None
    if cfg.signing.key_path.exists():
        bundle_payload = {
            "run_id": run_id,
            "kind": RunKind.VERIFY.value,
            "source_mode": "offsite",
            "target": target.name,
            "timestamp_utc": datetime.now(UTC).isoformat(),
            "virtax_cluster_version": cluster_build,
            "source_machine_id": source_machine_id,
            "point_id": None,
            "disk_ids_verified": [boot_disk_id] if boot_disk_id else [],
            "canary_command": None,
            "canary_exit_code": None,
            "timings_ms": {k: round(v, 2) if v is not None else None for k, v in timings.items()},
            "pool_telemetry": {
                "used_before": pool_before,
                "used_after": pool_after,
                "delta_bytes": pool_delta,
            },
            "airgap_evidence": [
                {
                    "target": c.target,
                    "kind": c.kind,
                    "expected": c.expected,
                    "actual": c.actual,
                    "passed": c.passed,
                    "duration_ms": round(c.duration_ms, 2),
                    "detail": c.detail,
                }
                for c in airgap_checks
            ],
            "probes": [
                {
                    "phase": p.phase,
                    "name": p.name,
                    "kind": p.kind,
                    "passed": p.passed,
                    "duration_ms": round(p.duration_ms, 2),
                    "exit_code": p.exit_code,
                    "detail": p.detail,
                }
                for p in baseline_probes
            ],
            "diff_summary": None,
            "offsite_metadata": offsite_meta,
            "rto_comparison": rto_comparison,
            "cleanup_verified": cleanup_verified,
            "verdict": verdict.value,
            "error": error_msg,
        }
        proof_info = write_signed_bundle(
            bundle_payload,
            proofs_dir=cfg.signing.proofs_dir,
            private_key_path=cfg.signing.key_path,
        )
        store.record_proof(
            proof_info.proof_id,
            run_id,
            str(proof_info.bundle_path),
            proof_info.signature_b64,
            proof_info.pubkey_fingerprint,
            verdict,
        )
        store.set_run_state(run_id, RunState.PROOF_SIGNED)
        _emit(
            store,
            run_id,
            "proof",
            f"Signed Ed25519 cold-DR proof {proof_info.proof_id[:16]}…",
            on_progress,
        )

    store.finalize_run(
        run_id,
        final_state,
        verdict,
        timings_ms=timings,
        pool_used_before=pool_before,
        pool_used_after=pool_after,
        pool_delta_bytes=pool_delta,
        cleanup_verified=cleanup_verified,
        error=error_msg,
        proof_id=proof_info.proof_id if proof_info is not None else None,
        offsite_meta=offsite_meta,
    )

    await send_notification(
        cfg.notifications,
        run_id=run_id,
        kind="verify-offsite",
        target=target.name,
        verdict=verdict,
        rto_ms=timings["rto"],
        proof_id=proof_info.proof_id if proof_info is not None else None,
        error=error_msg,
    )

    return DrillOutcome(
        run_id=run_id,
        kind=RunKind.VERIFY,
        target=target.name,
        point_id=None,
        verdict=verdict,
        timings_ms=timings,
        pool_used_before=pool_before,
        pool_used_after=pool_after,
        pool_delta_bytes=pool_delta,
        airgap_checks=airgap_checks,
        baseline_probes=baseline_probes,
        post_probes=[],
        diff=None,
        cleanup_verified=cleanup_verified,
        proof=proof_info,
        source_mode="offsite",
        offsite_meta=offsite_meta,
        error=error_msg,
    )
