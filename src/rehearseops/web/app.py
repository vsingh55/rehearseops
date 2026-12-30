"""Lightweight local FastAPI dashboard for RehearseOps (127.0.0.1 only)."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from rehearseops import __version__
from rehearseops.config import RehearseOpsConfig
from rehearseops.db import StateStore
from rehearseops.engine import execute_drill
from rehearseops.models import RunKind
from rehearseops.proofs import verify_proof_bundle
from rehearseops.reaper import reap_orphans
from rehearseops.retention import plan_retention
from rehearseops.virtax_adapter import ClusterAdapter

TEMPLATES_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"
ALLOWED_PROOF_FILES = frozenset({"bundle.json", "bundle.sig", "report.md", "report.html"})


def _build_rto_chart(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute coordinates for a crisp server-rendered SVG RTO trend chart."""
    points_src = [r for r in reversed(runs) if r.get("rto_ms") is not None][-24:]
    if not points_src:
        return {"has_data": False, "points": [], "polyline": "", "max_ms": 0.0, "y_ticks": []}

    width, height = 640, 180
    pad_l, pad_r, pad_t, pad_b = 52, 18, 18, 28
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b

    max_ms = max(float(r["rto_ms"]) for r in points_src)
    scale_max = max(100.0, max_ms * 1.15)
    count = len(points_src)
    step_x = plot_w / max(1, count - 1) if count > 1 else 0.0

    chart_points: list[dict[str, Any]] = []
    coords: list[str] = []
    for idx, row in enumerate(points_src):
        rto = float(row["rto_ms"])
        x = pad_l + (idx * step_x if count > 1 else plot_w / 2.0)
        y = pad_t + plot_h - (rto / scale_max) * plot_h
        coords.append(f"{x:.1f},{y:.1f}")
        chart_points.append(
            {
                "id": str(row["id"]),
                "x": round(x, 1),
                "y": round(y, 1),
                "rto_ms": round(rto, 1),
                "kind": str(row["kind"]),
                "source_mode": str(row.get("source_mode") or "point"),
                "verdict": str(row.get("verdict") or "running"),
                "target": str(row["target"]),
            }
        )

    y_ticks = [
        {"label": f"{int(scale_max * frac)}ms", "y": round(pad_t + plot_h * (1.0 - frac), 1)}
        for frac in (0.0, 0.5, 1.0)
    ]
    return {
        "has_data": True,
        "width": width,
        "height": height,
        "pad_l": pad_l,
        "pad_r": pad_r,
        "plot_bottom": pad_t + plot_h,
        "polyline": " ".join(coords),
        "points": chart_points,
        "max_ms": round(max_ms, 1),
        "y_ticks": y_ticks,
    }


def _median(values: list[float]) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return round(ordered[mid], 1)
    return round((ordered[mid - 1] + ordered[mid]) / 2.0, 1)


def _parse_offsite_meta(raw: Any) -> dict[str, Any] | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else None
    except ValueError:
        return None


def _compute_rto_comparison(
    run: dict[str, Any],
    *,
    latest_point_rto_ms: float | None,
    proof_bundle_path: Path | None,
) -> dict[str, Any] | None:
    if str(run.get("source_mode") or "point") != "offsite":
        return None
    if proof_bundle_path is not None and proof_bundle_path.exists():
        try:
            payload = json.loads(proof_bundle_path.read_text(encoding="utf-8"))
            cmp_data = payload.get("rto_comparison")
            if isinstance(cmp_data, dict) and cmp_data.get("latest_point_rto_ms") is not None:
                return cmp_data
        except Exception:
            pass
    this_rto = run.get("rto_ms")
    if latest_point_rto_ms is None or this_rto is None or latest_point_rto_ms <= 0:
        return None
    this_val = float(this_rto)
    return {
        "latest_point_rto_ms": round(latest_point_rto_ms, 2),
        "this_rto_ms": round(this_val, 2),
        "ratio": round(this_val / latest_point_rto_ms, 2),
    }


def _check_same_origin(request: Request) -> None:
    sec_site = request.headers.get("sec-fetch-site")
    if sec_site and sec_site not in ("same-origin", "none"):
        raise HTTPException(status_code=403, detail="Cross-site POST blocked")


def create_app(
    cfg: RehearseOpsConfig,
    *,
    adapter_factory: Callable[[RehearseOpsConfig], ClusterAdapter] | None = None,
) -> FastAPI:
    """Create the hardened local RehearseOps FastAPI dashboard."""
    app = FastAPI(title="RehearseOps Local Dashboard", version=__version__, docs_url=None)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    @app.middleware("http")
    async def security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'none'; style-src 'self'; "
            "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin-allow-popups"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "camera=(), geolocation=(), microphone=()"
        response.headers["Vary"] = "Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site"
        return response

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request) -> Response:
        with StateStore(cfg.db_path) as store:
            runs = store.list_runs(limit=40)
            orphans = store.uncleaned_resources()
            latest_airgap = "n/a"
            latest_secret_isolation = "n/a"
            for r in runs:
                probes = store.get_run_probes(str(r["id"]))
                if latest_airgap == "n/a":
                    ag = [p for p in probes if p["phase"] == "airgap"]
                    if ag:
                        latest_airgap = "VERIFIED" if all(p["passed"] for p in ag) else "BREACH"
                if latest_secret_isolation == "n/a":
                    si = [p for p in probes if p["phase"] == "secret_isolation"]
                    if si:
                        latest_secret_isolation = (
                            "VERIFIED" if all(p["passed"] for p in si) else "LEAK"
                        )
                if latest_airgap != "n/a" and latest_secret_isolation != "n/a":
                    break

        total = len(runs)
        finished = [r for r in runs if r.get("verdict") is not None]
        passed = sum(1 for r in finished if r["verdict"] == "pass")
        pass_rate = round((passed / len(finished)) * 100.0, 1) if finished else 0.0
        point_rto_values = [
            float(r["rto_ms"])
            for r in runs
            if r.get("rto_ms") is not None and str(r.get("source_mode") or "point") == "point"
        ]
        offsite_rto_values = [
            float(r["rto_ms"])
            for r in runs
            if r.get("rto_ms") is not None and str(r.get("source_mode") or "point") == "offsite"
        ]
        median_point_rto = _median(point_rto_values)
        median_offsite_rto = _median(offsite_rto_values)
        latest_pool = runs[0].get("pool_used_after") if runs else None
        latest_delta = runs[0].get("pool_delta_bytes") if runs else None
        has_active = any(r.get("verdict") is None for r in runs)

        return templates.TemplateResponse(
            request=request,
            name="index.html",
            context={
                "version": __version__,
                "active_nav": "overview",
                "has_active": has_active,
                "runs": runs,
                "kpis": {
                    "total_drills": total,
                    "pass_rate": pass_rate,
                    "median_rto_ms": median_point_rto,
                    "median_offsite_rto_ms": median_offsite_rto,
                    "offsite_count": len(offsite_rto_values),
                    "latest_airgap": latest_airgap,
                    "latest_secret_isolation": latest_secret_isolation,
                    "orphan_count": len(orphans),
                    "latest_pool_used": latest_pool,
                    "latest_pool_delta": latest_delta,
                },
                "chart": _build_rto_chart(runs),
                "targets": [t.name for t in cfg.targets],
            },
        )

    @app.get("/runs/{run_id}", response_class=HTMLResponse)
    def run_detail(request: Request, run_id: str) -> Response:
        with StateStore(cfg.db_path) as store:
            run = store.get_run(run_id)
            if run is None:
                raise HTTPException(status_code=404, detail="Run not found")
            events = store.get_run_events(run_id)
            probes = store.get_run_probes(run_id)
            diff = store.get_run_diff(run_id)
            proof_row = store.get_proof(str(run["proof_id"])) if run.get("proof_id") else None
            latest_pt_rto = store.latest_point_rto_ms(str(run["target"]))

        airgap_checks = [p for p in probes if p["phase"] == "airgap"]
        secret_isolation_checks = [p for p in probes if p["phase"] == "secret_isolation"]
        baseline_probes = [p for p in probes if p["phase"] == "baseline"]
        post_probes = [p for p in probes if p["phase"] == "post_change"]
        source_mode = str(run.get("source_mode") or "point")
        offsite_meta = _parse_offsite_meta(run.get("offsite_meta_json"))

        verification = None
        bundle_path: Path | None = None
        if proof_row is not None:
            bundle_path = Path(str(proof_row["bundle_path"]))
            verification = verify_proof_bundle(
                bundle_path,
                cfg.signing.public_key_path,
                expected_proof_id=str(proof_row["proof_id"]),
            )
        rto_comparison = _compute_rto_comparison(
            run,
            latest_point_rto_ms=latest_pt_rto,
            proof_bundle_path=bundle_path,
        )

        return templates.TemplateResponse(
            request=request,
            name="run_detail.html",
            context={
                "version": __version__,
                "active_nav": "overview",
                "run": run,
                "source_mode": source_mode,
                "offsite_meta": offsite_meta,
                "rto_comparison": rto_comparison,
                "events": events,
                "airgap_checks": airgap_checks,
                "secret_isolation_checks": secret_isolation_checks,
                "baseline_probes": baseline_probes,
                "post_probes": post_probes,
                "diff": diff,
                "proof": proof_row,
                "verification": verification,
            },
        )

    @app.get("/points", response_class=HTMLResponse)
    async def points_page(request: Request) -> Response:
        with StateStore(cfg.db_path) as store:
            latest_pass = {t.name: store.latest_passing_point_id(t.name) for t in cfg.targets}
            recent = store.list_runs(limit=100)

        target_points: list[dict[str, Any]] = []
        if adapter_factory is not None:
            adapter = adapter_factory(cfg)
            try:
                for tgt in cfg.targets:
                    try:
                        machine = await adapter.get_machine(tgt.machine)
                        pts = await adapter.list_points(
                            of=machine.id,
                            labels={
                                f"{cfg.cluster.label_prefix}.managed": "true",
                                f"{cfg.cluster.label_prefix}.target": tgt.name,
                            },
                        )
                        decisions = {
                            d.point_id: d
                            for d in plan_retention(
                                pts,
                                tgt.retention,
                                latest_passing_point_id=latest_pass.get(tgt.name),
                            )
                        }
                        for p in sorted(pts, key=lambda item: item.made, reverse=True):
                            dec = decisions.get(p.id)
                            target_points.append(
                                {
                                    "target": tgt.name,
                                    "id": p.id,
                                    "name": p.name or "—",
                                    "made": p.made.isoformat(),
                                    "disk_count": len(p.disks),
                                    "tags": list(p.tags),
                                    "action": dec.action if dec else "keep",
                                    "reason": dec.reason if dec else "—",
                                }
                            )
                    except Exception:
                        continue
            finally:
                await adapter.close()

        # Fallback summary from SQLite runs if no live adapter connected
        if not target_points:
            seen: set[str] = set()
            for r in recent:
                pid = r.get("point_id")
                if pid and str(pid) not in seen:
                    seen.add(str(pid))
                    target_points.append(
                        {
                            "target": str(r["target"]),
                            "id": str(pid),
                            "name": "—",
                            "made": str(r["started_at"]),
                            "disk_count": 0,
                            "tags": [],
                            "action": "keep"
                            if latest_pass.get(str(r["target"])) == pid
                            else "recorded",
                            "reason": "latest-verified-pass"
                            if latest_pass.get(str(r["target"])) == pid
                            else f"last verdict: {r.get('verdict') or r.get('state')}",
                        }
                    )

        return templates.TemplateResponse(
            request=request,
            name="points.html",
            context={
                "version": __version__,
                "active_nav": "points",
                "points": target_points,
                "targets": [t.name for t in cfg.targets],
                "actions_enabled": adapter_factory is not None,
            },
        )

    @app.post("/actions/verify")
    async def trigger_verify(request: Request) -> Response:
        _check_same_origin(request)
        if adapter_factory is None:
            raise HTTPException(status_code=503, detail="Live adapter not configured")
        body = (await request.body()).decode("utf-8", errors="replace")
        form_data = parse_qs(body)
        target_values = form_data.get("target")
        if not target_values or not target_values[0]:
            raise HTTPException(status_code=400, detail="Missing target")
        target = target_values[0]
        try:
            tgt = cfg.get_target(target)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        adapter = adapter_factory(cfg)
        try:
            with StateStore(cfg.db_path) as store:
                outcome = await execute_drill(adapter, store, cfg, tgt, kind=RunKind.VERIFY)
        finally:
            await adapter.close()
        return RedirectResponse(url=f"/runs/{outcome.run_id}", status_code=303)

    @app.post("/actions/reap")
    async def trigger_reap(request: Request) -> Response:
        _check_same_origin(request)
        if adapter_factory is None:
            raise HTTPException(status_code=503, detail="Live adapter not configured")
        adapter = adapter_factory(cfg)
        try:
            with StateStore(cfg.db_path) as store:
                await reap_orphans(adapter, store, label_prefix=cfg.cluster.label_prefix)
        finally:
            await adapter.close()
        return RedirectResponse(url="/points", status_code=303)

    @app.get("/proofs/{proof_id}/{filename}")
    def download_proof(proof_id: str, filename: str) -> FileResponse:
        if filename not in ALLOWED_PROOF_FILES or len(proof_id) != 64:
            raise HTTPException(status_code=404, detail="Not found")
        if not all(c in "0123456789abcdef" for c in proof_id):
            raise HTTPException(status_code=404, detail="Not found")
        with StateStore(cfg.db_path) as store:
            row = store.get_proof(proof_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Proof not found")
        bundle_dir = Path(str(row["bundle_path"])).parent.resolve()
        target_file = (bundle_dir / filename).resolve()
        if target_file.parent != bundle_dir or not target_file.exists():
            raise HTTPException(status_code=404, detail="File not found")
        return FileResponse(path=str(target_file), filename=f"{proof_id[:12]}-{filename}")

    @app.get("/api/health")
    def api_health() -> JSONResponse:
        return JSONResponse({"status": "ok", "version": __version__})

    @app.get("/api/runs")
    def api_runs(limit: int = 50) -> JSONResponse:
        capped = max(1, min(200, limit))
        with StateStore(cfg.db_path) as store:
            return JSONResponse({"runs": store.list_runs(limit=capped)})

    @app.get("/api/runs/{run_id}")
    def api_run_detail(run_id: str) -> JSONResponse:
        with StateStore(cfg.db_path) as store:
            run = store.get_run(run_id)
            if run is None:
                raise HTTPException(status_code=404, detail="Run not found")
            latest_pt_rto = store.latest_point_rto_ms(str(run["target"]))
            proof_row = store.get_proof(str(run["proof_id"])) if run.get("proof_id") else None
            bundle_path = Path(str(proof_row["bundle_path"])) if proof_row else None
            return JSONResponse(
                {
                    "run": run,
                    "source_mode": str(run.get("source_mode") or "point"),
                    "offsite_meta": _parse_offsite_meta(run.get("offsite_meta_json")),
                    "rto_comparison": _compute_rto_comparison(
                        run,
                        latest_point_rto_ms=latest_pt_rto,
                        proof_bundle_path=bundle_path,
                    ),
                    "events": store.get_run_events(run_id),
                    "probes": store.get_run_probes(run_id),
                    "diff": store.get_run_diff(run_id),
                }
            )

    @app.get("/api/proofs/{proof_id}")
    def api_proof(proof_id: str) -> JSONResponse:
        with StateStore(cfg.db_path) as store:
            row = store.get_proof(proof_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Proof not found")
        verification = verify_proof_bundle(
            Path(str(row["bundle_path"])),
            cfg.signing.public_key_path,
            expected_proof_id=proof_id,
        )
        return JSONResponse(
            {
                "proof_id": proof_id,
                "verdict": row["verdict"],
                "created_at": row["created_at"],
                "valid": verification.valid,
                "reason": verification.reason,
                "pubkey_fingerprint": verification.pubkey_fingerprint,
            }
        )

    return app
