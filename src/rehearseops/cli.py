"""Command-line interface for RehearseOps."""

from __future__ import annotations

import asyncio
import os
import shlex
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from rehearseops import __version__
from rehearseops.config import RehearseOpsConfig, load_config
from rehearseops.db import StateStore
from rehearseops.engine import DrillOutcome, execute_drill, execute_offsite_drill
from rehearseops.models import RunKind, Verdict
from rehearseops.proofs import generate_keypair, verify_proof_bundle
from rehearseops.reaper import reap_orphans
from rehearseops.retention import apply_retention
from rehearseops.virtax_adapter import VirtaxAdapter

app = typer.Typer(
    name="rehearseops",
    help=(
        "Crash-safe, air-gapped recovery proof and upgrade rehearsal engine "
        "for Virtax microVMs with Ed25519-signed evidence."
    ),
    no_args_is_help=True,
)
console = Console()


def _make_adapter(cfg: RehearseOpsConfig) -> VirtaxAdapter:
    api = os.environ.get(cfg.cluster.api_env)
    api_key = os.environ.get(cfg.cluster.key_env)
    return VirtaxAdapter(api=api, api_key=api_key)


def _print_outcome(outcome: DrillOutcome) -> None:
    color = "green" if outcome.verdict == Verdict.PASS else "red"
    console.print(f"\n[bold {color}]Verdict: {outcome.verdict.value.upper()}[/bold {color}]")
    table = Table(show_header=False, box=None)
    table.add_row("Run ID", outcome.run_id)
    table.add_row("Kind", outcome.kind.value)
    table.add_row("Source Mode", outcome.source_mode)
    table.add_row("Target", outcome.target)
    table.add_row("Point ID", outcome.point_id or "—")
    rto = outcome.timings_ms.get("rto")
    table.add_row("RTO", f"{rto:.1f} ms" if rto is not None else "—")
    if outcome.offsite_meta is not None:
        table.add_row("Backup Kind", str(outcome.offsite_meta.get("kind")))
        table.add_row("Backup SHA-256", str(outcome.offsite_meta.get("artifact_sha256")))
        table.add_row("Encrypted", str(outcome.offsite_meta.get("encrypted")))
    delta_txt = f"{outcome.pool_delta_bytes} bytes" if outcome.pool_delta_bytes is not None else "—"
    table.add_row("Pool Delta", delta_txt)
    table.add_row("Cleanup Verified", str(outcome.cleanup_verified))
    if outcome.proof is not None:
        table.add_row("Proof SHA-256", outcome.proof.proof_id)
        table.add_row("Proof Bundle", str(outcome.proof.bundle_dir))
    if outcome.error:
        table.add_row("Error", outcome.error)
    console.print(table)


@app.command()
def version() -> None:
    """Print the RehearseOps version."""
    console.print(f"rehearseops {__version__}")


@app.command()
def status(
    config: Annotated[Path, typer.Option("--config", "-c")] = Path("rehearseops.yaml"),
) -> None:
    """Show recent drills stored in the local SQLite database."""
    if not config.exists():
        console.print(
            f"[bold]RehearseOps {__version__}[/bold] — no config at {config} yet. "
            "Pass --config <path> to view runs."
        )
        return
    cfg = load_config(config)
    with StateStore(cfg.db_path) as store:
        rows = store.list_runs(limit=10)
    if not rows:
        console.print("No drills recorded yet.")
        return
    table = Table(title="Recent RehearseOps Drills")
    table.add_column("Run ID")
    table.add_column("Kind")
    table.add_column("Target")
    table.add_column("Verdict")
    table.add_column("RTO (ms)", justify="right")
    table.add_column("Cleanup")
    for r in rows:
        rto_val = f"{r['rto_ms']:.1f}" if r["rto_ms"] is not None else "—"
        table.add_row(
            str(r["id"]),
            str(r["kind"]),
            str(r["target"]),
            str(r["verdict"] or r["state"]),
            rto_val,
            "yes" if r["cleanup_verified"] else "no",
        )
    console.print(table)


@app.command("config-validate")
def config_validate(
    config: Annotated[Path, typer.Option("--config", "-c")] = Path("rehearseops.yaml"),
) -> None:
    """Validate a RehearseOps YAML policy file."""
    cfg = load_config(config)
    console.print(f"[green]Valid[/green]: {len(cfg.targets)} target(s) loaded from {config}.")


@app.command()
def keygen(
    private_key: Annotated[Path, typer.Option("--private-key")] = Path("data/keys/rehearseops.key"),
    public_key: Annotated[Path, typer.Option("--public-key")] = Path("data/keys/rehearseops.pub"),
    force: Annotated[bool, typer.Option("--force")] = False,
) -> None:
    """Generate an Ed25519 keypair for signing proof bundles (private key chmod 0600)."""
    info = generate_keypair(private_key, public_key, overwrite=force)
    console.print("[green]Generated Ed25519 keypair[/green]")
    console.print(f"  Private: {info.private_key_path} (0600)")
    console.print(f"  Public : {info.public_key_path}")
    console.print(f"  SHA-256: {info.fingerprint}")


@app.command()
def verify(
    config: Annotated[Path, typer.Option("--config", "-c")] = Path("rehearseops.yaml"),
    target: Annotated[str | None, typer.Option("--target", "-t")] = None,
    point: Annotated[str | None, typer.Option("--point")] = None,
    source: Annotated[
        str, typer.Option("--source", help="Verification source: 'point' (default) or 'offsite'")
    ] = "point",
    no_reap: Annotated[bool, typer.Option("--no-reap")] = False,
) -> None:
    """Capture/reuse a Point OR restore an offsite backup into a fresh air-gapped microVM."""
    if source not in ("point", "offsite"):
        console.print("[red]Invalid --source: choose 'point' or 'offsite'.[/red]")
        raise typer.Exit(code=2)
    cfg = load_config(config)
    tgt = cfg.get_target(target)

    async def _run() -> DrillOutcome:
        adapter = _make_adapter(cfg)
        try:
            with StateStore(cfg.db_path) as store:
                if source == "offsite":
                    return await execute_offsite_drill(
                        adapter,
                        store,
                        cfg,
                        tgt,
                        reap_first=not no_reap,
                        on_progress=lambda step, msg: console.print(f"[cyan][{step}][/cyan] {msg}"),
                    )
                return await execute_drill(
                    adapter,
                    store,
                    cfg,
                    tgt,
                    kind=RunKind.VERIFY,
                    point_ref=point,
                    reap_first=not no_reap,
                    on_progress=lambda step, msg: console.print(f"[cyan][{step}][/cyan] {msg}"),
                )
        finally:
            await adapter.close()

    outcome = asyncio.run(_run())
    _print_outcome(outcome)
    if outcome.verdict != Verdict.PASS:
        raise typer.Exit(code=3 if outcome.error and "Pool" in outcome.error else 1)


@app.command()
def canary(
    cmd: Annotated[str, typer.Option("--cmd", help="Upgrade or migration command to rehearse")],
    config: Annotated[Path, typer.Option("--config", "-c")] = Path("rehearseops.yaml"),
    target: Annotated[str | None, typer.Option("--target", "-t")] = None,
    point: Annotated[str | None, typer.Option("--point")] = None,
    no_reap: Annotated[bool, typer.Option("--no-reap")] = False,
) -> None:
    """Fork live prod into an air-gapped clone, run upgrade command, diff before/after."""
    cfg = load_config(config)
    tgt = cfg.get_target(target)
    command_args = shlex.split(cmd)

    async def _run() -> DrillOutcome:
        adapter = _make_adapter(cfg)
        try:
            with StateStore(cfg.db_path) as store:
                return await execute_drill(
                    adapter,
                    store,
                    cfg,
                    tgt,
                    kind=RunKind.CANARY,
                    point_ref=point,
                    canary_command=command_args,
                    reap_first=not no_reap,
                    on_progress=lambda step, msg: console.print(f"[cyan][{step}][/cyan] {msg}"),
                )
        finally:
            await adapter.close()

    outcome = asyncio.run(_run())
    _print_outcome(outcome)
    if outcome.diff is not None:
        console.print(
            f"Diff: +{len(outcome.diff.fs_added)} / -{len(outcome.diff.fs_removed)} / "
            f"~{len(outcome.diff.fs_modified)} files, "
            f"regressions={outcome.diff.probe_regressions}, "
            f"latency_delta={outcome.diff.http_latency_delta_pct}%"
        )
    if outcome.verdict != Verdict.PASS:
        raise typer.Exit(code=1)


@app.command()
def reap(
    config: Annotated[Path, typer.Option("--config", "-c")] = Path("rehearseops.yaml"),
    dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
) -> None:
    """Clean orphaned ephemeral clone machines, disks, and networks (never touches prod)."""
    cfg = load_config(config)

    async def _run() -> None:
        adapter = _make_adapter(cfg)
        try:
            with StateStore(cfg.db_path) as store:
                report = await reap_orphans(
                    adapter,
                    store,
                    label_prefix=cfg.cluster.label_prefix,
                    dry_run=dry_run,
                )
        finally:
            await adapter.close()

        if not report.items:
            console.print("[green]Zero orphaned ephemeral resources found.[/green]")
            return
        for item in report.items:
            console.print(f"- {item.kind} {item.resource_id} ({item.action}, run={item.run_id})")

    asyncio.run(_run())


@app.command()
def retention(
    config: Annotated[Path, typer.Option("--config", "-c")] = Path("rehearseops.yaml"),
    target: Annotated[str | None, typer.Option("--target", "-t")] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
) -> None:
    """Apply GFS retention to rehearseops-managed Points for a target."""
    cfg = load_config(config)
    tgt = cfg.get_target(target)

    async def _run() -> None:
        adapter = _make_adapter(cfg)
        try:
            machine = await adapter.get_machine(tgt.machine)
            with StateStore(cfg.db_path) as store:
                latest_pass = store.latest_passing_point_id(tgt.name)
            decisions = await apply_retention(
                adapter,
                target_name=tgt.name,
                machine_id=machine.id,
                policy=tgt.retention,
                label_prefix=cfg.cluster.label_prefix,
                latest_passing_point_id=latest_pass,
                dry_run=dry_run,
            )
        finally:
            await adapter.close()

        for d in decisions:
            console.print(f"- {d.point_id} [{d.action.upper()}] ({d.reason})")

    asyncio.run(_run())


@app.command("verify-proof")
def verify_proof(
    bundle: Annotated[Path, typer.Argument(help="Path to proof bundle directory or bundle.json")],
    pubkey: Annotated[Path, typer.Option("--pubkey")] = Path("data/keys/rehearseops.pub"),
) -> None:
    """Offline-verify SHA-256 content ID and Ed25519 signature of a proof bundle."""
    result = verify_proof_bundle(bundle, pubkey)
    if result.valid:
        console.print(f"[bold green]VALID[/bold green] — {result.reason}")
        console.print(f"  Proof ID : {result.proof_id}")
        console.print(f"  Signer FP: {result.pubkey_fingerprint}")
        return
    console.print(f"[bold red]INVALID / TAMPERED[/bold red] — {result.reason}")
    raise typer.Exit(code=1)


@app.command()
def serve(
    config: Annotated[Path, typer.Option("--config", "-c")] = Path("rehearseops.yaml"),
    host: Annotated[str, typer.Option("--host")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port")] = 8787,
    read_only: Annotated[bool, typer.Option("--read-only")] = False,
) -> None:
    """Serve the local RehearseOps dashboard (binds 127.0.0.1 by default)."""
    import uvicorn

    from rehearseops.web.app import create_app

    cfg = load_config(config)
    factory = None if read_only else _make_adapter
    web_app = create_app(cfg, adapter_factory=factory)
    console.print(f"[green]Serving RehearseOps dashboard[/green] on http://{host}:{port}")
    uvicorn.run(web_app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    app()
