"""Command-line entrypoint for RehearseOps."""

from __future__ import annotations

import typer
from rich.console import Console

from rehearseops import __version__

app = typer.Typer(
    name="rehearseops",
    help=(
        "Crash-safe, air-gapped recovery proof and upgrade rehearsal engine "
        "for Virtax microVMs with Ed25519-signed evidence."
    ),
    no_args_is_help=True,
)
console = Console()


@app.command()
def version() -> None:
    """Print the RehearseOps version."""
    console.print(f"rehearseops {__version__}")


@app.command()
def status() -> None:
    """Show local RehearseOps status (full engine lands in Phase 3)."""
    console.print(f"[bold]RehearseOps {__version__}[/bold] — scaffold ready.")


if __name__ == "__main__":
    app()
