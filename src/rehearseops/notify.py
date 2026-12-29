"""Best-effort Discord / generic webhook notifications (never fails a drill)."""

from __future__ import annotations

import os
from typing import Any

import httpx

from rehearseops.config import NotificationConfig
from rehearseops.models import Verdict


async def send_notification(
    cfg: NotificationConfig,
    *,
    run_id: str,
    kind: str,
    target: str,
    verdict: Verdict,
    rto_ms: float | None,
    proof_id: str | None,
    error: str | None = None,
) -> bool:
    """Send pass/fail webhook notification if configured; swallow delivery errors."""
    if verdict == Verdict.PASS and not cfg.notify_on_pass:
        return False
    if verdict != Verdict.PASS and not cfg.notify_on_fail:
        return False

    discord_url = os.environ.get(cfg.discord_webhook_env) if cfg.discord_webhook_env else None
    generic_url = os.environ.get(cfg.webhook_url_env) if cfg.webhook_url_env else None
    if not discord_url and not generic_url:
        return False

    sent = False
    async with httpx.AsyncClient(timeout=10.0) as client:
        if discord_url:
            color = 0x10B981 if verdict == Verdict.PASS else 0xEF4444
            embed: dict[str, Any] = {
                "title": f"RehearseOps {kind.upper()} — {verdict.value.upper()}",
                "color": color,
                "fields": [
                    {"name": "Target", "value": f"`{target}`", "inline": True},
                    {"name": "Run ID", "value": f"`{run_id}`", "inline": True},
                    {
                        "name": "Clone RTO",
                        "value": f"`{rto_ms:.0f} ms`" if rto_ms is not None else "n/a",
                        "inline": True,
                    },
                ],
            }
            if proof_id:
                embed["fields"].append(
                    {"name": "Proof SHA-256", "value": f"`{proof_id[:16]}…`", "inline": False}
                )
            if error:
                embed["description"] = error[:400]
            try:
                await client.post(discord_url, json={"embeds": [embed]})
                sent = True
            except httpx.HTTPError:
                pass

        if generic_url:
            payload = {
                "run_id": run_id,
                "kind": kind,
                "target": target,
                "verdict": verdict.value,
                "rto_ms": rto_ms,
                "proof_id": proof_id,
                "error": error,
            }
            try:
                await client.post(generic_url, json=payload)
                sent = True
            except httpx.HTTPError:
                pass

    return sent
