"""Cluster pool and capacity admission guards."""

from __future__ import annotations

from dataclasses import dataclass

from rehearseops.config import ClusterConfig
from rehearseops.models import ClusterSnapshot


class AdmissionRefused(RuntimeError):
    """Raised when cluster headroom is too low to run a shadow drill safely."""


@dataclass(frozen=True)
class AdmissionDecision:
    allowed: bool
    reason: str
    snapshot: ClusterSnapshot
    max_volume_used_pct: float
    min_volume_free_bytes: int


def evaluate_admission(
    snapshot: ClusterSnapshot,
    cfg: ClusterConfig,
) -> AdmissionDecision:
    """Check alive workers, pool utilization watermarks, and memory headroom."""
    if snapshot.alive_workers < 1:
        return AdmissionDecision(
            allowed=False,
            reason="No alive workers reported by the cluster.",
            snapshot=snapshot,
            max_volume_used_pct=0.0,
            min_volume_free_bytes=0,
        )

    max_pct = 0.0
    min_free = (
        snapshot.pool_total_bytes - snapshot.pool_used_bytes if snapshot.pool_total_bytes else 0
    )

    for vol in snapshot.volumes:
        if vol.size_bytes <= 0:
            continue
        pct = (vol.used_bytes / vol.size_bytes) * 100.0
        free = vol.size_bytes - vol.used_bytes
        max_pct = max(max_pct, pct)
        min_free = min(min_free, free) if snapshot.volumes else free

        if pct >= cfg.pool_max_used_pct:
            return AdmissionDecision(
                allowed=False,
                reason=(
                    f"Pool volume '{vol.name}' is at {pct:.1f}% used "
                    f"(limit {cfg.pool_max_used_pct:.1f}%). Refusing drill to protect prod."
                ),
                snapshot=snapshot,
                max_volume_used_pct=max_pct,
                min_volume_free_bytes=free,
            )
        if free < cfg.pool_min_free_bytes:
            return AdmissionDecision(
                allowed=False,
                reason=(
                    f"Pool volume '{vol.name}' has {free} bytes free "
                    f"(minimum required {cfg.pool_min_free_bytes}). Refusing drill."
                ),
                snapshot=snapshot,
                max_volume_used_pct=max_pct,
                min_volume_free_bytes=free,
            )

    if not snapshot.volumes and snapshot.pool_total_bytes > 0:
        max_pct = (snapshot.pool_used_bytes / snapshot.pool_total_bytes) * 100.0
        min_free = snapshot.pool_total_bytes - snapshot.pool_used_bytes
        if max_pct >= cfg.pool_max_used_pct:
            return AdmissionDecision(
                allowed=False,
                reason=(
                    f"Cluster pool is at {max_pct:.1f}% used (limit {cfg.pool_max_used_pct:.1f}%)."
                ),
                snapshot=snapshot,
                max_volume_used_pct=max_pct,
                min_volume_free_bytes=min_free,
            )

    if cfg.min_worker_memory_headroom_bytes > 0:
        mem_free = snapshot.memory_total_bytes - snapshot.memory_used_bytes
        if mem_free < cfg.min_worker_memory_headroom_bytes:
            return AdmissionDecision(
                allowed=False,
                reason=(
                    f"Cluster memory headroom {mem_free} bytes is below minimum "
                    f"{cfg.min_worker_memory_headroom_bytes} bytes."
                ),
                snapshot=snapshot,
                max_volume_used_pct=max_pct,
                min_volume_free_bytes=min_free,
            )

    return AdmissionDecision(
        allowed=True,
        reason="Cluster headroom healthy",
        snapshot=snapshot,
        max_volume_used_pct=max_pct,
        min_volume_free_bytes=min_free,
    )
