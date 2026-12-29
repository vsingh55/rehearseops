"""GFS Point retention policy scoped strictly to rehearseops-managed Points."""

from __future__ import annotations

from dataclasses import dataclass

from rehearseops.config import RetentionPolicy
from rehearseops.models import PointInfo
from rehearseops.virtax_adapter import ClusterAdapter


@dataclass(frozen=True)
class RetentionDecision:
    point_id: str
    name: str | None
    action: str  # keep | remove
    reason: str


def plan_retention(
    points: list[PointInfo],
    policy: RetentionPolicy,
    *,
    latest_passing_point_id: str | None = None,
) -> list[RetentionDecision]:
    """Compute keep/remove decisions using GFS (last, daily, weekly) rules.

    Protects:
    - Any point carrying a tag in `policy.protect_tags`
    - The latest verified-passing point (`latest_passing_point_id`)
    - Newest `keep_last` points
    - Newest point from each of the most recent `keep_daily` UTC calendar days
    - Newest point from each of the most recent `keep_weekly` ISO weeks
    """
    ordered = sorted(points, key=lambda p: p.made, reverse=True)
    protect_set = set(policy.protect_tags)
    kept_reasons: dict[str, str] = {}
    daily_buckets: set[str] = set()
    weekly_buckets: set[tuple[int, int]] = set()

    for idx, pt in enumerate(ordered):
        if latest_passing_point_id and pt.id == latest_passing_point_id:
            kept_reasons[pt.id] = "latest-verified-pass"
            continue
        if protect_set.intersection(pt.tags):
            kept_reasons[pt.id] = "protected-tag"
            continue
        if idx < policy.keep_last:
            kept_reasons[pt.id] = f"keep-last ({idx + 1}/{policy.keep_last})"
            continue

        day_key = pt.made.strftime("%Y-%m-%d")
        if day_key not in daily_buckets and len(daily_buckets) < policy.keep_daily:
            daily_buckets.add(day_key)
            kept_reasons[pt.id] = f"keep-daily ({day_key})"
            continue

        iso = pt.made.isocalendar()
        week_key = (iso.year, iso.week)
        if week_key not in weekly_buckets and len(weekly_buckets) < policy.keep_weekly:
            weekly_buckets.add(week_key)
            kept_reasons[pt.id] = f"keep-weekly ({iso.year}-W{iso.week:02d})"

    decisions: list[RetentionDecision] = []
    for pt in ordered:
        if pt.id in kept_reasons:
            decisions.append(RetentionDecision(pt.id, pt.name, "keep", kept_reasons[pt.id]))
        else:
            decisions.append(RetentionDecision(pt.id, pt.name, "remove", "expired-by-gfs"))
    return decisions


async def apply_retention(
    adapter: ClusterAdapter,
    *,
    target_name: str,
    machine_id: str,
    policy: RetentionPolicy,
    label_prefix: str = "rehearseops",
    latest_passing_point_id: str | None = None,
    dry_run: bool = False,
) -> list[RetentionDecision]:
    """List only `rehearseops.managed=true` Points for target and prune expired ones."""
    managed_points = await adapter.list_points(
        of=machine_id,
        labels={
            f"{label_prefix}.managed": "true",
            f"{label_prefix}.target": target_name,
        },
    )
    decisions = plan_retention(
        managed_points, policy, latest_passing_point_id=latest_passing_point_id
    )
    if not dry_run:
        for decision in decisions:
            if decision.action == "remove":
                await adapter.remove_point(decision.point_id)
    return decisions
