"""Deterministic scenario accounting, exported as privacy-minimal aggregates."""
from __future__ import annotations

from collections import Counter
from typing import Iterable

from . import __version__
from .scanner import AuditError, Group, Inventory


def _stable(group: Group) -> bool:
    m = group.meta
    return (not group.unstable and not m.uncertain and m.identity is not None
            and m.allocated is not None and m.links is not None and m.links >= group.observed)


def _scenario(groups: Iterable[Group], selected: set[str], explain: int) -> dict:
    total = Counter()
    reasons = Counter()
    for g in groups:
        count = sum(n for name, n in g.counts.items() if name in selected)
        if not count:
            continue
        m = g.meta
        total["file_names"] += count
        if not _stable(g):
            total["uncertain_groups"] += 1
            total["uncredited_file_names"] += count
            reasons[("unverified_metadata", (), 0)] += 1
            continue
        size = m.allocated
        total["known_unique_allocated_bytes"] += size
        total["known_identity_groups"] += 1
        other = tuple(sorted(set(g.counts) - selected))
        outside = m.links - g.observed
        if count == m.links:
            total["conditional_last_link_allocated_bytes"] += size
        elif outside:
            total["blocked_by_outside_allocated_bytes"] += size
            reasons[("unobserved_hardlinks", other, outside)] += size
        else:
            total["blocked_by_other_roots_allocated_bytes"] += size
            reasons[("remaining_roots", other, 0)] += size
    fields = ("file_names", "known_unique_allocated_bytes", "known_identity_groups",
              "conditional_last_link_allocated_bytes", "blocked_by_outside_allocated_bytes",
              "blocked_by_other_roots_allocated_bytes", "uncertain_groups", "uncredited_file_names")
    result = {field: total[field] for field in fields}
    ranked = sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))
    result["explanations"] = [
        {"reason": kind, "other_roots": list(other), "outside_links_per_identity": outside,
         **({"identity_observations": value} if kind == "unverified_metadata" else {"allocated_bytes": value})}
        for (kind, other, outside), value in ranked[:explain]
    ]
    result["explanations_omitted"] = max(0, len(ranked) - explain)
    return result


def make_report(inv: Inventory, selections: list[str] | None = None, *, explain: int = 5, show_paths: bool = False) -> dict:
    if not 0 <= explain <= 100:
        raise AuditError("Explanation limit must be between 0 and 100.")
    candidates = [r.name for r in inv.roots if r.role == "candidate"]
    candidate_set = set(candidates)
    cases: list[tuple[str, ...]] = []
    if selections:
        if len(selections) > 64:
            raise AuditError("At most 64 explicit scenarios per audit.")
        for selection in selections:
            names = selection.split(",")
            if not names or len(names) != len(set(names)) or not set(names) <= candidate_set:
                raise AuditError("Each --select must be a comma-separated, unique set of candidate labels (never retained roots).")
            case = tuple(n for n in candidates if n in names)
            if case in cases:
                raise AuditError("Duplicate selection.")
            cases.append(case)
    else:
        cases = [(n,) for n in candidates]
        if len(candidates) > 1:
            cases.append(tuple(candidates))
    volumes = {}
    roots = []
    for root in inv.roots:
        volume = volumes.setdefault(root.device, "volume-" + str(len(volumes) + 1))
        s = inv.stats[root.name]
        item = {"label": root.name, "role": root.role, "volume": volume,
                "logical_name_bytes": s.logical_bytes, "entries": s.entries, "file_names": s.file_names,
                "directories": s.dirs, "skipped": dict(sorted(s.skipped.items())), "partial": s.partial}
        if show_paths:
            item["path"] = root.path
        accounting = _scenario(inv.groups, {root.name}, 0)
        item["known_unique_allocated_bytes"] = accounting["known_unique_allocated_bytes"]
        item["uncertain_groups"] = accounting["uncertain_groups"]
        if item["uncertain_groups"]:
            item["partial"] = True
        roots.append(item)
    scenarios = []
    for case in cases:
        selected = set(case)
        scenarios.append({"selected": list(case),
                          "logical_name_bytes": sum(inv.stats[n].logical_bytes for n in case),
                          **_scenario(inv.groups, selected, explain)})
    all_candidate = _scenario(inv.groups, candidate_set, 0)
    others = sum(_scenario(inv.groups, {n}, 0)["conditional_last_link_allocated_bytes"] for n in candidates)
    overall = _scenario(inv.groups, {r.name for r in inv.roots}, 0)
    complete = not inv.partial and all(not item["partial"] for item in roots)
    warnings = [
        "Metadata observations are not an atomic filesystem snapshot.",
        "Last-link allocation is conditional, not verified physical free-space gain or a safe-to-delete classification.",
        "Reflinks, snapshots, compression, open handles and filesystem overhead can change actual free space.",
        "Symlinks/reparse points, other filesystems and special entries are excluded."
    ]
    if len(volumes) > 1:
        warnings.append("Roots are on multiple volume aliases; hard links cannot cross filesystems. Copy duplication is not measured.")
    if not complete:
        warnings.append("Partial or uncertain scan: some names or metadata are missing; do not use the estimate as a complete inventory.")
    return {
        "schema_version": 1, "tool_version": __version__, "complete": complete,
        "stopped_reason": inv.stopped_reason, "elapsed_seconds": round(inv.elapsed_seconds, 3),
        "paths_included": show_paths, "roots": roots, "volume_count": len(volumes),
        "overall_known_unique_allocated_bytes": overall["known_unique_allocated_bytes"],
        "overall_logical_name_bytes": sum(s.logical_bytes for s in inv.stats.values()),
        "scenarios": scenarios,
        "all_candidates_combination_bonus_bytes": all_candidate["conditional_last_link_allocated_bytes"] - others,
        "warnings": warnings,
    }
