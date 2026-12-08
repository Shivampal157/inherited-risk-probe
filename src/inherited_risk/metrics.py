from __future__ import annotations

import math
from collections import Counter, defaultdict
from typing import Any

from .models import DependencyNode, PackageAnalysis

WEAK_SCORE_THRESHOLD = 5.0
CHECK_FAIL_THRESHOLD = 5


def _percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = (len(ordered) - 1) * p
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(ordered[lo], 2)
    frac = idx - lo
    return round(ordered[lo] * (1 - frac) + ordered[hi] * frac, 2)


def _mean(values: list[float]) -> float | None:
    if not values:
        return None
    return round(sum(values) / len(values), 2)


def is_weak_node(node: DependencyNode, weak_threshold: float = WEAK_SCORE_THRESHOLD) -> bool:
    if node.vulns:
        return True
    if node.scorecard and node.scorecard.status == "ok" and node.scorecard.score is not None:
        return node.scorecard.score < weak_threshold
    return False


def summarize_package(
    analysis: PackageAnalysis, weak_threshold: float = WEAK_SCORE_THRESHOLD
) -> dict[str, Any]:
    root = analysis.root
    deps = analysis.dependencies
    direct = [d for d in deps if d.depth == 1]
    transitive = [d for d in deps if d.depth >= 2]

    own_score = (
        round(root.scorecard.score, 2)
        if root.scorecard and root.scorecard.status == "ok" and root.scorecard.score is not None
        else None
    )

    scored_deps = [
        d for d in deps
        if d.scorecard and d.scorecard.status == "ok" and d.scorecard.score is not None
    ]
    all_scores = [d.scorecard.score for d in scored_deps if d.scorecard and d.scorecard.score is not None]
    direct_scores = [
        d.scorecard.score
        for d in direct
        if d.scorecard and d.scorecard.status == "ok" and d.scorecard.score is not None
    ]
    trans_scores = [
        d.scorecard.score
        for d in transitive
        if d.scorecard and d.scorecard.status == "ok" and d.scorecard.score is not None
    ]

    status_counts = Counter(
        d.scorecard.status if d.scorecard else "error" for d in deps
    )
    weak_low_score = [
        d for d in scored_deps
        if d.scorecard and d.scorecard.score is not None and d.scorecard.score < weak_threshold
    ]
    vuln_deps = [d for d in deps if d.vulns]
    weak_any = [d for d in deps if is_weak_node(d, weak_threshold)]

    min_dep = round(min(all_scores), 2) if all_scores else None
    gap = round(own_score - min_dep, 2) if (own_score is not None and min_dep is not None) else None
    coverage = round(100.0 * len(scored_deps) / len(deps), 1) if deps else 100.0

    return {
        "ecosystem": root.ecosystem,
        "package": root.name,
        "version": root.version,
        "repo": root.repo,
        "own_score": own_score,
        "own_vulns": len(root.vulns),
        "total_deps": len(deps),
        "direct_deps": len(direct),
        "transitive_deps": len(transitive),
        "scored_deps": len(scored_deps),
        "coverage_pct": coverage,
        "status_counts": dict(status_counts),
        "mean_dep_score": _mean(all_scores),
        "p10_dep_score": _percentile(all_scores, 0.10),
        "min_dep_score": min_dep,
        "direct_mean_score": _mean(direct_scores),
        "transitive_mean_score": _mean(trans_scores),
        "inherited_gap": gap,
        "low_score_deps": len(weak_low_score),
        "vuln_deps": len(vuln_deps),
        "total_dep_vulns": sum(len(d.vulns) for d in deps),
        "weak_deps": len(weak_any),
        "weak_dep_pct": round(100.0 * len(weak_any) / len(deps), 1) if deps else 0.0,
    }


def compute_check_failure_rates(
    analyses: list[PackageAnalysis], fail_threshold: int = CHECK_FAIL_THRESHOLD
) -> list[dict[str, Any]]:
    """Aggregate per-check Scorecard failure rates across unique repositories."""
    repo_checks: dict[str, dict[str, int]] = {}
    for analysis in analyses:
        for node in [analysis.root, *analysis.dependencies]:
            sc = node.scorecard
            if sc and sc.status == "ok" and sc.repo and sc.repo not in repo_checks:
                repo_checks[sc.repo] = sc.checks

    scores_by_check: dict[str, list[int]] = defaultdict(list)
    for checks in repo_checks.values():
        for name, score in checks.items():
            if score >= 0:  # ignore -1 (inconclusive / not applicable)
                scores_by_check[name].append(score)

    rows: list[dict[str, Any]] = []
    for name, scores in scores_by_check.items():
        failed = sum(1 for s in scores if s < fail_threshold)
        rows.append(
            {
                "check": name,
                "evaluated_repos": len(scores),
                "failed_repos": failed,
                "fail_rate_pct": round(100.0 * failed / len(scores), 1),
                "mean_score": round(sum(scores) / len(scores), 2),
            }
        )

    rows.sort(key=lambda r: (-r["fail_rate_pct"], r["mean_score"], r["check"]))
    return rows


def compute_depth_profile(
    analyses: list[PackageAnalysis], weak_threshold: float = WEAK_SCORE_THRESHOLD
) -> list[dict[str, Any]]:
    """Compare Scorecard coverage, mean score, and weak-node rate by dependency depth."""
    buckets: dict[str, list[DependencyNode]] = {
        "0 (root)": [],
        "1 (direct)": [],
        "2": [],
        "3+": [],
    }
    for analysis in analyses:
        buckets["0 (root)"].append(analysis.root)
        for dep in analysis.dependencies:
            if dep.depth == 1:
                buckets["1 (direct)"].append(dep)
            elif dep.depth == 2:
                buckets["2"].append(dep)
            else:
                buckets["3+"].append(dep)

    profile: list[dict[str, Any]] = []
    for label, nodes in buckets.items():
        scored = [
            n.scorecard.score
            for n in nodes
            if n.scorecard and n.scorecard.status == "ok" and n.scorecard.score is not None
        ]
        low_score = sum(1 for s in scored if s < weak_threshold)
        vuln_count = sum(1 for n in nodes if n.vulns)
        profile.append(
            {
                "depth_bucket": label,
                "node_count": len(nodes),
                "scored_count": len(scored),
                "coverage_pct": round(100.0 * len(scored) / len(nodes), 1) if nodes else 0.0,
                "mean_score": _mean(scored),
                "low_score_pct": round(100.0 * low_score / len(scored), 1) if scored else 0.0,
                "vuln_node_count": vuln_count,
            }
        )
    return profile


def compute_shared_weak_points(
    analyses: list[PackageAnalysis],
    weak_threshold: float = WEAK_SCORE_THRESHOLD,
    min_fan_in: int = 2,
) -> list[dict[str, Any]]:
    """Find weak or vulnerable dependencies shared by multiple root packages."""
    dependents: dict[tuple[str, str], set[str]] = defaultdict(set)
    best_node: dict[tuple[str, str], DependencyNode] = {}
    depths_seen: dict[tuple[str, str], list[int]] = defaultdict(list)

    for analysis in analyses:
        root_label = f"{analysis.root.ecosystem}:{analysis.root.name}"
        for dep in analysis.dependencies:
            if not is_weak_node(dep, weak_threshold):
                continue
            pkg_key = (dep.ecosystem, dep.name)
            dependents[pkg_key].add(root_label)
            depths_seen[pkg_key].append(dep.depth)
            prev = best_node.get(pkg_key)
            if prev is None:
                best_node[pkg_key] = dep
            else:
                # Keep the worst-scoring or most vulnerable version observed.
                prev_score = prev.scorecard.score if prev.scorecard and prev.scorecard.score is not None else 10.0
                cur_score = dep.scorecard.score if dep.scorecard and dep.scorecard.score is not None else 10.0
                if len(dep.vulns) > len(prev.vulns) or cur_score < prev_score:
                    best_node[pkg_key] = dep

    rows: list[dict[str, Any]] = []
    for pkg_key, roots in dependents.items():
        if len(roots) < min_fan_in:
            continue
        node = best_node[pkg_key]
        score = (
            round(node.scorecard.score, 2)
            if node.scorecard and node.scorecard.status == "ok" and node.scorecard.score is not None
            else None
        )
        reasons = []
        if score is not None and score < weak_threshold:
            reasons.append("low_score")
        if node.vulns:
            reasons.append("osv_vuln")

        rows.append(
            {
                "ecosystem": node.ecosystem,
                "package": node.name,
                "sample_version": node.version,
                "repo": node.repo,
                "fan_in": len(roots),
                "min_depth": min(depths_seen[pkg_key]),
                "scorecard_score": score,
                "vuln_count": len(node.vulns),
                "vulns": node.vulns,
                "reason": "+".join(reasons),
                "depended_on_by": sorted(roots),
            }
        )

    rows.sort(
        key=lambda r: (
            -r["fan_in"],
            -r["vuln_count"],
            r["scorecard_score"] if r["scorecard_score"] is not None else 99.0,
            r["package"],
        )
    )
    return rows
