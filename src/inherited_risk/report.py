from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .charts import (
    plot_check_failure_rates,
    plot_own_vs_inherited,
    plot_risk_by_depth,
)
from .metrics import (
    WEAK_SCORE_THRESHOLD,
    compute_check_failure_rates,
    compute_depth_profile,
    compute_shared_weak_points,
    summarize_package,
)
from .models import PackageAnalysis


def _fmt(val: Any) -> str:
    if val is None:
        return "n/a"
    return str(val)


def export_results(
    analyses: list[PackageAnalysis],
    out_dir: Path,
    weak_threshold: float = WEAK_SCORE_THRESHOLD,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    charts_dir = out_dir / "charts"
    charts_dir.mkdir(parents=True, exist_ok=True)

    package_rows = [summarize_package(a, weak_threshold=weak_threshold) for a in analyses]
    check_rows = compute_check_failure_rates(analyses)
    depth_rows = compute_depth_profile(analyses, weak_threshold=weak_threshold)
    shared_weak = compute_shared_weak_points(analyses, weak_threshold=weak_threshold)

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "weak_score_threshold": weak_threshold,
        "package_count": len(analyses),
        "packages": package_rows,
        "depth_profile": depth_rows,
        "check_failure_rates": check_rows,
        "shared_weak_points": shared_weak,
    }

    with (out_dir / "pilot_summary.json").open("w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)

    # Export package summary CSV.
    pkg_fields = [
        "ecosystem", "package", "version", "repo", "own_score", "own_vulns",
        "total_deps", "direct_deps", "transitive_deps", "scored_deps",
        "coverage_pct", "mean_dep_score", "p10_dep_score", "min_dep_score",
        "direct_mean_score", "transitive_mean_score", "inherited_gap",
        "low_score_deps", "vuln_deps", "total_dep_vulns", "weak_deps", "weak_dep_pct",
    ]
    with (out_dir / "package_summary.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=pkg_fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(package_rows)

    # Export flattened dependency table CSV.
    dep_fields = [
        "root_ecosystem", "root_package", "root_version",
        "dep_ecosystem", "dep_package", "dep_version", "depth",
        "repo", "scorecard_status", "scorecard_score", "vuln_count", "vulns",
    ]
    with (out_dir / "dependencies.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=dep_fields)
        writer.writeheader()
        for analysis in analyses:
            for dep in analysis.dependencies:
                sc = dep.scorecard
                writer.writerow(
                    {
                        "root_ecosystem": analysis.root.ecosystem,
                        "root_package": analysis.root.name,
                        "root_version": analysis.root.version,
                        "dep_ecosystem": dep.ecosystem,
                        "dep_package": dep.name,
                        "dep_version": dep.version,
                        "depth": dep.depth,
                        "repo": dep.repo or "",
                        "scorecard_status": sc.status if sc else "error",
                        "scorecard_score": sc.score if sc and sc.score is not None else "",
                        "vuln_count": len(dep.vulns),
                        "vulns": ";".join(dep.vulns),
                    }
                )

    # Export shared weak points CSV.
    swp_fields = [
        "ecosystem", "package", "sample_version", "repo", "fan_in",
        "min_depth", "scorecard_score", "vuln_count", "reason", "depended_on_by",
    ]
    with (out_dir / "shared_weak_points.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=swp_fields)
        writer.writeheader()
        for row in shared_weak:
            writer.writerow(
                {
                    **{k: row[k] for k in swp_fields if k != "depended_on_by"},
                    "depended_on_by": "; ".join(row["depended_on_by"]),
                }
            )

    # Export GUAC-friendly node/edge graph JSON.
    graph_nodes = {}
    graph_edges = []
    for analysis in analyses:
        for node in [analysis.root, *analysis.dependencies]:
            if node.id not in graph_nodes:
                graph_nodes[node.id] = {
                    "id": node.id,
                    "ecosystem": node.ecosystem,
                    "name": node.name,
                    "version": node.version,
                    "repo": node.repo,
                    "scorecard_score": node.scorecard.score if node.scorecard else None,
                    "scorecard_status": node.scorecard.status if node.scorecard else None,
                    "vulns": node.vulns,
                }
        for src, dst in analysis.edges:
            graph_edges.append({"from": src, "to": dst})

    with (out_dir / "graph_edges.json").open("w", encoding="utf-8") as fh:
        json.dump(
            {"nodes": list(graph_nodes.values()), "edges": graph_edges},
            fh,
            indent=2,
        )

    # Generate charts.
    plot_own_vs_inherited(package_rows, charts_dir / "own_vs_inherited.png")
    plot_check_failure_rates(check_rows, charts_dir / "check_failure_rates.png")
    plot_risk_by_depth(depth_rows, charts_dir / "risk_by_depth.png")

    # Write concise markdown report.
    _write_markdown_report(summary, out_dir / "pilot_report.md")
    return summary


def _write_markdown_report(summary: dict[str, Any], out_path: Path) -> None:
    lines: list[str] = [
        "# Inherited Supply Chain Risk — Pilot Report",
        "",
        f"Generated: `{summary['generated_at_utc']}` | Weak Scorecard threshold: `< {summary['weak_score_threshold']}`",
        "",
        "## 1. Package Summary (Own Score vs. Inherited Risk)",
        "",
        "| Ecosystem | Package | Own Score | Deps (Direct / Trans) | Coverage | Mean Dep | Min Dep | Gap | Weak Deps | OSV Vuln Deps |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in summary["packages"]:
        lines.append(
            f"| {r['ecosystem']} | `{r['package']}` | {_fmt(r['own_score'])} | "
            f"{r['total_deps']} ({r['direct_deps']}/{r['transitive_deps']}) | "
            f"{r['coverage_pct']}% | {_fmt(r['mean_dep_score'])} | {_fmt(r['min_dep_score'])} | "
            f"{_fmt(r['inherited_gap'])} | {r['weak_deps']} ({r['weak_dep_pct']}%) | {r['vuln_deps']} |"
        )

    lines.extend(
        [
            "",
            "## 2. Risk & Scorecard Coverage by Dependency Depth",
            "",
            "| Depth | Nodes | Scored | Coverage | Mean Score | Low Score (<5.0) | OSV Vuln Nodes |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for d in summary["depth_profile"]:
        lines.append(
            f"| {d['depth_bucket']} | {d['node_count']} | {d['scored_count']} | "
            f"{d['coverage_pct']}% | {_fmt(d['mean_score'])} | {d['low_score_pct']}% | {d['vuln_node_count']} |"
        )

    lines.extend(
        [
            "",
            "## 3. Top Failing Scorecard Checks (< 5/10 across unique repos)",
            "",
            "| Check | Evaluated Repos | Failed (<5) | Fail Rate | Mean Score |",
            "|---|---:|---:|---:|---:|",
        ]
    )
    for c in summary["check_failure_rates"][:12]:
        lines.append(
            f"| {c['check']} | {c['evaluated_repos']} | {c['failed_repos']} | "
            f"{c['fail_rate_pct']}% | {c['mean_score']} |"
        )

    lines.extend(
        [
            "",
            "## 4. Shared Weak Points (Fan-in >= 2)",
            "",
        ]
    )
    if summary["shared_weak_points"]:
        lines.extend(
            [
                "| Ecosystem | Dependency | Fan-in | Min Depth | Scorecard | OSV Vulns | Depended On By |",
                "|---|---|---:|---:|---:|---:|---|",
            ]
        )
        for swp in summary["shared_weak_points"][:15]:
            roots = ", ".join(f"`{r}`" for r in swp["depended_on_by"])
            lines.append(
                f"| {swp['ecosystem']} | `{swp['package']}` | {swp['fan_in']} | "
                f"{swp['min_depth']} | {_fmt(swp['scorecard_score'])} | {swp['vuln_count']} | {roots} |"
            )
    else:
        lines.append("No shared weak points found with fan-in >= 2 in this sample.")

    lines.append("")
    out_path.write_text("\n".join(lines), encoding="utf-8")
