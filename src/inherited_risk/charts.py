from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


def _style_axes(ax: plt.Axes) -> None:
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="x", linestyle="--", alpha=0.35)
    ax.set_axisbelow(True)


def plot_own_vs_inherited(package_rows: list[dict[str, Any]], out_path: Path) -> None:
    rows = [r for r in package_rows if r["own_score"] is not None or r["mean_dep_score"] is not None]
    if not rows:
        return

    rows = sorted(
        rows,
        key=lambda r: (r["own_score"] if r["own_score"] is not None else -1.0),
    )
    labels = [f"{r['package']} ({r['ecosystem'].lower()})" for r in rows]
    y_pos = list(range(len(rows)))

    fig, ax = plt.subplots(figsize=(9.5, max(4.5, 0.45 * len(rows) + 1.5)))
    _style_axes(ax)

    labeled = {"min": False, "mean": False, "own": False}
    for idx, row in enumerate(rows):
        own = row["own_score"]
        mean_dep = row["mean_dep_score"]
        min_dep = row["min_dep_score"]
        if own is not None and min_dep is not None:
            ax.plot([min_dep, own], [idx, idx], color="#cbd5e1", linewidth=2.2, zorder=1)
        if min_dep is not None:
            ax.scatter(min_dep, idx, color="#dc2626", s=65, zorder=3, label="" if labeled["min"] else "Weakest dep")
            labeled["min"] = True
        if mean_dep is not None:
            ax.scatter(mean_dep, idx, color="#2563eb", marker="s", s=55, zorder=3, label="" if labeled["mean"] else "Mean dep score")
            labeled["mean"] = True
        if own is not None:
            ax.scatter(own, idx, color="#15803d", s=75, zorder=4, label="" if labeled["own"] else "Own Scorecard")
            labeled["own"] = True

    ax.axvline(5.0, color="#991b1b", linestyle=":", linewidth=1.2, alpha=0.8)
    ax.text(5.08, 0.15, "weak threshold (5.0)", color="#991b1b", fontsize=8.5)

    ax.set_yticks(y_pos)
    ax.set_yticklabels(labels, fontsize=9.5)
    ax.set_xlim(0, 10.4)
    ax.set_xlabel("OpenSSF Scorecard Score (0-10)")
    ax.set_title("Own Scorecard Score vs. Inherited Dependency Scores", fontsize=12, fontweight="bold", pad=12)

    handles, leg_labels = ax.get_legend_handles_labels()
    by_label = dict(zip(leg_labels, handles))
    ax.legend(by_label.values(), by_label.keys(), frameon=False, loc="lower right")

    fig.tight_layout()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=160)
    plt.close(fig)


def plot_check_failure_rates(check_rows: list[dict[str, Any]], out_path: Path, top_n: int = 12) -> None:
    rows = check_rows[:top_n]
    if not rows:
        return
    rows = list(reversed(rows))

    labels = [r["check"] for r in rows]
    rates = [r["fail_rate_pct"] for r in rows]
    counts = [r["evaluated_repos"] for r in rows]

    fig, ax = plt.subplots(figsize=(9.2, 5.2))
    _style_axes(ax)

    bars = ax.barh(labels, rates, color="#334155", height=0.62)
    for bar, rate, n in zip(bars, rates, counts):
        ax.text(
            min(rate + 1.5, 102),
            bar.get_y() + bar.get_height() / 2,
            f"{rate:.1f}% (n={n})",
            va="center",
            fontsize=8.5,
            color="#1e293b",
        )

    ax.set_xlim(0, 118)
    ax.set_xlabel("Repositories Scoring Below 5/10 (%)")
    ax.set_title("Most Frequently Failing OpenSSF Scorecard Checks", fontsize=12, fontweight="bold", pad=12)

    fig.tight_layout()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=160)
    plt.close(fig)


def plot_risk_by_depth(depth_rows: list[dict[str, Any]], out_path: Path) -> None:
    rows = [r for r in depth_rows if r["node_count"] > 0]
    if not rows:
        return

    labels = [f"{r['depth_bucket']}\n(n={r['node_count']})" for r in rows]
    mean_scores = [r["mean_score"] or 0.0 for r in rows]
    low_pcts = [r["low_score_pct"] for r in rows]
    cov_pcts = [r["coverage_pct"] for r in rows]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.2, 4.3))

    ax1.bar(labels, mean_scores, color="#2563eb", width=0.55)
    ax1.axhline(5.0, color="#991b1b", linestyle=":", linewidth=1.2)
    ax1.set_ylim(0, 10)
    ax1.set_ylabel("Mean Scorecard Score")
    ax1.set_title("Mean Score by Dependency Depth", fontsize=11, fontweight="bold")
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.set_axisbelow(True)
    for i, val in enumerate(mean_scores):
        ax1.text(i, val + 0.25, f"{val:.2f}", ha="center", fontsize=9)

    x = range(len(labels))
    w = 0.36
    ax2.bar([i - w / 2 for i in x], low_pcts, width=w, color="#dc2626", label="Low score (<5.0)")
    ax2.bar([i + w / 2 for i in x], cov_pcts, width=w, color="#64748b", label="Scorecard coverage")
    ax2.set_xticks(list(x))
    ax2.set_xticklabels(labels)
    ax2.set_ylim(0, 112)
    ax2.set_ylabel("Percentage (%)")
    ax2.set_title("Weak-Dep Rate & Coverage by Depth", fontsize=11, fontweight="bold")
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.set_axisbelow(True)
    ax2.legend(frameon=False, loc="upper right", fontsize=8.5)

    fig.tight_layout()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=160)
    plt.close(fig)
