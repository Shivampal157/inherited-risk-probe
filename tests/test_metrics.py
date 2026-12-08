from __future__ import annotations

import unittest

from inherited_risk.deps_client import normalize_repo_id
from inherited_risk.metrics import (
    compute_check_failure_rates,
    compute_depth_profile,
    compute_shared_weak_points,
    summarize_package,
)
from inherited_risk.models import DependencyNode, PackageAnalysis, ScorecardResult


def _node(
    ecosystem: str,
    name: str,
    version: str,
    depth: int,
    score: float | None = None,
    status: str = "ok",
    repo: str | None = None,
    checks: dict[str, int] | None = None,
    vulns: list[str] | None = None,
) -> DependencyNode:
    repo_id = repo or (f"github.com/org/{name}" if status == "ok" else None)
    return DependencyNode(
        ecosystem=ecosystem,
        name=name,
        version=version,
        depth=depth,
        repo=repo_id,
        scorecard=ScorecardResult(
            repo=repo_id,
            status=status,
            score=score,
            checks=checks or {},
        ),
        vulns=vulns or [],
    )


class MetricsTest(unittest.TestCase):
    def setUp(self) -> None:
        shared_weak_a = _node(
            "NPM",
            "tiny-util",
            "1.0.0",
            depth=2,
            score=3.4,
            checks={"Branch-Protection": 0, "Pinned-Dependencies": 2, "Fuzzing": -1},
        )
        shared_weak_b = _node(
            "NPM",
            "tiny-util",
            "1.0.1",
            depth=1,
            score=3.4,
            checks={"Branch-Protection": 0, "Pinned-Dependencies": 2, "Fuzzing": -1},
        )
        vuln_dep = _node(
            "NPM",
            "old-parser",
            "0.2.0",
            depth=3,
            score=6.2,
            checks={"Branch-Protection": 8, "Pinned-Dependencies": 7},
            vulns=["GHSA-xxxx-yyyy-zzzz"],
        )
        missing_sc = _node(
            "NPM",
            "internal-helper",
            "0.1.0",
            depth=2,
            score=None,
            status="not_found",
        )

        self.analysis_a = PackageAnalysis(
            root=_node(
                "NPM",
                "app-alpha",
                "2.0.0",
                depth=0,
                score=8.1,
                checks={"Branch-Protection": 9, "Pinned-Dependencies": 6},
            ),
            dependencies=[shared_weak_a, vuln_dep, missing_sc],
        )
        self.analysis_b = PackageAnalysis(
            root=_node(
                "NPM",
                "app-beta",
                "1.5.0",
                depth=0,
                score=7.5,
                checks={"Branch-Protection": 8, "Pinned-Dependencies": 3},
            ),
            dependencies=[shared_weak_b],
        )

    def test_summarize_package_tracks_gap_coverage_and_vulns(self) -> None:
        summary = summarize_package(self.analysis_a, weak_threshold=5.0)
        self.assertEqual(summary["own_score"], 8.1)
        self.assertEqual(summary["min_dep_score"], 3.4)
        self.assertEqual(summary["inherited_gap"], 4.7)
        self.assertEqual(summary["scored_deps"], 2)
        self.assertAlmostEqual(summary["coverage_pct"], 66.7, places=1)
        # tiny-util (low score) + old-parser (OSV vuln) = 2 weak deps
        self.assertEqual(summary["weak_deps"], 2)
        self.assertEqual(summary["vuln_deps"], 1)

    def test_check_failure_rates_deduplicates_repos_and_ignores_inconclusive(self) -> None:
        rows = compute_check_failure_rates([self.analysis_a, self.analysis_b])
        by_name = {r["check"]: r for r in rows}
        # Fuzzing had only -1 so it should not be counted as evaluated
        self.assertNotIn("Fuzzing", by_name)
        # Unique repos: app-alpha, app-beta, tiny-util, old-parser => 4 repos
        self.assertEqual(by_name["Branch-Protection"]["evaluated_repos"], 4)
        self.assertEqual(by_name["Branch-Protection"]["failed_repos"], 1)
        self.assertEqual(by_name["Pinned-Dependencies"]["failed_repos"], 2)

    def test_depth_profile_buckets_correctly(self) -> None:
        profile = compute_depth_profile([self.analysis_a, self.analysis_b])
        by_bucket = {row["depth_bucket"]: row for row in profile}
        self.assertEqual(by_bucket["0 (root)"]["node_count"], 2)
        self.assertEqual(by_bucket["1 (direct)"]["node_count"], 1)
        self.assertEqual(by_bucket["2"]["node_count"], 2)
        self.assertEqual(by_bucket["3+"]["vuln_node_count"], 1)

    def test_shared_weak_points_detects_fan_in(self) -> None:
        shared = compute_shared_weak_points([self.analysis_a, self.analysis_b], min_fan_in=2)
        self.assertEqual(len(shared), 1)
        self.assertEqual(shared[0]["package"], "tiny-util")
        self.assertEqual(shared[0]["fan_in"], 2)
        self.assertEqual(shared[0]["min_depth"], 1)
        self.assertEqual(shared[0]["reason"], "low_score")

    def test_normalize_repo_id(self) -> None:
        self.assertEqual(
            normalize_repo_id("git+https://github.com/OSSF/Scorecard.git"),
            "github.com/OSSF/Scorecard",
        )
        self.assertEqual(
            normalize_repo_id("github.com/gin-gonic/gin/tree/master"),
            "github.com/gin-gonic/gin",
        )
        self.assertIsNone(normalize_repo_id(""))


if __name__ == "__main__":
    unittest.main()
