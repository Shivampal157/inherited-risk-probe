from __future__ import annotations

import time

import requests

from .cache import DiskCache
from .models import ScorecardResult

SCORECARD_BASE = "https://api.securityscorecards.dev/projects"


class ScorecardClient:
    def __init__(self, cache: DiskCache | None = None, timeout: float = 20.0) -> None:
        self.cache = cache or DiskCache()
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "inherited-risk-probe/0.1"})

    def get_scorecard(self, repo_id: str | None) -> ScorecardResult:
        if not repo_id:
            return ScorecardResult(repo=None, status="no_repo")

        lower = repo_id.lower()
        if not (lower.startswith("github.com/") or lower.startswith("gitlab.com/")):
            return ScorecardResult(repo=repo_id, status="non_github")

        hit, cached = self.cache.get("scorecard", lower)
        if hit:
            return ScorecardResult(**cached)

        url = f"{SCORECARD_BASE}/{repo_id}"
        result = ScorecardResult(repo=repo_id, status="error")

        for attempt in range(3):
            try:
                resp = self.session.get(url, timeout=self.timeout)
            except requests.RequestException:
                if attempt == 2:
                    break
                time.sleep(0.5 * (attempt + 1))
                continue

            if resp.status_code == 200:
                payload = resp.json()
                checks = {
                    c["name"]: int(c["score"])
                    for c in payload.get("checks", [])
                    if "name" in c and "score" in c
                }
                result = ScorecardResult(
                    repo=repo_id,
                    status="ok",
                    score=float(payload["score"]) if payload.get("score") is not None else None,
                    checks=checks,
                    date=payload.get("date"),
                )
                break
            if resp.status_code == 404:
                result = ScorecardResult(repo=repo_id, status="not_found")
                break
            if resp.status_code in (429, 500, 502, 503, 504) and attempt < 2:
                time.sleep(0.8 * (attempt + 1))
                continue
            break

        self.cache.set(
            "scorecard",
            lower,
            {
                "repo": result.repo,
                "status": result.status,
                "score": result.score,
                "checks": result.checks,
                "date": result.date,
            },
        )
        return result
