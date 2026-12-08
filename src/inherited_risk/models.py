from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class PackageRef:
    ecosystem: str  # NPM, PYPI, GO
    name: str
    version: str = ""

    @property
    def key(self) -> str:
        if self.version:
            return f"{self.ecosystem}:{self.name}@{self.version}"
        return f"{self.ecosystem}:{self.name}"


@dataclass
class ScorecardResult:
    repo: str | None  # e.g. github.com/owner/repo
    status: str  # "ok", "no_repo", "non_github", "not_found", "error"
    score: float | None = None
    checks: dict[str, int] = field(default_factory=dict)
    date: str | None = None


@dataclass
class DependencyNode:
    ecosystem: str
    name: str
    version: str
    depth: int  # 0 = root, 1 = direct, 2+ = transitive
    repo: str | None = None
    scorecard: ScorecardResult | None = None
    vulns: list[str] = field(default_factory=list)

    @property
    def id(self) -> str:
        return f"{self.ecosystem}:{self.name}@{self.version}"


@dataclass
class PackageAnalysis:
    root: DependencyNode
    dependencies: list[DependencyNode]  # depth >= 1
    edges: list[tuple[str, str]] = field(default_factory=list)
