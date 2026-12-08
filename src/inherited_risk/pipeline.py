from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from .cache import DiskCache
from .deps_client import DepsDevClient
from .models import DependencyNode, PackageAnalysis, PackageRef
from .osv_client import OsvClient
from .sbom import load_cyclonedx_sbom
from .scorecard_client import ScorecardClient


def _enrich_analyses(
    analyses: list[PackageAnalysis],
    deps_client: DepsDevClient,
    sc_client: ScorecardClient,
    osv_client: OsvClient,
    max_workers: int = 6,
) -> list[PackageAnalysis]:
    # Deduplicate package versions for source-repo lookup.
    unique_pkg_keys: dict[tuple[str, str, str], str | None] = {}
    all_nodes: list[DependencyNode] = []
    for analysis in analyses:
        for node in [analysis.root, *analysis.dependencies]:
            all_nodes.append(node)
            if node.ecosystem != "APP":
                unique_pkg_keys[(node.ecosystem, node.name, node.version)] = None

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_map = {
            pool.submit(deps_client.get_source_repo, eco, name, ver): (eco, name, ver)
            for (eco, name, ver) in unique_pkg_keys
        }
        for fut in as_completed(future_map):
            key = future_map[fut]
            unique_pkg_keys[key] = fut.result()

    for node in all_nodes:
        if node.ecosystem != "APP":
            node.repo = unique_pkg_keys.get((node.ecosystem, node.name, node.version))

    # Deduplicate repositories for OpenSSF Scorecard lookup.
    unique_repos = sorted({n.repo for n in all_nodes if n.repo})
    repo_scorecards = {}
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_map = {
            pool.submit(sc_client.get_scorecard, repo): repo for repo in unique_repos
        }
        for fut in as_completed(future_map):
            repo = future_map[fut]
            repo_scorecards[repo] = fut.result()

    for node in all_nodes:
        if node.ecosystem == "APP":
            continue
        if node.repo and node.repo in repo_scorecards:
            node.scorecard = repo_scorecards[node.repo]
        else:
            node.scorecard = sc_client.get_scorecard(None)

    # Batch query OSV for known vulnerabilities.
    unique_nodes_by_id = {n.id: n for n in all_nodes if n.ecosystem != "APP"}
    vulns_by_id = osv_client.query_nodes(list(unique_nodes_by_id.values()))
    for node in all_nodes:
        node.vulns = vulns_by_id.get(node.id, [])

    return analyses


def run_package_pipeline(
    packages: list[PackageRef],
    cache_dir: Path | None = None,
    use_cache: bool = True,
    max_workers: int = 6,
) -> list[PackageAnalysis]:
    cache = DiskCache(root=cache_dir, enabled=use_cache)
    deps_client = DepsDevClient(cache=cache)
    sc_client = ScorecardClient(cache=cache)
    osv_client = OsvClient(cache=cache)

    analyses: list[PackageAnalysis] = []
    for ref in packages:
        resolved = deps_client.resolve_graph_for_package(
            ref.ecosystem, ref.name, preferred_version=ref.version
        )
        if not resolved:
            print(f"[warn] could not resolve {ref.ecosystem}:{ref.name}")
            continue
        root, deps, edges = resolved
        print(f"  resolved {root.ecosystem}:{root.name}@{root.version} ({len(deps)} deps)")
        analyses.append(PackageAnalysis(root=root, dependencies=deps, edges=edges))

    return _enrich_analyses(
        analyses, deps_client, sc_client, osv_client, max_workers=max_workers
    )


def run_sbom_pipeline(
    sbom_path: Path,
    cache_dir: Path | None = None,
    use_cache: bool = True,
    max_workers: int = 6,
) -> list[PackageAnalysis]:
    cache = DiskCache(root=cache_dir, enabled=use_cache)
    deps_client = DepsDevClient(cache=cache)
    sc_client = ScorecardClient(cache=cache)
    osv_client = OsvClient(cache=cache)

    app_name, refs = load_cyclonedx_sbom(sbom_path)
    root = DependencyNode(ecosystem="APP", name=app_name, version="sbom", depth=0)
    deps = [
        DependencyNode(
            ecosystem=r.ecosystem,
            name=r.name,
            version=r.version or "",
            depth=1,
        )
        for r in refs
    ]
    edges = [(root.id, d.id) for d in deps]
    analysis = PackageAnalysis(root=root, dependencies=deps, edges=edges)
    return _enrich_analyses(
        [analysis], deps_client, sc_client, osv_client, max_workers=max_workers
    )
