from __future__ import annotations

import re
import time
from collections import deque
from urllib.parse import quote

import requests

from .cache import DiskCache
from .models import DependencyNode

DEPS_DEV_BASE = "https://api.deps.dev/v3"

_REPO_PATTERN = re.compile(
    r"^(?:https?://)?(?P<host>[^/]+)/(?P<owner>[^/]+)/(?P<repo>[^/#?]+)"
)


def normalize_repo_id(raw: str | None) -> str | None:
    """Normalize a repository URL or deps.dev project key into host/owner/repo."""
    if not raw:
        return None
    cleaned = raw.strip()
    if cleaned.startswith("git+"):
        cleaned = cleaned[4:]
    match = _REPO_PATTERN.match(cleaned)
    if not match:
        return None
    host = match.group("host").lower()
    owner = match.group("owner")
    repo = match.group("repo")
    if repo.endswith(".git"):
        repo = repo[:-4]
    return f"{host}/{owner}/{repo}"


class DepsDevClient:
    def __init__(self, cache: DiskCache | None = None, timeout: float = 20.0) -> None:
        self.cache = cache or DiskCache()
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "inherited-risk-probe/0.1"})

    def _get_json(self, namespace: str, url: str) -> dict | None:
        hit, cached = self.cache.get(namespace, url)
        if hit:
            return cached

        for attempt in range(3):
            try:
                resp = self.session.get(url, timeout=self.timeout)
            except requests.RequestException:
                if attempt == 2:
                    return None
                time.sleep(0.5 * (attempt + 1))
                continue

            if resp.status_code == 200:
                data = resp.json()
                self.cache.set(namespace, url, data)
                return data
            if resp.status_code == 404:
                self.cache.set(namespace, url, None)
                return None
            if resp.status_code in (429, 500, 502, 503, 504) and attempt < 2:
                time.sleep(0.8 * (attempt + 1))
                continue
            return None
        return None

    def get_candidate_versions(self, ecosystem: str, name: str, limit: int = 8) -> list[str]:
        encoded = quote(name, safe="")
        url = f"{DEPS_DEV_BASE}/systems/{ecosystem.upper()}/packages/{encoded}"
        data = self._get_json("deps_pkg", url)
        if not data:
            return []
        versions = data.get("versions", [])
        candidates: list[str] = []
        for entry in versions:
            if entry.get("isDefault"):
                ver = entry.get("versionKey", {}).get("version")
                if ver and not any(tag in ver.lower() for tag in ("alpha", "beta", "rc", "dev", "pre")):
                    candidates.append(ver)
        for entry in reversed(versions):
            ver = entry.get("versionKey", {}).get("version")
            if not ver or ver in candidates:
                continue
            # Prefer stable releases over alpha/beta/rc tags when falling back.
            if any(tag in ver.lower() for tag in ("alpha", "beta", "rc", "dev", "pre")):
                continue
            candidates.append(ver)
            if len(candidates) >= limit:
                break
        return candidates

    def resolve_default_version(self, ecosystem: str, name: str) -> str | None:
        candidates = self.get_candidate_versions(ecosystem, name, limit=1)
        return candidates[0] if candidates else None

    def resolve_graph_for_package(
        self, ecosystem: str, name: str, preferred_version: str = ""
    ) -> tuple[DependencyNode, list[DependencyNode], list[tuple[str, str]]] | None:
        versions = [preferred_version] if preferred_version else self.get_candidate_versions(ecosystem, name, limit=6)
        fallback_result = None
        for ver in versions:
            encoded_name = quote(name, safe="")
            encoded_ver = quote(ver, safe="")
            url = (
                f"{DEPS_DEV_BASE}/systems/{ecosystem.upper()}"
                f"/packages/{encoded_name}/versions/{encoded_ver}:dependencies"
            )
            data = self._get_json("deps_graph", url)
            if data and data.get("nodes"):
                return self.get_dependency_graph(ecosystem, name, ver)
            if fallback_result is None:
                fallback_result = (
                    DependencyNode(ecosystem=ecosystem.upper(), name=name, version=ver, depth=0),
                    [],
                    [],
                )
        return fallback_result

    def get_source_repo(self, ecosystem: str, name: str, version: str) -> str | None:
        encoded_name = quote(name, safe="")
        encoded_ver = quote(version, safe="")
        url = (
            f"{DEPS_DEV_BASE}/systems/{ecosystem.upper()}"
            f"/packages/{encoded_name}/versions/{encoded_ver}"
        )
        data = self._get_json("deps_ver", url)
        if data:
            for proj in data.get("relatedProjects", []):
                if proj.get("relationType") == "SOURCE_REPO":
                    repo_id = normalize_repo_id(proj.get("projectKey", {}).get("id"))
                    if repo_id:
                        return repo_id
            for link in data.get("links", []):
                if link.get("label") == "SOURCE_REPO":
                    repo_id = normalize_repo_id(link.get("url"))
                    if repo_id:
                        return repo_id

        # Go module paths often encode the canonical repository directly.
        if ecosystem.upper() == "GO" and name.startswith("github.com/"):
            return normalize_repo_id(name)
        return None

    def get_dependency_graph(
        self, ecosystem: str, name: str, version: str
    ) -> tuple[DependencyNode, list[DependencyNode], list[tuple[str, str]]]:
        encoded_name = quote(name, safe="")
        encoded_ver = quote(version, safe="")
        url = (
            f"{DEPS_DEV_BASE}/systems/{ecosystem.upper()}"
            f"/packages/{encoded_name}/versions/{encoded_ver}:dependencies"
        )
        data = self._get_json("deps_graph", url)
        root = DependencyNode(
            ecosystem=ecosystem.upper(), name=name, version=version, depth=0
        )
        if not data or not data.get("nodes"):
            return root, [], []

        raw_nodes = data["nodes"]
        raw_edges = data.get("edges", [])

        # Shortest-path BFS from the SELF node (index 0 in deps.dev responses).
        adj: dict[int, list[int]] = {}
        for edge in raw_edges:
            src = edge.get("fromNode")
            dst = edge.get("toNode")
            if src is not None and dst is not None:
                adj.setdefault(src, []).append(dst)

        root_idx = 0
        for idx, node in enumerate(raw_nodes):
            if node.get("relation") == "SELF":
                root_idx = idx
                break

        depths: dict[int, int] = {root_idx: 0}
        queue: deque[int] = deque([root_idx])
        while queue:
            cur = queue.popleft()
            for nxt in adj.get(cur, []):
                if nxt not in depths:
                    depths[nxt] = depths[cur] + 1
                    queue.append(nxt)

        node_by_idx: dict[int, DependencyNode] = {}
        dedup_deps: dict[str, DependencyNode] = {}
        for idx, raw in enumerate(raw_nodes):
            vk = raw.get("versionKey", {})
            sys_name = vk.get("system", ecosystem).upper()
            pkg_name = vk.get("name", "")
            pkg_ver = vk.get("version", "")
            if not pkg_name:
                continue
            depth = depths.get(idx, 1 if raw.get("relation") == "DIRECT" else 2)
            node = DependencyNode(
                ecosystem=sys_name, name=pkg_name, version=pkg_ver, depth=depth
            )
            node_by_idx[idx] = node
            if idx == root_idx:
                root = node
                continue
            existing = dedup_deps.get(node.id)
            if existing is None or node.depth < existing.depth:
                dedup_deps[node.id] = node

        edge_pairs: list[tuple[str, str]] = []
        seen_edges: set[tuple[str, str]] = set()
        for edge in raw_edges:
            src_node = node_by_idx.get(edge.get("fromNode"))
            dst_node = node_by_idx.get(edge.get("toNode"))
            if src_node and dst_node and src_node.id != dst_node.id:
                pair = (src_node.id, dst_node.id)
                if pair not in seen_edges:
                    seen_edges.add(pair)
                    edge_pairs.append(pair)

        deps = sorted(dedup_deps.values(), key=lambda d: (d.depth, d.name, d.version))
        return root, deps, edge_pairs
