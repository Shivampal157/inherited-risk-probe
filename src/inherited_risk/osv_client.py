from __future__ import annotations

import time

import requests

from .cache import DiskCache
from .models import DependencyNode

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"

_OSV_ECOSYSTEM = {
    "NPM": "npm",
    "PYPI": "PyPI",
    "GO": "Go",
    "CARGO": "crates.io",
}


class OsvClient:
    def __init__(self, cache: DiskCache | None = None, timeout: float = 25.0) -> None:
        self.cache = cache or DiskCache()
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "inherited-risk-probe/0.1"})

    def query_nodes(self, nodes: list[DependencyNode]) -> dict[str, list[str]]:
        results: dict[str, list[str]] = {}
        pending: list[DependencyNode] = []

        for node in nodes:
            hit, cached = self.cache.get("osv", node.id)
            if hit:
                results[node.id] = cached
            elif node.ecosystem.upper() in _OSV_ECOSYSTEM and node.version:
                pending.append(node)
            else:
                results[node.id] = []

        # OSV batch API accepts up to 1000 queries; keep chunks modest.
        chunk_size = 100
        for i in range(0, len(pending), chunk_size):
            chunk = pending[i : i + chunk_size]
            body = {
                "queries": [
                    {
                        "version": n.version,
                        "package": {
                            "name": n.name,
                            "ecosystem": _OSV_ECOSYSTEM[n.ecosystem.upper()],
                        },
                    }
                    for n in chunk
                ]
            }
            payload = self._post_batch(body)
            batch_results = payload.get("results", []) if payload else []
            for idx, node in enumerate(chunk):
                entry = batch_results[idx] if idx < len(batch_results) else {}
                vuln_ids = sorted(
                    {v["id"] for v in entry.get("vulns", []) if "id" in v}
                )
                results[node.id] = vuln_ids
                self.cache.set("osv", node.id, vuln_ids)

        return results

    def _post_batch(self, body: dict) -> dict | None:
        for attempt in range(3):
            try:
                resp = self.session.post(OSV_BATCH_URL, json=body, timeout=self.timeout)
            except requests.RequestException:
                if attempt == 2:
                    return None
                time.sleep(0.5 * (attempt + 1))
                continue

            if resp.status_code == 200:
                return resp.json()
            if resp.status_code in (429, 500, 502, 503, 504) and attempt < 2:
                time.sleep(0.8 * (attempt + 1))
                continue
            return None
        return None
