from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote

from .models import PackageRef

_PURL_TYPE_MAP = {
    "npm": "NPM",
    "pypi": "PYPI",
    "golang": "GO",
    "cargo": "CARGO",
}


def parse_purl(purl: str) -> PackageRef | None:
    """Parse a minimal Package URL (npm, pypi, golang) into a PackageRef."""
    if not purl or not purl.startswith("pkg:"):
        return None
    body = purl[4:].split("?", 1)[0].split("#", 1)[0]
    if "/" not in body:
        return None
    purl_type, rest = body.split("/", 1)
    ecosystem = _PURL_TYPE_MAP.get(purl_type.lower())
    if not ecosystem:
        return None

    version = ""
    if "@" in rest:
        name_part, version = rest.rsplit("@", 1)
    else:
        name_part = rest

    name = unquote(name_part)
    version = unquote(version)
    if not name:
        return None
    return PackageRef(ecosystem=ecosystem, name=name, version=version)


def load_cyclonedx_sbom(path: Path) -> tuple[str, list[PackageRef]]:
    """Read components from a Syft-generated CycloneDX JSON SBOM."""
    with path.open("r", encoding="utf-8") as fh:
        doc = json.load(fh)

    app_name = (
        doc.get("metadata", {}).get("component", {}).get("name")
        or path.stem
    )
    refs: list[PackageRef] = []
    seen: set[str] = set()

    for comp in doc.get("components", []):
        purl = comp.get("purl")
        ref = parse_purl(purl) if purl else None
        if ref and ref.key not in seen:
            seen.add(ref.key)
            refs.append(ref)

    return app_name, refs
