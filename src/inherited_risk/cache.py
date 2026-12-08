from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


class DiskCache:
    """Simple JSON file cache keyed by namespace + string key."""

    def __init__(self, root: Path | None = None, enabled: bool = True) -> None:
        self.root = root or Path(".cache")
        self.enabled = enabled

    def _path(self, namespace: str, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]
        return self.root / namespace / f"{digest}.json"

    def get(self, namespace: str, key: str) -> tuple[bool, Any]:
        if not self.enabled:
            return False, None
        path = self._path(namespace, key)
        if not path.exists():
            return False, None
        try:
            with path.open("r", encoding="utf-8") as fh:
                payload = json.load(fh)
            return True, payload["value"]
        except (OSError, KeyError, json.JSONDecodeError):
            return False, None

    def set(self, namespace: str, key: str, value: Any) -> None:
        if not self.enabled:
            return
        path = self._path(namespace, key)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as fh:
            json.dump({"key": key, "value": value}, fh)
