from __future__ import annotations

import unittest
from pathlib import Path

from inherited_risk.sbom import load_cyclonedx_sbom, parse_purl


class SbomTest(unittest.TestCase):
    def test_parse_purl_ecosystems(self) -> None:
        npm = parse_purl("pkg:npm/%40babel/core@7.25.2")
        self.assertIsNotNone(npm)
        assert npm is not None
        self.assertEqual(npm.ecosystem, "NPM")
        self.assertEqual(npm.name, "@babel/core")
        self.assertEqual(npm.version, "7.25.2")

        go_pkg = parse_purl("pkg:golang/github.com/gin-gonic/gin@v1.10.0")
        self.assertIsNotNone(go_pkg)
        assert go_pkg is not None
        self.assertEqual(go_pkg.ecosystem, "GO")
        self.assertEqual(go_pkg.name, "github.com/gin-gonic/gin")

        self.assertIsNone(parse_purl("pkg:deb/debian/bash@5.2"))

    def test_load_sample_cyclonedx_sbom(self) -> None:
        sample = Path(__file__).resolve().parents[1] / "examples" / "sample-syft-sbom.cdx.json"
        app_name, refs = load_cyclonedx_sbom(sample)
        self.assertEqual(app_name, "sample-web-service")
        self.assertEqual(len(refs), 5)
        self.assertEqual(refs[0].ecosystem, "PYPI")
        self.assertEqual(refs[0].name, "requests")


if __name__ == "__main__":
    unittest.main()
