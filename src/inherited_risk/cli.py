from __future__ import annotations

import argparse
import json
from pathlib import Path

from .metrics import WEAK_SCORE_THRESHOLD
from .models import PackageRef
from .pipeline import run_package_pipeline, run_sbom_pipeline
from .report import export_results


def _load_seeds(path: Path) -> list[PackageRef]:
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    return [
        PackageRef(
            ecosystem=item["ecosystem"].upper(),
            name=item["name"],
            version=item.get("version", ""),
        )
        for item in data.get("packages", [])
    ]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="inherited-risk",
        description="Measure inherited supply chain risk across npm, PyPI, and Cargo using deps.dev, OpenSSF Scorecard, and OSV.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_cmd = sub.add_parser("run", help="Run the pipeline on a JSON seed file of packages.")
    run_cmd.add_argument("--seeds", type=Path, required=True, help="Path to JSON seed file.")
    run_cmd.add_argument("--out", type=Path, default=Path("results"), help="Output directory.")
    run_cmd.add_argument("--cache-dir", type=Path, default=Path(".cache"), help="Disk cache directory.")
    run_cmd.add_argument("--no-cache", action="store_true", help="Disable local disk cache.")
    run_cmd.add_argument("--workers", type=int, default=6, help="Concurrent HTTP workers.")
    run_cmd.add_argument(
        "--weak-threshold",
        type=float,
        default=WEAK_SCORE_THRESHOLD,
        help="Scorecard score below which a dependency is considered weak (default: 5.0).",
    )

    sbom_cmd = sub.add_parser("sbom", help="Analyze components from a Syft CycloneDX JSON SBOM.")
    sbom_cmd.add_argument("sbom_file", type=Path, help="Path to CycloneDX JSON SBOM.")
    sbom_cmd.add_argument("--out", type=Path, default=Path("results/sbom"), help="Output directory.")
    sbom_cmd.add_argument("--cache-dir", type=Path, default=Path(".cache"), help="Disk cache directory.")
    sbom_cmd.add_argument("--no-cache", action="store_true", help="Disable local disk cache.")
    sbom_cmd.add_argument("--workers", type=int, default=6, help="Concurrent HTTP workers.")
    sbom_cmd.add_argument(
        "--weak-threshold",
        type=float,
        default=WEAK_SCORE_THRESHOLD,
        help="Scorecard score below which a dependency is considered weak (default: 5.0).",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "run":
        packages = _load_seeds(args.seeds)
        print(f"Resolving {len(packages)} seed packages via deps.dev...")
        analyses = run_package_pipeline(
            packages,
            cache_dir=args.cache_dir,
            use_cache=not args.no_cache,
            max_workers=args.workers,
        )
    elif args.command == "sbom":
        print(f"Loading CycloneDX SBOM from {args.sbom_file}...")
        analyses = run_sbom_pipeline(
            args.sbom_file,
            cache_dir=args.cache_dir,
            use_cache=not args.no_cache,
            max_workers=args.workers,
        )
    else:
        parser.error(f"Unknown command: {args.command}")
        return 2

    summary = export_results(analyses, args.out, weak_threshold=args.weak_threshold)
    print(f"Done. Wrote report, CSVs, graph JSON, and charts to {args.out}")
    print(
        f"Packages analyzed: {summary['package_count']} | "
        f"Shared weak points (fan-in >= 2): {len(summary['shared_weak_points'])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
