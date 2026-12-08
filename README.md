# inherited-risk-probe

Small working prototype built to explore **inherited supply chain risk** across open source dependency graphs, aligned with the OpenSSF BEAR Working Group LFX Mentorship project (*Measuring Inherited Supply Chain Risk Across Open Source Ecosystems*).

A package can have a strong OpenSSF Scorecard score on its own while pulling in weakly maintained or vulnerable packages several hops down its dependency tree. This tool resolves transitive graphs via [deps.dev](https://deps.dev) (or reads local Syft CycloneDX SBOMs), enriches each node with [OpenSSF Scorecard](https://scorecard.dev) and [OSV](https://osv.dev), and measures:

1. **Own score vs. inherited risk** — how far a package's weakest and mean dependencies sit below its own Scorecard score.
2. **Depth decay & blind spots** — how both Scorecard scores and Scorecard *coverage* change from depth 0 (root) to depth 3+ (deep transitive).
3. **Common security gaps** — which Scorecard checks fail (`< 5/10`) most often across unique repositories.
4. **Shared weak points** — low-scoring or vulnerable dependencies relied on by multiple unrelated packages (fan-in concentration).

## Pilot Run Results (12 packages: 6 npm, 6 PyPI)

Live run on 2026-12-08 against `seeds/pilot_packages.json` (279 dependency edges across 147 unique scored GitHub repositories; full tables in [`results/pilot_report.md`](results/pilot_report.md)):

### 1. High-scoring projects still inherit weak dependencies

![Own Scorecard Score vs. Inherited Dependency Scores](results/charts/own_vs_inherited.png)

- `express` scores **8.9/10** on its own, yet **29.9% (20/67)** of its dependencies score below 5.0 (lowest: **2.0**, a **6.9-point gap**).
- `fastify` (**8.4/10**) has **34.0% (16/47)** weak dependencies (lowest: **1.8**), and `axios` (**7.4/10**) has a mean dependency score of **3.93/10** (**44.0%** weak).
- PyPI packages in this sample have smaller dependency trees (`4`–`14` deps), though `celery` (**7.1/10**) still pulls in 4 dependencies under 5.0 (lowest: **2.2**), and `fastapi` inherits an OSV-flagged dependency.

### 2. Both security posture and visibility drop with depth

![Mean Score and Coverage by Dependency Depth](results/charts/risk_by_depth.png)

| Depth | Nodes | Scorecard Coverage | Mean Score | Low Score (< 5.0) |
|---|---:|---:|---:|---:|
| 0 (root) | 12 | 91.7% | 7.48 | 0.0% |
| 1 (direct) | 112 | 83.9% | 5.97 | 23.4% |
| 2 | 89 | 82.0% | 4.81 | 52.1% |
| 3+ | 78 | 51.3% | 4.27 | 70.0% |

Tracking unknown/unscored nodes explicitly matters: by depth 3+, nearly half of dependencies (**48.7%**) have no Scorecard result (missing `SOURCE_REPO` metadata or not indexed on Scorecard), so dropping unknowns silently would understate transitive risk.

### 3. Most common failing Scorecard checks

![Most Frequently Failing OpenSSF Scorecard Checks](results/charts/check_failure_rates.png)

Across 147 unique scored repositories (excluding `-1` inconclusive checks), `CII-Best-Practices` (95.9%), `Branch-Protection` (91.2%), and `Fuzzing` (85.7%) fail most often, followed by `Code-Review` (61.9%), `SAST` (60.3%), `Pinned-Dependencies` (60.2%), and `Maintained` (58.5%).

### 4. Shared weak points (fan-in >= 2)

The pilot surfaced **21 shared weak dependencies** (`results/shared_weak_points.csv`), including six packages shared by 3 of the 6 npm roots:
- `debug` (Scorecard **2.8**, fan-in 3: `express`, `socket.io`, `superagent`)
- `generator-function` (**3.1**, depth 4) and `get-intrinsic` / `gopd` / `has-symbols` / `hasown` (**3.8**, depths 2–4), shared across `axios`, `express`, and `superagent`.

## Usage

Requires Python 3.10+ (`requests`, `matplotlib`).

```bash
# Install editable
pip install -e .

# Run on the 12-package pilot seed (caches API responses in .cache/)
inherited-risk run --seeds seeds/pilot_packages.json --out results

# Or analyze a Syft CycloneDX JSON SBOM directly
# (generate one with: syft dir:. -o cyclonedx-json > sbom.cdx.json)
inherited-risk sbom examples/sample-syft-sbom.cdx.json --out results/sbom_demo

# Run unit tests
python -m unittest discover -s tests -v
```

Outputs written to `--out`:
- `pilot_report.md` and `pilot_summary.json` — aggregated summary
- `package_summary.csv`, `dependencies.csv`, `shared_weak_points.csv` — flat tables for further analysis
- `graph_edges.json` — node/edge export for graph ingestion (e.g., GUAC / NetworkX)
- `charts/*.png` — visual summaries

## Limitations & How This Would Scale

- **Ecosystem graph coverage:** `deps.dev`'s `:dependencies` endpoint covers npm, PyPI, Maven, and NuGet, but does not currently return resolved dependency graphs for Go or Cargo. For Go/Cargo and private/local repos, generating SBOMs with **Syft** and ingesting them into **GUAC** (the `sbom` command here is a lightweight preview of that path) is the cleaner approach.
- **Sample size & sampling bias:** This pilot uses 12 well-known packages. A full study should stratify by download count / popularity tier and persist data in Parquet/DuckDB rather than flat JSON files.
- **Scorecard attribution:** Monorepos map multiple packages to a single GitHub repo score, and unlinked repos show up as `no_repo` / `not_found`. Recording coverage breakdowns alongside scores keeps those blind spots visible.

## License

Apache-2.0 — see [LICENSE](LICENSE).
