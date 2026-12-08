# Inherited Supply Chain Risk — Pilot Report

Generated: `2026-12-08T06:32:50Z` | Weak Scorecard threshold: `< 5.0`

## 1. Package Summary (Own Score vs. Inherited Risk)

| Ecosystem | Package | Own Score | Deps (Direct / Trans) | Coverage | Mean Dep | Min Dep | Gap | Weak Deps | OSV Vuln Deps |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| NPM | `express` | 8.9 | 67 (28/39) | 74.6% | 5.23 | 2.0 | 6.9 | 20 (29.9%) | 0 |
| NPM | `fastify` | 8.4 | 47 (15/32) | 74.5% | 5.17 | 1.8 | 6.6 | 16 (34.0%) | 0 |
| NPM | `koa` | 7.7 | 35 (18/17) | 94.3% | 5.24 | 2.0 | 5.7 | 13 (37.1%) | 0 |
| NPM | `axios` | 7.4 | 25 (3/22) | 56.0% | 3.93 | 2.0 | 5.4 | 11 (44.0%) | 0 |
| NPM | `superagent` | n/a | 44 (9/35) | 61.4% | 3.83 | 2.0 | n/a | 21 (47.7%) | 0 |
| NPM | `socket.io` | 6.5 | 20 (6/14) | 85.0% | 6.06 | 2.8 | 3.7 | 5 (25.0%) | 2 |
| PYPI | `requests` | 7.7 | 4 (4/0) | 75.0% | 8.8 | 8.7 | -1.0 | 0 (0.0%) | 0 |
| PYPI | `flask` | 7.1 | 6 (6/0) | 50.0% | 6.2 | 5.4 | 1.7 | 0 (0.0%) | 0 |
| PYPI | `fastapi` | 6.9 | 5 (3/2) | 100.0% | 7.38 | 5.4 | 1.5 | 1 (20.0%) | 1 |
| PYPI | `pytest` | 7.9 | 4 (4/0) | 75.0% | 7.13 | 5.2 | 2.7 | 0 (0.0%) | 0 |
| PYPI | `celery` | 7.1 | 14 (9/5) | 78.6% | 5.38 | 2.2 | 4.9 | 4 (28.6%) | 0 |
| PYPI | `aiohttp` | 6.7 | 8 (7/1) | 75.0% | 7.27 | 6.4 | 0.3 | 0 (0.0%) | 0 |

## 2. Risk & Scorecard Coverage by Dependency Depth

| Depth | Nodes | Scored | Coverage | Mean Score | Low Score (<5.0) | OSV Vuln Nodes |
|---|---:|---:|---:|---:|---:|---:|
| 0 (root) | 12 | 11 | 91.7% | 7.48 | 0.0% | 2 |
| 1 (direct) | 112 | 94 | 83.9% | 5.97 | 23.4% | 2 |
| 2 | 89 | 73 | 82.0% | 4.81 | 52.1% | 1 |
| 3+ | 78 | 40 | 51.3% | 4.27 | 70.0% | 0 |

## 3. Top Failing Scorecard Checks (< 5/10 across unique repos)

| Check | Evaluated Repos | Failed (<5) | Fail Rate | Mean Score |
|---|---:|---:|---:|---:|
| CII-Best-Practices | 147 | 141 | 95.9% | 0.22 |
| Branch-Protection | 102 | 93 | 91.2% | 1.05 |
| Fuzzing | 147 | 126 | 85.7% | 1.43 |
| Code-Review | 147 | 91 | 61.9% | 3.75 |
| SAST | 146 | 88 | 60.3% | 3.4 |
| Pinned-Dependencies | 123 | 74 | 60.2% | 3.41 |
| Maintained | 147 | 86 | 58.5% | 4.07 |
| Token-Permissions | 123 | 54 | 43.9% | 5.53 |
| Signed-Releases | 16 | 6 | 37.5% | 5.56 |
| CI-Tests | 30 | 10 | 33.3% | 6.13 |
| Security-Policy | 147 | 45 | 30.6% | 6.72 |
| Vulnerabilities | 30 | 5 | 16.7% | 8.4 |

## 4. Shared Weak Points (Fan-in >= 2)

| Ecosystem | Dependency | Fan-in | Min Depth | Scorecard | OSV Vulns | Depended On By |
|---|---|---:|---:|---:|---:|---|
| NPM | `debug` | 3 | 1 | 2.8 | 0 | `NPM:express`, `NPM:socket.io`, `NPM:superagent` |
| NPM | `generator-function` | 3 | 4 | 3.1 | 0 | `NPM:axios`, `NPM:express`, `NPM:superagent` |
| NPM | `get-intrinsic` | 3 | 3 | 3.8 | 0 | `NPM:axios`, `NPM:express`, `NPM:superagent` |
| NPM | `gopd` | 3 | 4 | 3.8 | 0 | `NPM:axios`, `NPM:express`, `NPM:superagent` |
| NPM | `has-symbols` | 3 | 4 | 3.8 | 0 | `NPM:axios`, `NPM:express`, `NPM:superagent` |
| NPM | `hasown` | 3 | 2 | 3.8 | 0 | `NPM:axios`, `NPM:express`, `NPM:superagent` |
| NPM | `asynckit` | 2 | 2 | 2.0 | 0 | `NPM:axios`, `NPM:superagent` |
| NPM | `delayed-stream` | 2 | 3 | 2.0 | 0 | `NPM:axios`, `NPM:superagent` |
| NPM | `ee-first` | 2 | 2 | 2.0 | 0 | `NPM:express`, `NPM:koa` |
| NPM | `escape-html` | 2 | 1 | 2.0 | 0 | `NPM:express`, `NPM:koa` |
| NPM | `combined-stream` | 2 | 2 | 2.1 | 0 | `NPM:axios`, `NPM:superagent` |
| NPM | `depd` | 2 | 1 | 2.8 | 0 | `NPM:express`, `NPM:koa` |
| NPM | `toidentifier` | 2 | 2 | 2.8 | 0 | `NPM:express`, `NPM:koa` |
| NPM | `setprototypeof` | 2 | 2 | 3.2 | 0 | `NPM:express`, `NPM:koa` |
| NPM | `es-set-tostringtag` | 2 | 2 | 3.4 | 0 | `NPM:axios`, `NPM:superagent` |
