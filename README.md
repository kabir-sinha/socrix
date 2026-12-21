# SOCRIX

Live demonstration: https://kabir-sinha.github.io/socrix/ (demonstration dataset, runs in the browser, no data leaves the page)

Supervisory analytics for security operations centre (SOC) assurance across critical sectors, built for Smart India Hackathon 2026 (SIH26157, problem statement from NTRO/NCIIPC).

[![CI](https://github.com/kabir-sinha/socrix/actions/workflows/ci.yml/badge.svg)](https://github.com/kabir-sinha/socrix/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)
![Python 3.12 | 3.15](https://img.shields.io/badge/Python-3.12%20%7C%203.15-3776AB)
![Runs offline](https://img.shields.io/badge/runs-offline-2ea44f)

![SOCRIX overview: headline figures, priority review queue and findings by sector](docs/screenshots/socrix_overview.webp)

*Overview dashboard.*

## Key results

Demonstration dataset (SimSOC, synthetic). Not data from any real organisation. 16 entities in two sectors and two vendor formats, three monthly periods, 12 planted weaknesses, 5 clean entities.

| Measure | Value | Source |
|---|---|---|
| Planted weaknesses found, default seed | 34 of 34 planted weaknesses, 9 related co-findings, none on the 5 clean entities | `docs/VALIDATION.md` §2 |
| Recall across 10 further seeds | 336 of 340 (98.8%), 0 false positives | `docs/VALIDATION.md` §2 |
| Recall on 20 holdout seeds, run once with frozen settings | 672 of 680 (98.8%), 0 false positives | `docs/VALIDATION.md` §2 |
| Independent re-implementation | 576 of 576 indicator rows identical | `scripts/independent/compare.py` |
| Scale | 41,153 alerts and 165,574 workflow rows scored in 2.3 s; three times that volume in 8.6 s, peak memory 1.02 GB | `docs/VALIDATION.md` §5.4 |
| Indicators | 12, across 7 of the brief's 8 capability areas | `socrix/catalogue.yaml` |
| Reference | MITRE ATT&CK Enterprise v20.1 | `data/reference/attack_ref_v20_1.json` |
| Tests | 393 automated tests on Python 3.12 and 3.15 | `.github/workflows/ci.yml` |

## What it does

- **Ingests** submissions through configurable vendor mappings (two formats plus a GUIDE adapter), with a SHA-256 receipt, validation and a reject log for every file.
- **Measures** 12 indicators of execution gaps, negative space and workload, each against comparable peers and policy.
- **Explains** every finding in one sentence, down to the alerts, cases and rows behind it.
- **Prioritises** with the Supervisory Attention Index (SAI, 0–100; higher = more attention). It is a prioritisation measure: it says where to look first, not how good a SOC is.
- **Selects** audit cases in review packs: targeted cases plus a random control sample.
- **Records** every ingest, score run and export in a tamper-evident, hash-chained audit log.
- **Exports** a self-contained offline report and an evidence snapshot (Parquet with a SHA-256 manifest).

## How it works

```mermaid
flowchart LR
  A[Submissions<br/>CSV or JSON, configurable vendor mappings] --> B[Intake<br/>receipt, validation, reject log, pseudonyms]
  B --> C[DuckDB evidence store<br/>lineage on every row]
  C --> D[12 indicators]
  D --> E[Peer and policy scoring<br/>Wilson bound, modified z, power mean]
  E --> F[Findings and explanations]
  F --> G[Dashboard, API, offline report, evidence export]
  B & E & G --> H[(Hash-chained audit log)]
```

Python · pandas · DuckDB · scikit-learn · FastAPI · plain JavaScript with no external requests · pytest. Method: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Validation: [docs/VALIDATION.md](docs/VALIDATION.md).

## How to evaluate

| Criterion | Where to see it |
|---|---|
| Novelty | Negative-space indicators flag what a SOC never shows (silent critical assets, missing ATT&CK tactics, cases with no workflow), not only what it does badly: `socrix/catalogue.yaml`, dashboard **Indicators** |
| Complexity | 12 indicators on peer and policy tracks, a power-mean Supervisory Attention Index with rank ranges under weighting uncertainty: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) §3 |
| Feasibility | Runs offline on one laptop; 34 of 34 planted weaknesses, 9 related co-findings, none on the 5 clean entities: `socrix verify` |
| Explainability | One sentence per finding, drill-down to the source row, 576 of 576 indicator rows matched by an independent re-implementation: dashboard **Entities** → finding → evidence; `scripts/independent/` |
| Scalability | 127,452 alerts and 525,287 workflow rows (48 entities) scored in 8.6 s: [docs/VALIDATION.md](docs/VALIDATION.md) §5.4 |
| User experience | Dashboard with drill-down, keyboard navigation, light and dark themes, aiming to meet WCAG 2.2 AA: the live demonstration above |

## Design decisions

| Decision | Reason |
|---|---|
| Rules and statistics decide every finding | Each finding is explainable to an auditor and reproducible offline, with no external AI service. |
| Wilson 95% lower bound for every rate | A SOC with 3 cases cannot look worse than one with 3,000 from sample size alone. |
| Modified z-score against same-sector, same-size peers (leave-one-out, MAD floor) | The NIST outlier line (3.5) is robust to the peer group's own outliers; the floor keeps sampling noise below the finding line. |
| Power mean (p = 3) to combine indicators | One serious weakness is not averaged away by good scores elsewhere (OECD/JRC composite-indicator guidance). |
| Missing is not zero; each weakness counted once | Too little data shows as "insufficient evidence" and a table that was not submitted as "evidence not supplied", with a completeness finding if it is required; missing workflow records count once, as negative space. |
| Evidence store with lineage, hash-chained audit log, keyed pseudonyms | Every number links back to its file and row, tampering is detectable with `socrix verify`, and analyst identities are stable within a CSE and unlinkable across CSEs. |
| Blind validation plus an independent re-implementation | Detection code never reads the ground truth; a second implementation written from the specification alone matches every row. |

## Quick start

<details>
<summary>Python 3.12 or later</summary>

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
socrix demo                 # generate the demonstration data, ingest, score, benchmark
socrix serve                # dashboard at http://127.0.0.1:8157
socrix export               # self-contained offline report (data/socrix_report.html)
socrix export --evidence evidence/   # evidence snapshot with a SHA-256 manifest
socrix export --site _site           # static site (the report plus a 404 page)
pytest -q
socrix verify               # rerun the demo and check it: one PASS/FAIL table, exit 0 only if all pass
```

Set `SOCRIX_PSEUDONYM_KEY` before ingesting any non-demonstration submission.
</details>

## Repository map

```
socrix/            engine: intake, schema, indicators, scoring, prioritisation, audit, API, CLI
socrix/web/        offline dashboard (plain JavaScript, bundled fonts)
socrix/adapters/   Microsoft GUIDE dataset adapter
data/reference/    MITRE ATT&CK Enterprise v20.1 reference, derived from the official STIX bundle
scripts/           reference build, seed sweep, detection limits, independent check, UI audit, site check, privacy guard
tests/             automated tests
docs/              architecture, validation, problem-statement mapping, privacy, screenshot
.githooks/         pre-commit, commit-msg and pre-push hooks
```

## Privacy checks

The hooks in `.githooks/` run `scripts/privacy_guard.py` before every commit and push. Enable them once per clone:

```bash
git config core.hooksPath .githooks
```

## Team

Team AIRIX, Bennett University. Team lead: [Kabir Sinha](https://github.com/kabir-sinha).

Also by Team AIRIX: [AIRIX](https://github.com/kabir-sinha/airix), an airfare price index (SIH26056).

## Security

Report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## Licence

Code and documentation: [Apache License 2.0](LICENSE). MITRE ATT&CK reference data, bundled fonts and the Microsoft GUIDE adapter: terms in [NOTICE](NOTICE).

Not affiliated with or endorsed by NTRO, NCIIPC or MITRE.
