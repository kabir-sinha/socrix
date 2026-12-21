# SOCRIX - Supervisory analytics for SOC assurance

Live demonstration: https://kabir-sinha.github.io/socrix/

Peer-benchmarked, ATT&CK-mapped analytics that show supervisors where security operations centres (SOCs) in critical sectors need attention, with the evidence behind every finding. Built for Smart India Hackathon 2026 (SIH26157, problem statement from NTRO/NCIIPC).

[![CI](https://github.com/kabir-sinha/socrix/actions/workflows/ci.yml/badge.svg)](https://github.com/kabir-sinha/socrix/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)
![Python 3.12 | 3.15](https://img.shields.io/badge/Python-3.12%20%7C%203.15-3776AB)
![MITRE ATT&CK v20.1](https://img.shields.io/badge/MITRE%20ATT%26CK-v20.1-555)

![SOCRIX overview: this period at a glance, review queue and capability-area concern](docs/screenshots/socrix_overview.webp)

*Overview dashboard.*

## Key results

Demonstration dataset (SimSOC, synthetic, not data from any real organisation): 16 entities in two sectors and two vendor formats, three monthly periods, 12 planted weaknesses, 5 clean entities.

| Measure | Value | Source |
|---|---|---|
| Planted weaknesses, default seed | 34 of 34 detected, 9 related co-findings, none on the 5 clean entities | `docs/VALIDATION.md` §2 |
| Recall, 10 further seeds | 336 of 340 (98.8%), 0 false positives | `docs/VALIDATION.md` §2 |
| Recall, 20 unseen seeds with settings frozen | 672 of 680 (98.8%), 0 false positives | `docs/VALIDATION.md` §2 |
| Independent re-implementation | 576 of 576 indicator values identical | `scripts/independent/compare.py` |
| Scale | 41,153 alerts and 165,574 workflow rows scored in 2.3 s; 127,452 alerts (48 entities) in 8.6 s, peak memory 1.02 GB | `docs/VALIDATION.md` §5.4 |
| Indicators | 12, across 7 of the brief's 8 capability areas | `socrix/catalogue.yaml` |
| Accessibility | 0 axe violations on 22 views, light and dark, 1440 px and 390 px wide | `docs/VALIDATION.md` §5 |
| Automated tests | 414 on Python 3.12 and 3.15 | `.github/workflows/ci.yml` |

## What it does

- **Ingests** periodic SOC submissions through configurable vendor mappings (two formats plus a Microsoft GUIDE adapter), with a SHA-256 receipt, validation and a reject log for every file.
- **Measures** 12 indicators of execution gaps (process not followed), negative space (what a SOC never shows: silent critical assets, missing ATT&CK tactics, cases with no workflow) and workload.
- **Compares** each entity only with comparable peers, using robust statistics that small samples cannot distort.
- **Prioritises** with the Supervisory Attention Index (0 to 100, higher means more attention) and a review group that reflects ranking uncertainty.
- **Explains** every finding in one sentence, down to the alerts, cases and rows behind it.
- **Treats missing evidence as missing**: a table that was not submitted is never scored as behaviour; it is marked and raised as a completeness finding.
- **Selects** audit cases in review packs: targeted cases plus a random control sample.
- **Records** every ingest, score run and export in a hash-chained audit log, and exports an offline report and an evidence snapshot with a SHA-256 manifest.

## How it works

```mermaid
flowchart LR
  A[Submissions<br/>CSV or JSON] --> B[Intake<br/>receipts, validation, reject log, pseudonyms]
  B --> C[DuckDB evidence store<br/>lineage on every row]
  C --> D[12 indicators]
  D --> E[Peer and policy scoring<br/>Wilson bound, modified z, power mean]
  E --> F[Findings, review group, review packs]
  F --> G[Dashboard, API, offline report, evidence export]
  B & E & G --> H[(Hash-chained audit log)]
```

The method, with formulas and file references, is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); validation in [docs/VALIDATION.md](docs/VALIDATION.md); the problem-statement mapping in [docs/PS_MAPPING.md](docs/PS_MAPPING.md).

## Design decisions

| Decision | Reason |
|---|---|
| Rules and statistics decide every finding | Each finding is explainable to an auditor and reproducible offline, with no external AI service. |
| Wilson 95% lower bound for every rate | A SOC with 3 cases cannot look worse than one with 3,000 from sample size alone. |
| Modified z-score against same-sector, same-size peers (leave-one-out, MAD floor) | The NIST outlier line (3.5) is robust to the peer group's own outliers; the floor keeps sampling noise below the finding line. |
| Power mean (p = 3) to combine indicators | One serious weakness is not averaged away by good scores elsewhere (OECD/JRC composite-indicator guidance). |
| Review group before exact rank | Positions close together are reported as a group, from 2,000 random weightings. |
| Missing evidence is never zero | Too little data shows as insufficient evidence; an omitted table as evidence not supplied, with a completeness finding. |
| Hash-chained audit log and keyed pseudonyms | Tampering is detectable with `socrix verify`; analyst identities are stable within an entity and unlinkable across entities. |
| Blind validation and an independent re-implementation | Detection code never reads the answer key; a second implementation written from the specification alone matches every value. |

## Quick start

<details>
<summary>Python 3.12 or later</summary>

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
socrix demo                          # generate the demonstration data, ingest, score, benchmark
socrix serve                         # dashboard at http://127.0.0.1:8157
socrix verify                        # rerun and check every headline figure (PASS/FAIL)
socrix export                        # offline single-file report
socrix export --evidence evidence/   # evidence snapshot with a SHA-256 manifest
pytest -q
```

Set `SOCRIX_PSEUDONYM_KEY` before ingesting any non-demonstration submission.
</details>

## Repository map

```
socrix/            engine: intake, schema, indicators, scoring, prioritisation, audit, API, CLI
socrix/web/        offline dashboard (plain JavaScript, no external requests)
socrix/adapters/   Microsoft GUIDE dataset adapter
data/reference/    MITRE ATT&CK Enterprise v20.1 reference and SOURCE.md
scripts/           reference build, seed sweep, independent check, UI audit, site check, privacy guard
tests/             automated tests, including the golden-numbers test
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

Code and documentation: [Apache License 2.0](LICENSE). MITRE ATT&CK reference data and the Microsoft GUIDE adapter: terms in [NOTICE](NOTICE).

Not affiliated with or endorsed by NTRO, NCIIPC or MITRE.
