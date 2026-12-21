# Problem statement mapping

SIH26157, "Supervisory Analytics Tool for SOC Assessment (SAT-SA)" (problem statement from NTRO/NCIIPC).
This page follows the structure of the problem statement and says, in its own words, where SOCRIX meets each part.
References use the statement's own labels: EG = execution-gap examples (§3A), NS = negative-space examples (§3B),
UC = illustrative use cases, FR = functional requirements.

## Capability areas

The statement names 8 capability areas. SOCRIX assesses 7; cyber resilience is outside the current catalogue, and the
dashboard says so instead of showing a score.

| Capability area | Indicators |
|---|---|
| Threat Detection | NS-01, NS-02 |
| Investigation | EG-01, EG-02, EG-07, NS-03 |
| Escalation | EG-03 |
| Incident Response | EG-05 |
| Security Operations | NS-05, WL-01 |
| Governance and Oversight | NS-08 |
| Operational Discipline | EG-04 |
| Cyber Resilience | outside the current catalogue |

## Functional requirements

The statement lists 17 functional requirements in four groups.

| Group | What the group asks for, in short | How SOCRIX meets it | Where |
|---|---|---|---|
| Ingestion (FR1-FR3) | Accept periodic SOC record submissions from many entities, in their own formats, and check them | Each file gets a SHA-256 receipt; configurable vendor mappings, two formats plus a GUIDE adapter, lead to one schema (FR2); every row is validated and failures go to a reject log with a reason; analysts are pseudonymised and notes redacted | `socrix/intake.py`, `socrix/schema.py`, `socrix/adapters/guide.py` |
| Analytics (FR4-FR10) | Measure how well each SOC executes, find what is missing, compare SOCs fairly and rank what to look at | 12 indicators of execution gaps, negative space and workload; Wilson lower bounds, modified z against comparable peers and policy rules; power-mean Supervisory Attention Index with rank ranges; controls view of the weakest-handled detectors (FR10) | `socrix/indicators.py`, `socrix/scoring.py`, `socrix/stats.py`, `socrix/prioritise.py`, `socrix/catalogue.yaml` |
| Explainability (FR11-FR14) | Explain every result and trace it to its evidence | One plain sentence per finding from fixed templates; drill-down from the index to the alerts, cases and source rows; lineage to file and row; hash-chained audit log | `socrix/prioritise.py`, `socrix/api.py`, `socrix/audit.py` |
| Reporting (FR15-FR17) | Give supervisors views, reports and follow-up actions | Dashboard; review packs (targeted cases plus a random control sample); self-contained offline report; evidence snapshot with a SHA-256 manifest | `socrix/web/`, `socrix/cli.py` |

## Brief items to indicators

| Brief reference | SOCRIX indicator | Where |
|---|---|---|
| EG(i), UC(i) | EG-01 High/critical alerts closed with no investigation step | `socrix/indicators.py`, `socrix/catalogue.yaml` |
| EG(i) | EG-07 FP/BP closures with no enrichment step | same |
| EG(ii), UC(i) | EG-02 Implausibly fast closure of high/critical alerts | same |
| EG(iii), UC(iii) | EG-03 Critical true positives closed without escalation | same |
| EG(iv), UC(vii) | EG-04 Near-identical (template-driven) investigation notes | same |
| UC(ii) | EG-05 Repeat alerts on the same asset and technique without remediation | same |
| NS(i), UC(iv) | NS-01 Silent critical assets (zero alerts, unlikely by chance) | same |
| NS(ii), NS(vi), UC(vi) | NS-02 Expected ATT&CK tactics absent | same; `data/reference/attack_ref_v20_1.json` |
| NS(iii) | NS-03 Cases closed with no workflow records | same |
| NS(iv), UC(ix) | NS-05 Unexpectedly low activity (alerts per critical asset) | same |
| NS(vi) | NS-08 Submission data-quality gaps (rejected rows) | same; `socrix/intake.py` |
| UC(ix) | WL-01 Implausible analyst workload | same |

## Out of scope

The statement rules out six things. SOCRIX stays outside each by design.

| Out of scope | How SOCRIX stays outside it |
|---|---|
| Acting as a SOC | It never triages, investigates or responds to alerts; it reads closed records to assess how a SOC worked. |
| Real-time monitoring | It scores periodic submissions (one per entity per period), not live events. |
| Acting as a SIEM | It stores no raw logs and runs no detection rules; alerts arrive already raised by each SOC. |
| A centralised SOC | Each entity keeps its own SOC; SOCRIX compares their records and sends nobody an alert. |
| Continuous log or telemetry collection | It has no endpoint software, collectors or connectors; data arrives only as submitted files. |
| A national monitoring platform | It is an assessment tool for supervisors, run locally on submitted records; it watches no network. |

## Data assumed

| Data the statement assumes | SOCRIX table | Required |
|---|---|---|
| Alert metadata | `alerts` (ID, times, severity, ATT&CK technique, detector, asset, analyst) | yes |
| Case records | `cases` (case, linked alert, note, root cause) | yes |
| Investigation workflow | `workflow` (case steps and actor) | yes |
| Escalations | `escalations` (case, time, tier) | yes |
| Dispositions and closures | `alerts.disposition`, `alerts.closed_ts` | no (blank for open alerts) |
| Asset inventory, where available | `assets` (asset, criticality, environment, type) | no |

An indicator whose table was not submitted reports "evidence not supplied", never zero. A missing required table, or no case
note at all, is also a completeness finding (NS-08); a missing asset list is not
(`socrix/schema.py`).

## Operating environment

| Condition in the statement | SOCRIX |
|---|---|
| Air-gapped | Once installed it runs with no network; the ATT&CK reference data ships in the repository. |
| No internet | The dashboard and report load nothing from other sites; the report's content security policy blocks every request. |
| No cloud or SaaS | Runs on one computer; the API answers only on 127.0.0.1, localhost or [::1]. |
| No externally hosted AI | Findings come from rules and statistics; explanations from fixed templates. |
| Local processing | DuckDB evidence store and results stay in the working folder (`SOCRIX_HOME`). |

## Deliverables

| Deliverable | Where |
|---|---|
| Architecture | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Functional design | This page; [README](../README.md) "What it does"; API levels D0 to D7 in `socrix/api.py` |
| Analytics methodology | [ARCHITECTURE.md](ARCHITECTURE.md) method section; `socrix/catalogue.yaml` |
| Data requirements | "Data assumed" above; `socrix/schema.py` |
| Working system | The `socrix` package; the live demonstration on GitHub Pages; `socrix demo` |
| Infrastructure | On one computer, offline; [ARCHITECTURE.md](ARCHITECTURE.md) operating section; [VALIDATION.md](VALIDATION.md) timings |
| Validation methodology | [VALIDATION.md](VALIDATION.md); `socrix verify` |
| Operating requirements | [README](../README.md) quick start; [SECURITY.md](../SECURITY.md); [privacy.md](privacy.md) |
