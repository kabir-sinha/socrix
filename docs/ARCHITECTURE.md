# SOCRIX: Architecture (2 pages)

## 1. Problem → design constraints (SIH26157)
A supervisor needs to know whether each CSE's SOC works, from submitted records only: no live access, SIEM or external AI. Every conclusion must be explainable, traceable and hold up against expert review. Five rules follow:
1. **Evidence first.** Every number links to its rows.
2. **Missing is not zero.** Too little data: "insufficient evidence". A table not submitted: "evidence not supplied".
3. **Each weakness is counted once.** Missing records are negative space (NS-03) only.
4. **Compare like with like.** Peers share sector and size, with leave-one-out.
5. **Fully offline and deterministic.**

## 2. Components

| Block | Module | What it guarantees |
|---|---|---|
| B1 Intake | `intake.py`, `schema.py` | SHA-256 receipt per file; configurable vendor mappings: two formats plus a GUIDE adapter; reject log with a reason per row; entity-scoped IDs; HMAC-SHA256 pseudonyms, unlinkable across CSEs; notes redacted |
| B2 Evidence store | DuckDB | Built aside, checked (submitted = loaded + rejected), then swapped in; lineage on every row; UTC |
| B3 Indicators | `indicators.py`, `catalogue.yaml` | 12 indicators: direction, unit, minimum n, track, brief reference |
| B4 Reference | `attack.py`, `data/reference/` | ATT&CK Enterprise v20.1, 15 tactics, source hash pinned; a sub-technique falls back to its base |
| B5 Scoring | `scoring.py`, `stats.py` | See §3 |
| B6 Uncertainty | `scoring.rank_stability` | Dirichlet(1) weights × p ∈ {1,2,3,6} → rank range, P(top 3); review group: P(top 3) ≥ 30% |
| B7 Explanations | `prioritise.explain` | Fixed templates: count, rate, peer median, modified z, policy rule |
| B8 Prioritisation | `prioritise.py` | Review pack: 80% targeted, 20% random control; checklist |
| B9 Audit | `audit.py` | Hash-chained log, optional HMAC key; data stamp (as-of date; SHA-256 of inputs, settings, catalogue and reference) |
| B10 Delivery | `api.py`, `web/`, `cli.py` | Read-only loopback API; dashboard with drill-down D0 to D7; single-file report; static site; Parquet snapshot |
| Validation | `benchmark.py`, `golden.py` | Blind grading against planted ground truth; `socrix verify` |

## 3. Scoring method
- **Rates:** Wilson 95% lower bound, so small samples cannot look extreme.
- **Peer comparison:** modified z, M = 0.6745·(x − median)/MAD (Iglewicz and Hoaglin; NIST/SEMATECH), positive = worse, against same-sector, same-size peers, leave-one-out. A peer needs the indicator's minimum n; there must be 5, else all sectors are used, then the entity's own history. With none of these, and no policy rule that fires, the status is "no comparable peers", without a concern. MAD is floored at max(catalogue floor, binomial standard error at the peer median), so sampling noise is never an outlier.
- **Concern:** 100·clip(M, 0, 7)/7, so M = 3.5 (the NIST outlier line) maps to 50.
- **Policy track:** concern = max(peer, policy).
  - **NS-01 (silent critical assets):** 60 + 10·(k − 1) if the binomial tail P(≥ k silent of n) is < 1% at the same-sector peer rate (all periods, silent count capped at 2 per peer-period, Jeffreys prior). Not Poisson: alert counts are over-dispersed.
  - **NS-02:** 50 + 25·(k − 1) for k expected tactics absent (of at least 3).
  - **EG-03:** 50 if the conservative non-escalation rate is > 10%.
  - **NS-08:** 60 if the conservative reject rate is > 5%; at least 50 ("required evidence not supplied") for a gap named in §4; 100 without a usable alert row.
- **Aggregation:** power mean (p = 3) of indicators into areas, and of areas into the Supervisory Attention Index (SAI, 0 to 100; higher = more attention), a prioritisation measure. One serious weakness is not averaged away (OECD/JRC guidance).
- **Roster:** every entity appears in every period from its first profile on. Without a usable alert row: "no usable submission", an NS-08 finding, no index or rank, listed under "Missing submissions".
- **Findings and coverage:** a finding is concern ≥ 50. Coverage counts assessed areas; Cyber Resilience is outside the current catalogue, so the most is 7/8.

## 4. Indicator catalogue

| ID | Area | Measures | Also needs |
|---|---|---|---|
| EG-01 | Investigation | High/critical closed, no investigative step* | cases, workflow |
| EG-02 | Investigation | Implausibly fast closure (log10 median minutes) | cases, workflow |
| EG-03 | Escalation | Critical TPs with no escalation record* | cases, workflow, escalations |
| EG-04 | Operational Discipline | Near-identical notes across assets (TF-IDF ≥ 0.9) | cases, notes |
| EG-05 | Incident Response | Same asset and technique ≥ 3 times, never remedied* | cases, workflow |
| EG-07 | Investigation | FP/BP closures with no enrichment* | cases, workflow |
| NS-01 | Threat Detection | Silent critical assets | assets |
| NS-02 | Threat Detection | Tactics absent here, seen by ≥ 70% of peers | none |
| NS-03 | Investigation | Cases with no workflow records | cases, workflow |
| NS-05 | Security Operations | Alerts per critical asset (low = worse) | assets |
| NS-08 | Governance and Oversight | Rejected rows; missing required evidence | none |
| WL-01 | Security Operations | Busiest analyst's closures per active day | none |

All need alerts. Without a needed file, or any case note for EG-04, the status is "evidence not supplied"; a header-only file counts as supplied. Cases, workflow, escalations and notes are required, so a gap is also an NS-08 finding; assets are optional.

\* Judged only on cases that have workflow records; cases with none are NS-03. EG-05: no containment, remediation or root cause on any of the repeats. EG-04: cosine similarity of TF-IDF vectors.

## 5. Security and operating environment
- Loopback only by default; no outbound calls, CDN or AI model. The pseudonym key comes from `SOCRIX_PSEUDONYM_KEY`; the built-in key serves only synthetic data.
- One computer is enough: 41,153 alerts and 165,574 workflow rows score in 2.3 s; 3× that volume (48 CSEs) in 8.6 s, peak memory 1.02 GB (docs/VALIDATION.md §5.4).

## 6. References
Wilson (1927), J. Am. Stat. Assoc. 22:209; Iglewicz and Hoaglin (1993), *How to Detect and Handle Outliers*; NIST/SEMATECH e-Handbook, "Detection of Outliers"; OECD/JRC (2008), *Handbook on Constructing Composite Indicators*; MITRE ATT&CK v20.1.
