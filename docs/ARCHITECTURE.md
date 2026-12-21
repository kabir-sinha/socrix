# SOCRIX: Architecture (2 pages)

## 1. Problem → design constraints (SIH26157)
A supervisor needs to know whether each CSE's SOC is actually working, not just whether it exists. It has to do this from submitted records, with no live access, no SIEM, no real-time collection, and no external AI. Every conclusion must be explainable and traceable, and must hold up against expert manual review.

This gives SOCRIX five rules:
1. **Evidence first.** Every number links to its rows.
2. **Missing is not zero.** Too little data means "insufficient evidence"; a table that was not submitted means "evidence not supplied".
3. **Each weakness is counted once.** Missing records are negative space (NS-03); they are not also execution failures.
4. **Compare like with like.** Peers share sector and size, with leave-one-out.
5. **Fully offline and deterministic.**

## 2. Components

| Block | Module | What it guarantees |
|---|---|---|
| B1 Intake | `intake.py`, `schema.py` | SHA-256 receipt per file; configurable vendor mappings: two formats plus a GUIDE adapter; validation with a reason per rejected row; nothing silently dropped (submitted = loaded + rejected, tested); entity-scoped IDs; duplicates and orphans → reject log; HMAC-SHA256 pseudonyms (stable within a CSE, unlinkable across CSEs); notes redacted |
| B2 Evidence store | DuckDB (`data/socrix.duckdb`) | Built in a temporary file, checked (submitted = loaded + rejected), then swapped in; lineage columns on every row (`submission_id`, `source_file`, `source_row`); UTC everywhere |
| B3 Indicators | `indicators.py`, `catalogue.yaml` | 12 indicators, each with direction, unit, minimum n, track (peer / peer+policy) and brief reference |
| B4 Reference | `attack.py`, `data/reference/` | ATT&CK Enterprise v20.1 (bundle SHA-256 `539a843a…b910b5`, pinned in `scripts/build_attack_ref.py`): 15 tactics (incl. TA0005 Stealth, TA0112 Defense Impairment); technique → tactics; sub-technique falls back to base |
| B5 Scoring | `scoring.py`, `stats.py` | See §3 |
| B6 Uncertainty | `scoring.rank_stability` | Dirichlet(1) weights × p ∈ {1,2,3,6} → rank range, P(rank 1), P(top 3); review group: P(top 3) ≥ 30%, shown before the exact rank |
| B7 Explanations | `prioritise.explain` | Fixed templates: count, conservative rate, peer median, modified z, baseline, policy rule |
| B8 Prioritisation | `prioritise.py` | Review pack (80% targeted by concern, 20% random control) + checklist; weakest-handled detectors |
| B9 Audit | `audit.py` | Hash-chained JSONL, locked and synced (ingest, score runs, exports); optional HMAC key; chain head and a digest of every receipt bound into each run; data stamp (as-of date; SHA-256 of inputs, settings, catalogue and reference) |
| B10 Delivery | `api.py`, `web/`, `cli.py` | Read-only API (loopback host names, CSP, fixed error codes); D0–D7 dashboard with no CDN; single-file report; static site; Parquet evidence snapshot |
| Validation | `benchmark.py`, `simsoc.py`, `golden.py` | Blind grading against planted ground truth; multi-seed sweep; `socrix verify` (golden numbers, independent check, audit chain) |

## 3. Scoring method
- **Rates:** Wilson 95% lower bound, so small samples can't look extreme.
- **Peer comparison:** oriented modified z, M = 0.6745·(x − median)/MAD (Iglewicz and Hoaglin; NIST/SEMATECH), against same-sector, same-size peers, leave-one-out; a peer counts only if its own sample meets the indicator's minimum n. The fallback is all sectors, then the entity's own history; with neither, and no policy rule that fires, the status is "no comparable peers" and there is no concern. MAD is floored at max(catalogue floor, binomial standard error at the peer median for this n), so a gap smaller than sampling noise is never an outlier.
- **Concern:** 100·clip(M, 0, 7)/7, so M = 3.5 (the NIST outlier line) maps to 50.
- **Policy track:** concern = max(peer, policy).
  - **NS-01 (silent critical assets):** the empirical share of silent critical assets among same-sector peers across periods, each peer-period's silent count capped at 2, with a Jeffreys prior. The binomial tail P(≥ k silent of n) must be < 1%. Empirical rather than Poisson, because alert counts are over-dispersed.
  - **NS-02:** 50 + 25·(k − 1) per expected tactic absent.
  - **EG-03:** 50 if the conservative non-escalation rate is > 10%.
  - **NS-08:** 60 if the conservative reject rate is > 5%; at least 50 ("required evidence not supplied") if cases, workflow, escalations or every case note is missing; 100 if an expected entity-period has no usable alert row.
- **Aggregation:** power mean with p = 3 over indicators into areas, and over areas into the Supervisory Attention Index (SAI, 0–100; higher = more attention), a prioritisation measure. This limits compensability (OECD/JRC composite-indicator guidance), so one serious weakness is not averaged away.
- **Roster:** from its first profile on, every entity appears in every period. With no usable alert row, the status is "no usable submission": one completeness finding (NS-08), no index, no rank, and a place in the "Missing submissions" list at the top of the queue.
- **Findings and coverage:** a finding is concern ≥ 50. Coverage is the number of the 8 capability areas with assessed evidence; Cyber Resilience is outside the current catalogue, so full coverage is 7/8.

## 4. Indicator catalogue

| ID | Area | Measures | Needs besides alerts |
|---|---|---|---|
| EG-01 | Investigation | High/critical closed with no investigative step* | cases, workflow |
| EG-02 | Investigation | Implausibly fast closure (log10 median minutes) | cases, workflow |
| EG-03 | Escalation | Critical TPs with no escalation record* | cases, workflow, escalations |
| EG-04 | Operational Discipline | Near-identical notes on different assets (TF-IDF cosine ≥ 0.9) | cases, notes |
| EG-05 | Incident Response | Recurring asset+technique (≥ 3) with no remediation or root cause* | cases, workflow |
| EG-07 | Investigation | FP/BP closures with no enrichment* | cases, workflow |
| NS-01 | Threat Detection | Silent critical assets | assets |
| NS-02 | Threat Detection | ATT&CK tactics seen by ≥ 70% of peers but absent | – |
| NS-03 | Investigation | Cases with no workflow records | cases, workflow |
| NS-05 | Security Operations | Alerts per critical asset (low = worse) | assets |
| NS-08 | Governance and Oversight | Rejected submission rows; missing required evidence | – |
| WL-01 | Security Operations | Busiest analyst's closures per active day | – |

Without a needed file (or without any case note, for EG-04) the status is "evidence not supplied"; a file with a header and no rows counts as supplied. Cases, workflow, escalations and notes are required, so a gap is also a completeness finding (NS-08), separate from behaviour; assets are optional.

\* Judged only on cases that have workflow records. Cases with no records at all are NS-03.

## 5. Security and operating environment
- Loopback bind by default; read-only API; no outbound calls; no CDN; no AI model.
- The pseudonym key comes from `SOCRIX_PSEUDONYM_KEY`, supplied from outside the repository; the built-in key serves only synthetic data.
- Everything runs on a single laptop: {{ALERTS_16}} alerts and {{WORKFLOW_16}} workflow rows score in {{T16}} s; 3× that volume (48 CSEs) in {{T48}} s, peak memory {{MEM48}} GB (docs/VALIDATION.md §5.4).

## 6. References
Wilson (1927), J. Am. Stat. Assoc. 22:209; Iglewicz and Hoaglin (1993), *How to Detect and Handle Outliers*, ASQC; NIST/SEMATECH e-Handbook of Statistical Methods, "Detection of Outliers"; OECD/JRC (2008), *Handbook on Constructing Composite Indicators*; MITRE ATT&CK Enterprise v20.1.
