# Validation & build verification log

## 1. What is validated
The brief asks for validation against expert manual review. On synthetic data, the "expert" is the planted ground truth, `data/ground_truth.json`, which SimSOC writes. Only `benchmark.py` reads it, after scoring. The detection modules never open it.

The grading unit is the finding, keyed as (entity, period, indicator):
- **Detected:** a planted weakness flagged by its expected indicator.
- **Related:** another indicator flagged on the same entity for the same behaviour. For example, alerts closed with no investigation also show as FP closures with no enrichment. These are counted separately: not a hit, and not a false positive.
- **Abstained:** the engine said "insufficient evidence" instead of guessing.
- **False positive:** any other finding, including every finding on the 5 clean entities.

## 2. Results

| Run | Recall | False positives | Clean-entity FPs |
|---|---|---|---|
| Default seed 26157 | 34/34 (100%) | 0 | 0 |
| Seeds 1-10 (`scripts/seed_sweep.py`) | 336/340 (98.8%) | 0 | 0 |
| Holdout seeds 2026001-2026020 | 672/680 (98.8%) | 0 | 0 |

Default seed: 34 of 34 planted weaknesses, 9 related co-findings, none on the 5 clean entities.

The 4 misses on seeds 1-10, each checked by hand:
- Seed 7, PWR-03 EG-03 (2026-06): 1 of 9 critical TPs not escalated. That is too weak to call.
- Seed 7, PWR-03 EG-03 (2026-08): n = 4, below the minimum n of 5, so the engine abstained correctly.
- Seed 10, PWR-03 EG-03 (2026-08): 2 of 7 not escalated, modified z 0.6.
- Seed 1, PWR-06 EG-05 (2026-06): modified z 2.99, just under the 3.5 line, because the peer spread was wide.

**Holdout (2026-12-21).** Seeds 1-10 were used while the engine was built. These 20 seeds were not: they ran once, on commit 30c38f1, and nothing was changed afterwards. The settings, catalogue and ATT&CK file had the same SHA-256 before and after (settings `aab2e6c6ec8a…`, catalogue 2026.12 `dee1263d6da2…`, ATT&CK `30e0a9f03b29…`). 12 of the 20 seeds had no miss. The 8 misses:

| Seed | Entity, period | Indicator | What the engine saw |
|---|---|---|---|
| 2026002 | PWR-03, 2026-08 | EG-03 | 1 of 5 critical TPs not escalated |
| 2026004 | PWR-03, 2026-06 | EG-03 | 1 of 5 critical TPs not escalated |
| 2026009 | PWR-03, 2026-07 | EG-03 | 4 of 4, below the minimum n of 5: abstained |
| 2026015 | PWR-03, 2026-06 | EG-03 | 4 of 4, below the minimum n of 5: abstained |
| 2026018 | PWR-03, 2026-06 | EG-03 | 4 of 4, below the minimum n of 5: abstained |
| 2026008 | PWR-06, 2026-06 | EG-05 | 28 of 41 pairs, concern 46.7 (near threshold) |
| 2026011 | PWR-06, 2026-06 | EG-05 | 27 of 40 pairs, concern 38.0 (near threshold) |
| 2026016 | BFS-06, 2026-08 | NS-05 | 3.1 alerts per critical asset, concern 48.2 (near threshold) |

The holdout uses the same generator, so it tests new random draws, not new kinds of weakness.

Small samples lead to abstention or a near-threshold value, by design. All results here describe the synthetic SimSOC datasets.

## 3. Issues found and fixed during the build
Each fix is locked in by a regression test in `tests/`.

| # | Symptom | Root cause | Fix | Test |
|---|---|---|---|---|
| 1 | `AttributeError` in validation | pandas `itertuples` renames columns that start with `_` | Column renamed to `reject_reason` | `test_validate_rejects_with_reason_not_silently` |
| 2 | Cases pointing at rejected alerts | No referential integrity | Orphans → reject log, then deleted | `test_referential_integrity_and_counts` |
| 3 | DuckDB `ZoneInfoNotFoundError` for a host time zone given by a legacy alias name | Host timezone leaked into DuckDB | `SET TimeZone='UTC'` on every connection; tests run with `TZ=Canada/Newfoundland` | `test_timestamps_survive_non_utc_host` |
| 4 | "Truth value of a Series is ambiguous" | `evidence or []` on a Series | Explicit `None` check | covered by the engine tests |
| 5 | Wrong case linkage | IDs guessed by string replace | Merge on `cases.alert_id` | `test_case_flags_only_findings` |
| 6 | PWR-08 flagged 4× for one weakness | Cases with no workflow counted as EG-01, EG-07 and EG-03 too | Execution-gap indicators judge only cases with workflow; NS-03 owns missing records | `test_regression_no_double_count_of_missing_workflow` |
| 7 | Clean PWR-04 flagged EG-05 (concern 82) | k = 8, n = 17 noise against a tight MAD | MAD floored at the binomial standard error for rate indicators | `test_regression_pwr04_eg05_small_n_not_flagged` |
| 8 | NS-01 false positives on single silent assets, then on k = 2 in the seed sweep | Per-asset Poisson test (a) ignored multiple assets and (b) under-estimated silence, because alert counts are over-dispersed | Binomial tail over n assets with an empirical, winsorised, Jeffreys-prior peer rate (a trimmed-peer variant was tried first and still produced 4 false positives) | `test_regression_single_silent_asset_not_flagged` + sweep |
| 9 | API evidence endpoint returned 500 | DuckDB 1.x needed `pytz` for timezone-aware timestamps | `pytz` added; removed again once DuckDB used `zoneinfo` (engine tested with `pytz` blocked) | `test_evidence_alert_rows_serialise_timestamps`, `test_engine_runs_without_pytz` |
| 10 | NS-01 evidence empty in the UI | Asset IDs were routed to the alert join | Routing by the catalogue `sample_cases` flag | `test_non_alert_evidence_not_empty` |
| 11 | Chart median (3.2%) disagreed with the text (3.0%) | Browser recomputed the median over all entities | Chart uses the engine's baseline median | visual check |
| 12 | Case page listed below-threshold indicators as "flagged" | Joined evidence without the score | Only findings are shown as flags; the others appear as "also counted in" | `test_case_flags_only_findings` |
| 13 | Method page lost the catalogue version | `/api/meta` overwrote the key | Separate `catalogue_version` and `indicators` keys | `test_meta_keeps_catalogue_version` |
| 14 | A finding (NS-05) had no evidence rows | Indicator emitted none | Evidence is every critical asset with its alert count, quietest first | `test_every_finding_has_explanation_and_evidence` |
| 15 | Area value shown as 8e-16 | Floating-point noise in the power mean | Rounded to 9 decimals | `test_power_mean_limits_dilution_and_skips_nan` |
| 16 | NS-08 row list out of order ("row 103" before "row 11") | Text sort | Evidence stored with an explicit sequence | `test_numeric_row_order` |
| 17 | A clean submission (0 rejects) crashed ingest | Empty DataFrame had no columns | Explicit schemas for receipts, rejects and profiles | `test_guide_like_submission_end_to_end` |
| 18 | No workflow data crashed the engine; EG-05 then judged "no remediation" from nothing | `.apply` on an empty Series returned a DataFrame; EG-05 scope | `.map` with bool masks; EG-05 only over alerts with workflow | same |
| 19 | Peer baselines included peers whose own sample was below min_n | Peer filter checked only for a non-null value | Peers must meet the indicator's min_n (found by the independent re-implementation) | independent diff, §5.1 |
| 20 | White text on "finding" heat cells was 2.53:1; dark-mode steps indistinguishable; the scale went grey→yellow→red | Hand-picked colours | Single-hue OKLCH scale, lightness-monotone, validated; per-step text colour ≥ 5.2:1 in both themes | `scripts/ui_audit.py` (axe) |
| 21 | Concern chips invisible (white on grey, 1.13:1) after 21 | `.chip` rule overrode the scale classes | Higher-specificity `.chip.hN` rules | axe |
| 22 | Mobile overview scrolled sideways (758px on a 390px screen) after 21 | Absolutely positioned screen-reader labels escaped the scroll box | `.scroll { position: relative }`; entity column pinned | ui_audit overflow check |
| 23 | Charts had no text alternative | SVG `role=img` without a label | `aria-label` with the actual values | axe `svg-img-alt` |
| 24 | Clickable table rows unreachable by keyboard | `<tr onclick>` only | `tabindex`, `role=link`, Enter/Space, focus ring | ui_audit keyboard check |
| 25 | Red/green/amber chip text 3.7-4.47:1 | Tints too dark | Darker status colours, lighter tints | axe |
| 26 | `offset=-5` returned 500 | No bound on the query parameter | `ge=0`, `ge=1` / `le=500` | `test_hostile_inputs_are_rejected` |
| 27 | Unknown entity, indicator or period on the evidence endpoint returned an empty 200 | No validation | 404s | same |
| 28 | Scoring cost grew with entities² (3× data took 4.3× longer) | Tables re-filtered per entity; a 127k-element set rebuilt 144×; per-row peer lookups over the whole table | Tables split once; set built once; EG-05 vectorised; peer and history lookups indexed. Output identical to the independent calculation | §5.4 |
| 29 | `test_web_assets_make_no_external_requests` crashed with `IsADirectoryError` once `web/` had a sub-folder | The test read every entry of `web/` as text, non-recursively | Walks `web/` recursively and checks every `.html/.css/.js` file; binary fonts and licence texts skipped | same test |
| 30 | Two cases for one alert crashed scoring | Root causes mapped on a non-unique index | Intake keeps one case per alert, the rest go to the reject log | `test_extra_case_for_an_alert_is_rejected_and_scoring_runs` |
| 31 | A table with no file in any submission crashed the integrity check | The empty table had no lineage columns | Empty tables get their lineage columns | `test_colliding_ids_from_two_entities_stay_separate` |
| 32 | EG-04 crashed when no note contained a word | TF-IDF had an empty vocabulary | EG-04 runs only when some note has a word | `test_extra_case_for_an_alert_is_rejected_and_scoring_runs` |
| 33 | Same alert ID from two CSEs merged their cases | IDs were global | IDs scoped by entity at intake; any remaining clash rejected | `test_colliding_ids_from_two_entities_stay_separate` |
| 34 | An indicator with nothing to compare against scored concern 0; a store with one entity crashed | Missing baseline read as 0; empty peer frame | Status "no comparable peers", no concern, unless a policy rule fires | `test_no_peers_gives_no_concern`, `test_a_single_entity_can_be_scored` |
| 35 | A submission without `escalations.csv` or `workflow.csv` was judged as non-escalation or missing workflow | Absent file and absent record looked the same | Status "evidence not supplied"; such rows never enter a peer baseline; missing required evidence is a completeness finding (NS-08) | `test_missing_evidence_is_never_scored_as_behaviour`, `test_required_evidence_gap_is_a_completeness_finding` |
| 36 | An entity without one usable alert row disappeared from the results | Entities were listed from loaded alerts | Roster built from profiles; completeness finding (NS-08) and "Missing submissions" list | `test_entity_without_usable_alerts_stays_on_the_roster` |
| 37 | An interrupted ingest left no evidence store | The old store was deleted first | Store built and checked in a temporary file, then swapped in | `test_interrupted_ingest_keeps_the_previous_store`, `test_killed_ingest_keeps_the_previous_store` |
| 38 | A changed `profile.json` left no trace in the data stamp | Only the five data files had receipts | Receipt for the profile; stamp also covers settings, catalogue and reference | `test_a_profile_change_changes_the_stamp` |
| 39 | On a 390px screen the Method formulas scrolled sideways but could not be reached by keyboard | Scrolling box without a focusable element | Formulas wrap | `scripts/ui_audit.py` (axe at 390px) |
| 40 | One concern value read 89 on the entity page and 90 in its review pack | The pack rounded a value already rounded to one decimal | The page rounds the score itself | `test_review_pack_is_grouped_by_indicator` |

## 5. Verification

### 5.1 Independent recalculation
Every indicator and score was re-implemented from the written specification alone, without access to the engine code, reading the same evidence snapshot.
- 576 indicator rows (16 entities × 3 periods × 12 indicators), compared on k, n, value, peer median, modified z, peer concern, policy concern, concern and status: **0 mismatches**.
- SAI, findings and coverage for every entity: identical.
- This comparison surfaced issue 19. It was re-run after every later change, including the performance rewrite, still with 0 mismatches.

### 5.2 Detection limits (dose-response)
Every planted weakness was scaled to a fraction of its default strength (`SOCRIX_DOSE`), over 3 seeds per dose. A dose of 1.0 reproduces the demo data byte for byte (SHA-256 identical). Re-run on 2026-12-21 with the same counts.

| Archetype | 0.15 | 0.25 | 0.50 | 0.75 |
|---|---|---|---|---|
| A1 no-investigation closures | 1/9 | 3/9 | 9/9 | 9/9 |
| A2 fast closures | 0/3 | 0/3 | 3/3 | 3/3 |
| A3 no escalation | 0/9 | 1/9 | 4/9 | 8/9 |
| A4 template notes | 9/9 | 9/9 | 9/9 | 9/9 |
| A5 unremediated repeats | 1/9 | 1/9 | 2/9 | 8/9 |
| A6 no enrichment | 9/9 | 9/9 | 9/9 | 9/9 |
| A7 silent critical assets | 0/9 | 0/9 | 1/9 | 1/9 |
| A8 missing tactics | 9/9 | 9/9 | 9/9 | 9/9 |
| A9 no workflow | 9/9 | 9/9 | 9/9 | 9/9 |
| A10 low activity | 0/9 | 0/9 | 0/9 | 7/9 |
| A11 data quality | 0/9 | 0/9 | 9/9 | 9/9 |
| A12 workload | 0/9 | 4/9 | 9/9 | 9/9 |
| **False positives (all runs)** | **0** | **0** | **0** | **0** |

**Effective intensity.** The dose is a multiplier, so what it plants differs by archetype. Amounts come on top of the normal background (for example, about 3% of high/critical alerts are closed without investigation everywhere).

| Archetype | Planted amount | 0.15 | 0.25 | 0.50 | 0.75 | 1.00 |
|---|---|---|---|---|---|---|
| A1 | % of high/critical alerts | 6 | 10 | 20 | 30 | 40 |
| A2 | % of high/critical alerts | 15 | 25 | 50 | 75 | 100 |
| A3 | % of critical true positives | 9 | 15 | 30 | 45 | 60 |
| A4 | % of case notes | 7.5 | 12.5 | 25 | 37.5 | 50 |
| A5 | extra recurring pairs | 4 | 6 | 12 | 19 | 25 |
| A6 | % of FP/BP closures | 8.25 | 13.75 | 27.5 | 41.25 | 55 |
| A7 | silent assets of 40 | 1 | 1 | 2 | 2 | 3 |
| A8 | tactics removed | 2 | 2 | 2 | 2 | 2 |
| A9 | % of cases | 4.5 | 7.5 | 15 | 22.5 | 30 |
| A10 | % fewer alerts | 8.25 | 13.75 | 27.5 | 41.25 | 55 |
| A11 | % of alert rows | 1.5 | 2.5 | 5 | 7.5 | 10 |
| A12 | % of alerts to one analyst | 6.75 | 11.25 | 22.5 | 33.75 | 45 |

- **A8 does not scale:** both tactics are removed at every dose, so its 9/9 is the full-strength result repeated, not evidence of sensitivity to a partial gap.
- **A7 is rounded to whole assets:** 0.15 and 0.25 plant the same single silent asset, 0.50 and 0.75 the same two; the default plants three.
- **A5 is rounded to whole pairs.**

How to read the table:
- **A7:** fewer than 3 silent assets out of 40 is statistically plausible by chance, so it is not flagged; ≥ 3 is flagged.
- **A10:** an activity drop of less than about 30% sits inside normal peer variation.
- **A3:** with 10-16 critical true positives a month, partial non-escalation lacks the evidence to call.
- **A2:** EG-02 is median-based, so it detects systemic speed-ups; partial ones are caught by EG-01 when steps are skipped.
- **A11:** reject rates below the 5% tolerance are, by policy, not a finding.

Below-threshold signals (concern 35-49) are listed on each entity page under "Near the threshold".

**Finding-threshold sensitivity** (all periods): 45 findings at a threshold of 40, 43 at 50 (the default: 34 detected plus 9 related co-findings), 42 at 55 and 41 at 70. Clean entities: 1 at 40 or 45, 0 at 50 and above.

### 5.3 UI, colour, accessibility
The dashboard aims to meet WCAG 2.2 AA.
- **axe-core 4.14.1:** WCAG 2.2 A/AA and best-practice rules on 22 views, light and dark, at 1440px and 390px → **0 violations** (2026-12-22, `scripts/ui_audit.py`).
- **Keyboard only:** no mouse: skip link, all 9 navigation entries, table sorting, row to entity, finding to evidence to case, quick search, theme switch, and the drawer at 390px, each with a visible focus ring (2026-12-22, same script).
- **Navigation and information buttons:** a new page starts at the top with its heading focused, Back returns to the old position, and the information buttons open, pin and close as designed (same script).
- **No page errors or console errors;** no horizontal overflow and no text below 12px and no text cut off at an edge at 1440px or 390px.
- **Print:** `docs/ARCHITECTURE.md` prints on 2 A4 pages at 11 pt body text (9 pt tables, 15 mm margins; 2026-12-21).
- **Colour:** every text and background pair is at least 4.5:1 and every interface part at least 3:1, in both themes (`tests/test_design.py` computes them).
- **Meaning never rests on colour alone:** every concern cell shows its number, and the entity's own marker in a peer chart carries its name.

### 5.4 Security, robustness, scale
- **XSS:** HTML/JS payloads were placed in a case note, a detector name and an asset ID of a real submission. They were not executed on the live server or in the static report; they display as text (`python scripts/ui_audit.py --xss`).
- **Hostile inputs:** SQL-injection-shaped paths and parameters, path traversal and unbounded paging all return 404/422, and the tables stay intact. POST and DELETE return 405. The web assets make no external requests. All covered by tests.
- **Scale:** 48 entities, 127,452 alerts, 525,287 workflow rows, 92,160 asset rows (via SOCRIX_ENTITIES_PER_SECTOR=24). Still 34/34 detected with **0 false positives across the 37 entities with no planted weakness**.
  - One computer, offline, 2026-12-21: score step for 48 entities 8.6 s (best of 3: 8.6, 8.8, 9.4); peak resident memory 1.02 GB for the full `socrix demo` run (generate + ingest + score + bench), 0.92 GB for the score step alone.
  - One computer, offline, 2026-12-21, standard 16-entity demo (41,153 alerts, 165,574 workflow rows): score step 2.3 s (best of 3), peak memory 0.54 GB; full `socrix demo` 5.8 s wall clock (best of 3).
  - Commands, each in a fresh `SOCRIX_HOME` with `data/reference` copied in (never `./data`):
    ```bash
    SOCRIX_HOME=$H SOCRIX_ENTITIES_PER_SECTOR=24 SOCRIX_PSEUDONYM_KEY=timing /usr/bin/time -l socrix demo    # 48 entities: full run + peak RSS
    SOCRIX_HOME=$H SOCRIX_ENTITIES_PER_SECTOR=24 SOCRIX_PSEUDONYM_KEY=timing /usr/bin/time -l socrix score   # 48 entities: score step, repeated 3×
    SOCRIX_HOME=$H SOCRIX_PSEUDONYM_KEY=timing /usr/bin/time -l socrix score                                  # 16 entities: score step, best of 3
    ```
    The scoring time is the one `socrix score` prints ("Scored N entities … in X s"); peak memory is `maximum resident set size` from `/usr/bin/time -l`.

### 5.5 Specificity total
Specificity total: 0 false positives in 44 runs (1 default seed, 10-seed sweep, 20 holdout seeds, 12 sensitivity runs, 1 3×-scale run)

## 6. How to re-run everything
The figures above come from one session on 2026-12-21 (UTC), on a clean export of commit 30c38f1, with the commands below (Python 3.13).
```bash
pytest -q                                   # every test
socrix verify                               # demo rerun, golden numbers, independent check: one PASS/FAIL table
socrix demo                                 # default-seed benchmark
python scripts/seed_sweep.py 1 2 3 4 5 6 7 8 9 10
python scripts/seed_sweep.py 2026001 2026002 2026003   # holdout: seeds 2026001 to 2026020
SOCRIX_DOSE=0.5 SOCRIX_HOME="$(mktemp -d)" python scripts/dose_worker.py 1     # one detection-limit run
pip-audit --strict --disable-pip --require-hashes -r requirements/ci.txt      # no known vulnerabilities
socrix serve & python scripts/ui_audit.py node_modules/axe-core/axe.min.js   # needs playwright + npm i axe-core
```
