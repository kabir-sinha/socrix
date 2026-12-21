"""B3 Indicator engine: 12 indicators. Each indicator returns, per entity-period:
k, n, value (Wilson lower bound for rates), display, evidence (row ids), extra.
Indicators never return 0 for missing evidence: they return value=None. Too few records gives the status
'insufficient evidence'; a table that was not supplied gives 'evidence not supplied' (the names are in `not_supplied`).
"""
from __future__ import annotations
import math
from functools import lru_cache
from pathlib import Path
import numpy as np
import pandas as pd
import yaml
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from . import attack, config as C, schema as S
from .stats import wilson_lower

HC = ("high", "critical")


CATALOGUE_FILE = Path(__file__).parent / "catalogue.yaml"


@lru_cache(maxsize=1)
def catalogue() -> dict:
    return yaml.safe_load(CATALOGUE_FILE.read_text())


def _res(k, n, value, display=None, evidence=None, **extra):
    meta = dict(k=int(k), n=int(n), value=None if value is None or (isinstance(value, float) and math.isnan(value)) else float(value),
                display=display, evidence=[] if evidence is None else list(evidence)[:5000])
    meta.update(extra)
    return meta


def supplied_evidence(cases: pd.DataFrame, receipts: pd.DataFrame) -> dict[tuple, set[str]]:
    """(entity, period) -> evidence that was submitted. A file counts as supplied when it has a receipt, even
    if it holds no rows; notes count as supplied when at least one case carries a note."""
    table = {f: t for t, f in S.FILES.items()}
    out: dict[tuple, set[str]] = {}
    for r in receipts.itertuples():
        if r.file in table:
            out.setdefault((r.entity_id, r.period), set()).add(table[r.file])
    if "note" in cases and len(cases):
        has_note = cases.note.astype("string").fillna("").str.strip().ne("")
        for key in cases[has_note].groupby(["entity_id", "period"]).groups:
            out.setdefault(key, set()).add("notes")
    return out


def required_gaps(have: set[str]) -> list[str]:
    """Required evidence that is missing. Without case records there can be no notes, so only the cases are named."""
    gaps = [x for x in S.REQUIRED_EVIDENCE if x not in have]
    return [x for x in gaps if x != "notes"] if "cases" in gaps else gaps


def gap_text(gaps: list[str]) -> str:
    return "required evidence not supplied: " + ", ".join(S.EVIDENCE_NAMES[x] for x in gaps)


def roster(data: dict[str, pd.DataFrame]) -> list[tuple[str, str]]:
    """Every expected (entity, period): from an entity's first profile on, one per period in the store.
    An entity that sends nothing usable, or stops sending, stays on the roster."""
    prof = data["profiles"]
    periods = sorted(set(prof.period))
    first = prof.groupby("entity_id").period.min().to_dict()
    return sorted((e, p) for e, start in first.items() for p in periods if p >= start)


def _no_usable_submission(entity, period, rejected: pd.DataFrame, submitted: int, file_seen: bool, profile_seen: bool) -> list[dict]:
    """Rows for an entity-period without one usable alert: nothing is judged except completeness (NS-08)."""
    k = len(rejected)
    if submitted:
        why, ev = f"all {submitted} submitted alert rows were rejected", [f"row {r}" for r in rejected.source_row]
    elif file_seen:
        why = "alerts.csv holds no rows"; ev = [why]
    elif profile_seen:
        why = "alerts.csv was not submitted"; ev = [why]
    else:
        why = "nothing was submitted for this period"; ev = [why]
    rows = [dict(entity_id=entity, period=period, indicator=iid, no_usable=why, **_res(0, 0, None))
            for iid in catalogue() if iid != "NS-08"]
    rows.append(dict(entity_id=entity, period=period, indicator="NS-08", no_usable=why,
                     **_res(k, submitted, wilson_lower(k, submitted) if submitted else None, evidence=ev,
                            reasons=rejected.reason.value_counts().to_dict())))
    return rows


def compute_all(data: dict[str, pd.DataFrame]) -> list[dict]:
    """data: canonical tables (all entities, all periods). Returns list of indicator rows."""
    al, cs, wf, esc, assets, rej, rec = (data[k] for k in ("alerts", "cases", "workflow", "escalations", "assets", "rejects", "receipts"))
    cat = catalogue()
    supplied = supplied_evidence(cs, rec)
    wf_actions = wf.groupby("case_id").action.agg(set)
    esc_cases = set(esc.case_id)
    wf_cases = set(wf_actions.index)          # built once (was rebuilt per entity-period: O(E x N))
    al = al.merge(cs[["alert_id", "case_id"]].drop_duplicates("alert_id"), on="alert_id", how="left")   # link via submitted keys
    al["actions"] = al.case_id.map(wf_actions)
    al["tactics"] = al.technique_id.map(lambda t: tuple(attack.tactics_for(t)))
    # per-alert flags computed once (vectorised) instead of per group
    has_wf = al.actions.map(lambda s: isinstance(s, set)).astype(bool)
    al["remedial"] = al.actions.map(lambda s: isinstance(s, set) and bool(s & S.REMEDIAL)).astype(bool)
    # one case per alert (intake rejects extra cases); drop_duplicates keeps .map safe on any input
    rc = (cs.drop_duplicates("alert_id").set_index("alert_id").root_cause_code if "root_cause_code" in cs
          else pd.Series(dtype=object))
    al["has_rc"] = al.alert_id.map(rc).astype("string").fillna("").str.strip().ne("")
    al["has_wf"] = has_wf
    # split every table by (entity, period) ONCE: avoids O(entities x rows) re-filtering
    split = lambda df: {k: g for k, g in df.groupby(["entity_id", "period"])} if len(df) else {}
    cs_by, as_by, rj_by, rc_by = split(cs), split(assets), split(rej), split(rec)
    empty = lambda df: df.iloc[0:0]
    rows = []
    groups = list(al.groupby(["entity_id", "period"]))
    tactic_sets = {key: set(t for ts in g.tactics for t in ts) for key, g in groups}
    judged = dict(groups)
    seen_profiles = set(zip(data["profiles"].entity_id, data["profiles"].period))
    for entity, period in roster(data):
        if (entity, period) in judged:
            continue
        er = rc_by.get((entity, period), empty(rec)); er = er[er.file == "alerts.csv"]
        ej = rj_by.get((entity, period), empty(rej)); ej = ej[ej.file == "alerts.csv"]
        rows += _no_usable_submission(entity, period, ej, int(er.rows.sum()), len(er) > 0, (entity, period) in seen_profiles)
    for (entity, period), a in groups:
        c = cs_by.get((entity, period), empty(cs))
        ea = as_by.get((entity, period), empty(assets))
        crit_assets = ea[ea.criticality == "critical"].asset_id
        closed_all = a[a.closed_ts.notna()]
        # execution-gap indicators judge only cases that HAVE workflow records;
        # cases with no records are negative space (NS-03), counted once, not twice
        closed = closed_all[closed_all.actions.map(lambda s: isinstance(s, set)).astype(bool)]
        hc = closed[closed.severity.isin(HC)]
        acts = hc.actions.map(lambda s: s if isinstance(s, set) else set())
        no_inv = hc[acts.map(lambda s: not (s & S.INVESTIGATIVE)).astype(bool)]
        out = {}
        # EG-01
        out["EG-01"] = _res(len(no_inv), len(hc), wilson_lower(len(no_inv), len(hc)), evidence=no_inv.alert_id)
        # EG-02 (median minutes, log10)
        mins = (hc.closed_ts - hc.created_ts).dt.total_seconds() / 60
        med = float(mins.median()) if len(mins) else float("nan")
        fastest = hc.assign(m=mins).nsmallest(200, "m").alert_id
        out["EG-02"] = _res(0, len(hc), math.log10(max(med, 0.1)) if len(mins) else None,
                            display=f"{med:.0f} min" if len(mins) else None, evidence=fastest, median_minutes=med)
        # EG-03
        ctp = closed[(closed.severity == "critical") & (closed.disposition == "TP")]
        noesc = ctp[~ctp.case_id.isin(esc_cases)]
        out["EG-03"] = _res(len(noesc), len(ctp), wilson_lower(len(noesc), len(ctp)), evidence=noesc.alert_id)
        # EG-04 near-duplicate notes on different assets
        notes = c.merge(a[["alert_id", "asset_id"]], on="alert_id", how="left")
        k4, ev4 = 0, []
        texts = notes.note.fillna("").astype(str) if "note" in notes else pd.Series([""] * len(notes), dtype=str)
        if len(notes) >= 2 and texts.str.contains(r"\w\w", regex=True).any():   # TF-IDF needs at least one word
            tf = TfidfVectorizer(min_df=1).fit_transform(texts)
            sim = cosine_similarity(tf, dense_output=False)
            sim.setdiag(0); sim.eliminate_zeros()
            assets_arr = notes.asset_id.to_numpy()
            dup = np.zeros(len(notes), dtype=bool)
            coo = sim.tocoo()
            m = (coo.data >= C.NOTE_SIMILARITY) & (assets_arr[coo.row] != assets_arr[coo.col])
            dup[coo.row[m]] = True
            k4 = int(dup.sum()); ev4 = notes.alert_id[dup]
        out["EG-04"] = _res(k4, len(notes), wilson_lower(k4, len(notes)), evidence=ev4)
        # EG-05 recurring (asset, technique) pairs without remediation or root cause
        # only alerts whose case has workflow records: "no remediation" cannot be judged from missing records (that is NS-03)
        aw = a[a.has_wf]
        pg = aw.groupby(["asset_id", "technique_id"]).agg(n=("alert_id", "size"), rem=("remedial", "any"), rc=("has_rc", "any"))
        rec_pairs = pg[pg.n >= C.REPEAT_MIN]
        bad = rec_pairs[~rec_pairs.rem & ~rec_pairs.rc]
        bad_keys = set(bad.index)
        ev5 = aw[[k in bad_keys for k in zip(aw.asset_id, aw.technique_id)]].alert_id if len(bad_keys) else []
        out["EG-05"] = _res(len(bad), len(rec_pairs), wilson_lower(len(bad), len(rec_pairs)), evidence=ev5)
        # EG-07 FP/BP closures with no enrichment
        fpbp = closed[closed.disposition.isin(["FP", "BP"])]
        fa = fpbp.actions.map(lambda s: s if isinstance(s, set) else set())
        noen = fpbp[fa.map(lambda s: "enrichment" not in s).astype(bool)]
        out["EG-07"] = _res(len(noen), len(fpbp), wilson_lower(len(noen), len(fpbp)), evidence=noen.alert_id)
        # NS-01 silent critical assets (peer rate test applied in scoring)
        seen = set(a.asset_id)
        silent = [x for x in crit_assets if x not in seen]
        crit_alerts = int(a.asset_id.isin(set(crit_assets)).sum())
        out["NS-01"] = _res(len(silent), len(crit_assets), wilson_lower(len(silent), len(crit_assets)),
                            evidence=silent, silent_assets=silent)
        # NS-05 alerts per critical asset
        rate = crit_alerts / len(crit_assets) if len(crit_assets) else None
        per_asset = a[a.asset_id.isin(set(crit_assets))].asset_id.value_counts().reindex(list(crit_assets), fill_value=0).sort_values(kind="stable")
        out["NS-05"] = _res(crit_alerts, len(crit_assets), rate, display=f"{rate:.2f}" if rate is not None else None,
                            evidence=[f"{x} ({c} alerts)" for x, c in per_asset.items()])
        # NS-03 cases with no workflow records
        nowf = c[~c.case_id.isin(wf_cases)]
        out["NS-03"] = _res(len(nowf), len(c), wilson_lower(len(nowf), len(c)), evidence=nowf.alert_id)
        # NS-08 rejected alert rows
        er = rc_by.get((entity, period), empty(rec))
        submitted = er[er.file == "alerts.csv"].rows.sum()
        ej = rj_by.get((entity, period), empty(rej))
        rj = ej[ej.file == "alerts.csv"]
        out["NS-08"] = _res(len(rj), int(submitted), wilson_lower(len(rj), int(submitted)) if submitted else None,
                            evidence=[f"row {r}" for r in rj.source_row], reasons=rj.reason.value_counts().to_dict())
        # WL-01 busiest analyst: mean cases closed per active day. Shown as a distribution with labels that
        # are ranks within this period (A1 = busiest), so no analyst can be followed from period to period.
        cl = closed_all.assign(day=closed_all.closed_ts.dt.date)
        per = cl.groupby(["analyst", "day"]).size().groupby("analyst").mean()
        top = per.idxmax() if len(per) else None
        ranked = per.sort_values(ascending=False, kind="stable")
        dist = [dict(label=f"A{k}", cases_per_day=round(float(v), 2)) for k, v in enumerate(ranked.values, 1)]
        out["WL-01"] = _res(0, len(cl), float(per.max()) if len(per) else None,
                            display=f"{per.max():.1f}" if len(per) else None,
                            evidence=cl[cl.analyst == top].alert_id if top else [], distribution=dist)
        have = supplied.get((entity, period), set())
        lacking = required_gaps(have)
        if lacking:                               # completeness, not behaviour: raised under NS-08 only
            r = out["NS-08"]
            r.update(required_missing=lacking, evidence=[gap_text([x]) for x in lacking] + r["evidence"])
        for iid, r in out.items():
            gaps = [x for x in cat[iid]["needs"] if x not in have]
            if gaps:                              # not supplied: no value, so it is neither judged nor used as a peer
                r = _res(0, 0, None, not_supplied=gaps)
            rows.append(dict(entity_id=entity, period=period, indicator=iid, **r))
    # NS-02 expected-but-absent tactics (needs peer information; peers = same sector, same period)
    sector = data["profiles"].drop_duplicates("entity_id").set_index("entity_id").sector.to_dict()
    for (entity, period), _ in groups:
        peers = [key for key in tactic_sets if key[1] == period and key[0] != entity and sector.get(key[0]) == sector.get(entity)]
        counts = {}
        for key in peers:
            for t in tactic_sets[key]:
                counts[t] = counts.get(t, 0) + 1
        expected = sorted(t for t, v in counts.items() if len(peers) and v / len(peers) >= C.EXPECTED_TACTIC_SHARE)
        missing = [t for t in expected if t not in tactic_sets[(entity, period)]]
        names = attack.tactic_names()
        rows.append(dict(entity_id=entity, period=period, indicator="NS-02",
                         **_res(len(missing), len(expected), float(len(missing)),
                                evidence=[f"{t} {names.get(t, '')}" for t in missing],
                                missing=[f"{t} {names.get(t, '')}" for t in missing],
                                expected=[f"{t} {names.get(t, '')}" for t in expected])))
    return rows
