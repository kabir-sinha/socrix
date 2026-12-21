"""What is unknown stays unknown: no comparable peers, evidence that was not supplied, missing submissions,
receipts for every input, and an evidence store that is only replaced when complete."""
import json, shutil, subprocess, sys
from pathlib import Path
import duckdb
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def latest(built):
    """The demonstration submissions of the last period (16 entities), as a source to copy from."""
    return sorted(built["C"].SUBMISSIONS.iterdir())[-1]


@pytest.fixture
def scored(built, latest, tmp_path, monkeypatch):
    """Copy some entities, change the copy, ingest and score it in a folder of its own."""
    from socrix import config as C, intake, pipeline

    def go(entities, change=lambda root: None, periods=(None,)):
        monkeypatch.setattr(C, "ROOT", tmp_path)
        monkeypatch.setattr(C, "RESULTS", tmp_path / "data" / "results.json")
        monkeypatch.setattr(C, "AUDIT_LOG", tmp_path / "data" / "audit_log.jsonl")
        subs, db = tmp_path / "subs", tmp_path / "data" / "socrix.duckdb"
        shutil.copytree(ROOT / "data" / "reference", db.parent / "reference")
        for per in periods:
            src = latest if per is None else built["C"].SUBMISSIONS / per
            for e in entities:
                shutil.copytree(src / e, subs / src.name / e)
        change(subs)
        intake.ingest(subs, db)
        return pipeline.run(db), db
    return go


def independent_agrees(db: Path):
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "independent" / "compare.py"), str(db.parent)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr[-600:]


# ---- A01 no comparable peers -----------------------------------------------------------------------------------
def test_no_peers_gives_no_concern(scored):
    res, db = scored(["PWR-01", "PWR-04", "BFS-01"])               # two or fewer peers, one period: nothing to compare with
    for e in res["entities"].values():
        peer_only = [i for i in e["indicators"].values() if i["n"] and i["status"] == "no comparable peers"]
        assert len(peer_only) >= 8
        for i in peer_only:
            assert i["concern"] is None and i["peer_concern"] is None and i["value"] is not None
            assert "no comparable peers" in i["explanation"]
        assert not any(i["status"] == "assessed" and not i["policy_concern"] for i in e["indicators"].values())
        assert e["sai"] is None and e["rank_min"] is None and e["findings"] == []
    independent_agrees(db)


def test_a_single_entity_can_be_scored(scored):
    res, db = scored(["PWR-01"])                                    # was a crash: no other entity for the silent-asset rate
    assert res["entities"]["PWR-01"]["sai"] is None and res["entities"]["PWR-01"]["findings"] == []
    independent_agrees(db)


def test_a_policy_rule_still_applies_without_peers(scored):
    res, db = scored(["PWR-02", "BFS-01"])                         # PWR-02: about 10% of alert rows rejected
    i = res["entities"]["PWR-02"]["indicators"]["NS-08"]
    assert i["status"] == "assessed" and i["track"] == "policy" and i["concern"] == 60 and i["peer_concern"] == 0
    assert res["entities"]["PWR-02"]["findings"] == ["NS-08"]
    independent_agrees(db)


def test_demonstration_run_has_peers_everywhere(built):
    states = {i["status"] for e in built["results"]["entities"].values() for i in e["indicators"].values()}
    assert "no comparable peers" not in states


# ---- A02 evidence that was not supplied --------------------------------------------------------------------------
ALL = [f"{s}-0{k}" for s in ("BFS", "PWR") for k in range(1, 9)]
WF = {"EG-01", "EG-02", "EG-03", "EG-05", "EG-07", "NS-03"}


def _drop_notes(d: Path):
    rows = json.loads((d / "cases.json").read_text())
    for r in rows:
        r.pop("note")
    (d / "cases.json").write_text(json.dumps(rows))


@pytest.mark.parametrize("missing,lost,named", [
    ("cases.json", WF | {"EG-04"}, "case records"),
    ("workflow.csv", WF, "workflow records"),
    ("escalations.csv", {"EG-03"}, "escalation records"),
    ("assets.csv", {"NS-01", "NS-05"}, "asset list"),
    ("notes", {"EG-04"}, "case notes"),
])
def test_missing_evidence_is_never_scored_as_behaviour(scored, missing, lost, named):
    e = "PWR-01"                                                    # a clean entity: any finding would come from the gap
    def change(root):
        d = next(root.iterdir()) / e
        _drop_notes(d) if missing == "notes" else (d / missing).unlink()
    res, db = scored(ALL, change)
    x = res["entities"][e]
    states = {i: v["status"] for i, v in x["indicators"].items()}
    assert {i for i, s in states.items() if s == "evidence not supplied"} == lost
    assert x["findings"] == ([] if missing == "assets.csv" else ["NS-08"])      # the gap itself, never behaviour
    for i in lost:
        v = x["indicators"][i]
        assert v["concern"] is None and v["value"] is None and v["n"] == 0 and v["evidence_count"] == 0
        assert named in v["explanation"]
        assert not any(d["entity_id"] == e for d in res["distributions"].get(i, {}).get(res["meta"]["latest"], []))
    independent_agrees(db)


def _break(root, e, missing):
    d = next(root.iterdir()) / e
    for m in missing:
        _drop_notes(d) if m == "notes" else (d / m).unlink()


@pytest.mark.parametrize("missing,label", [
    (["cases.json"], "case records"), (["workflow.csv"], "workflow records"), (["escalations.csv"], "escalation records"),
    (["notes"], "case notes"), (["workflow.csv", "escalations.csv", "notes"], "workflow records, escalation records, case notes")],
    ids=["cases", "workflow", "escalations", "notes", "three"])
def test_required_evidence_gap_is_a_completeness_finding(scored, missing, label):
    res, db = scored(ALL, lambda root: _break(root, "PWR-01", missing))
    x, text = res["entities"]["PWR-01"], f"required evidence not supplied: {label}"
    f = x["indicators"]["NS-08"]
    assert x["findings"] == ["NS-08"] and x["submission"] == "usable" and x["sai"] is not None
    assert f["status"] == "assessed" and f["concern"] == res["meta"]["finding_threshold"] == 50 and f["track"] == "policy"
    assert f["policy_reason"] == text
    assert f["explanation"].startswith(text[0].upper() + text[1:] + ". This is about the submission")
    assert f["evidence_count"] == len(missing)
    assert x["review_pack"]["checklist"][0]["items"] == [f"required evidence not supplied: {n}" for n in label.split(", ")]
    assert not [e for e, v in res["entities"].items() if e in ("PWR-04", "PWR-07", "BFS-01", "BFS-03") and v["findings"]]
    independent_agrees(db)


def test_missing_asset_list_is_not_a_finding(scored):
    res, db = scored(ALL, lambda root: _break(root, "PWR-01", ["assets.csv"]))
    f = res["entities"]["PWR-01"]["indicators"]["NS-08"]
    assert res["entities"]["PWR-01"]["findings"] == [] and f["concern"] < 50 and f["policy_reason"] == ""
    independent_agrees(db)


def test_gap_never_lowers_a_higher_concern_and_needs_no_peers(scored):
    """PWR-02 already has a reject-rate finding; with two entities there are no peers. BFS-01 has too few alert rows for a rate."""
    def change(root):
        _break(root, "PWR-02", ["workflow.csv"])
        _break(root, "BFS-01", ["escalations.csv"])
        f = next(root.iterdir()) / "BFS-01" / "alerts.csv"
        f.write_text("\n".join(f.read_text().splitlines()[:11]) + "\n")
    res, db = scored(["PWR-02", "BFS-01"], change)
    a, b = (res["entities"][e]["indicators"]["NS-08"] for e in ("PWR-02", "BFS-01"))
    assert a["concern"] == 60 and "reject rate" in a["policy_reason"] and "not supplied: workflow records" in a["policy_reason"]
    assert b["n"] == 10 and b["status"] == "assessed" and b["concern"] == 50
    independent_agrees(db)


def test_an_empty_file_is_supplied_evidence(scored):
    """A header-only workflow.csv states that there are no steps: that is behaviour, and NS-03 reports it."""
    def change(root):
        (next(root.iterdir()) / "PWR-01" / "workflow.csv").write_text("case_id,ts,action,actor\n")
    res, db = scored(ALL, change)
    assert res["entities"]["PWR-01"]["findings"] == ["NS-03"]
    independent_agrees(db)


def test_every_indicator_names_the_evidence_it_needs():
    from socrix import indicators, schema
    for iid, meta in indicators.catalogue().items():
        assert meta["needs"][0] == "alerts" and set(meta["needs"]) <= set(schema.EVIDENCE_NAMES), iid


# ---- A03 expected roster --------------------------------------------------------------------------------------
def _reject_all(d: Path):
    a = pd.read_csv(d / "alerts.csv", dtype=str, keep_default_na=False)
    a["severity"] = ""
    a.to_csv(d / "alerts.csv", index=False)


UNUSABLE = [
    ("missing", lambda d: (d / "alerts.csv").unlink(), "alerts.csv was not submitted"),
    ("empty", lambda d: (d / "alerts.csv").write_text((d / "alerts.csv").read_text().splitlines()[0] + "\n"), "alerts.csv holds no rows"),
    ("rejected", _reject_all, "submitted alert rows were rejected"),
    ("profile only", lambda d: [f.unlink() for f in d.iterdir() if f.name != "profile.json"], "alerts.csv was not submitted"),
]


@pytest.mark.parametrize("name,change,why", UNUSABLE, ids=[u[0] for u in UNUSABLE])
def test_entity_without_usable_alerts_stays_on_the_roster(scored, name, change, why):
    res, db = scored(ALL, lambda root: change(next(root.iterdir()) / "PWR-04"))
    assert sorted(res["entities"]) == ALL
    x = res["entities"]["PWR-04"]
    assert x["submission"] == "no usable submission" and x["sai"] is None and x["rank_min"] is None and x["p_top3"] is None
    assert x["findings"] == ["NS-08"]
    f = x["indicators"]["NS-08"]
    assert f["concern"] == 100 and f["track"] == "policy" and why in f["explanation"] and f["evidence_count"] > 0
    assert {v["status"] for i, v in x["indicators"].items() if i != "NS-08"} == {"no usable submission"}
    assert all(e["submission"] == "usable" for k, e in res["entities"].items() if k != "PWR-04")
    ranks = [e["rank_max"] for e in res["entities"].values() if e["rank_max"]]
    assert max(ranks) == 15                                          # ranked among the 15 usable submissions only
    independent_agrees(db)


def test_entity_that_stops_submitting_is_reported(scored, built):
    """No folder at all in the last period: the entity is expected from its first profile on."""
    first, last = sorted(p.name for p in built["C"].SUBMISSIONS.iterdir())[::2]
    res, db = scored(ALL[8:], lambda root: shutil.rmtree(root / last / "PWR-07"), periods=(first, last))
    x = res["entities"]["PWR-07"]
    assert x["submission"] == "no usable submission" and x["findings"] == ["NS-08"]
    assert "nothing was submitted for this period" in x["indicators"]["NS-08"]["explanation"]
    assert [t["period"] for t in x["trend"]] == [first, last] and x["trend"][0]["sai"] is not None
    independent_agrees(db)


def test_demonstration_roster_is_complete(built):
    assert all(e["submission"] == "usable" for e in built["results"]["entities"].values())


# ---- A04 receipts and stamp for every scoring input ----------------------------------------------------------------
def test_every_submitted_file_has_a_receipt(built):
    from socrix import intake, pipeline
    root = built["C"].SUBMISSIONS
    rec = pipeline.load(built["C"].DB_PATH)["receipts"]
    got = {(r.period, r.entity_id, r.file): r.sha256 for r in rec.itertuples()}
    want = {(p.parent.parent.name, p.parent.name, p.name): intake.sha256(p) for p in root.glob("*/*/*")}
    assert got == want and any(k[2] == "profile.json" for k in got)


def test_a_profile_change_changes_the_stamp(scored):
    def smaller(root):
        f = next(root.iterdir()) / "PWR-01" / "profile.json"
        f.write_text(json.dumps(json.loads(f.read_text()) | {"size_band": "Small"}))
    _, db = scored(["PWR-01"])
    from socrix import intake, pipeline
    before = pipeline.data_stamp(pipeline.load(db))["inputs_sha256"]
    smaller(db.parent.parent / "subs")
    intake.ingest(db.parent.parent / "subs", db)
    assert pipeline.data_stamp(pipeline.load(db))["inputs_sha256"] != before


def test_stamp_covers_settings_catalogue_and_reference(built, tmp_path, monkeypatch):
    from socrix import config as C, indicators, pipeline
    stamp, base = built["results"]["meta"]["stamp"], pipeline.rule_hashes()
    assert {k: stamp[k] for k in base} == base and len(set(base.values())) == 3
    with monkeypatch.context() as m:
        m.setattr(C, "FINDING_THRESHOLD", 55.0)
        assert pipeline.rule_hashes()["config_sha256"] != base["config_sha256"]
    for target, attr, field in ((indicators, "CATALOGUE_FILE", "catalogue_sha256"), (C, "ATTACK_REF", "attack_sha256")):
        copy = tmp_path / field
        copy.write_bytes(getattr(target, attr).read_bytes() + b"\n")
        with monkeypatch.context() as m:
            m.setattr(target, attr, copy)
            now = pipeline.rule_hashes()
        assert [k for k in base if now[k] != base[k]] == [field]


def test_every_numeric_setting_is_in_the_stamp_and_no_key_is():
    from socrix import config as C
    numeric = {k for k, v in vars(C).items() if k.isupper() and isinstance(v, (int, float)) and not isinstance(v, bool)}
    assert numeric <= set(C.SCORING_SETTINGS)
    assert not [k for k in C.SCORING_SETTINGS if "KEY" in k or isinstance(getattr(C, k), (bytes, Path))]


def test_score_run_logs_the_rule_hashes(built):
    from socrix import pipeline
    runs = [json.loads(l) for l in built["C"].AUDIT_LOG.read_text().splitlines() if '"score_run"' in l]
    assert pipeline.rule_hashes().items() <= runs[-1]["detail"].items()


# ---- A05 staged ingest --------------------------------------------------------------------------------------------
@pytest.fixture
def small_store(built, latest, tmp_path, monkeypatch):
    from socrix import config as C, intake
    monkeypatch.setattr(C, "ROOT", tmp_path)
    monkeypatch.setattr(C, "AUDIT_LOG", tmp_path / "audit_log.jsonl")
    subs, db = tmp_path / "subs", tmp_path / "s.duckdb"
    shutil.copytree(latest / "PWR-01", subs / latest.name / "PWR-01")
    intake.ingest(subs, db)
    shutil.copytree(latest / "PWR-04", subs / latest.name / "PWR-04")      # the next ingest would add an entity
    return subs, db, tmp_path / "audit_log.jsonl"


def _entities(db):
    con = duckdb.connect(str(db), read_only=True)
    try:
        return [r[0] for r in con.execute("SELECT DISTINCT entity_id FROM alerts ORDER BY 1").fetchall()]
    finally:
        con.close()


def _leftovers(db):
    return [p.name for p in db.parent.iterdir() if ".building" in p.name]


@pytest.mark.parametrize("step", ["redact_note", "_check_store", "atomic_replace"])
@pytest.mark.parametrize("error", [KeyboardInterrupt, OSError])
def test_interrupted_ingest_keeps_the_previous_store(small_store, monkeypatch, step, error):
    from socrix import intake
    subs, db, log = small_store
    before, entries = db.read_bytes(), log.read_text()
    def stop(*a, **k):
        raise error("stopped")
    with monkeypatch.context() as m:
        m.setattr(intake, step, stop)
        with pytest.raises(error):
            intake.ingest(subs, db)
    assert db.read_bytes() == before and _entities(db) == ["PWR-01"]
    assert _leftovers(db) == [] and log.read_text() == entries             # no half-built file, no ingest entry
    intake.ingest(subs, db)
    assert _entities(db) == ["PWR-01", "PWR-04"] and _leftovers(db) == []


def test_killed_ingest_keeps_the_previous_store(small_store):
    """The process dies without any clean-up (as after a power cut)."""
    import os, time
    subs, db, _ = small_store
    before = db.read_bytes()
    code = ("import os, sys; from pathlib import Path; from socrix import intake\n"
            "intake._check_store = lambda con: os._exit(9)\n"
            "intake.ingest(Path(sys.argv[1]), Path(sys.argv[2]))")
    env = dict(os.environ, SOCRIX_HOME=str(db.parent), PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
    assert subprocess.run([sys.executable, "-c", code, str(subs), str(db)], env=env, cwd=ROOT).returncode == 9
    assert db.read_bytes() == before and _entities(db) == ["PWR-01"] and _leftovers(db)
    from socrix import intake
    for name in _leftovers(db):
        os.utime(db.parent / name, (time.time() - 2 * intake.STALE_SECONDS,) * 2)
    intake.ingest(subs, db)
    assert _entities(db) == ["PWR-01", "PWR-04"] and _leftovers(db) == []


def test_store_with_unaccounted_rows_is_refused(small_store, monkeypatch):
    from socrix import intake
    subs, db, _ = small_store
    before, real = db.read_bytes(), intake._validate
    monkeypatch.setattr(intake, "_validate", lambda t, df: (real(t, df)[0].iloc[1:], real(t, df)[1]))   # loses a row
    with pytest.raises(intake.IntakeRefused) as err:
        intake.ingest(subs, db)
    assert err.value.code == "store_check_failed" and db.read_bytes() == before and _leftovers(db) == []


# ---- A08 review queue: missing submissions, review group, exact rank -------------------------------------------------
APP_JS = (ROOT / "socrix" / "web" / "app.js").read_text()


def test_review_group_is_p_top3_at_the_set_level(built):
    ents, level = built["results"]["entities"], built["results"]["meta"]["review_group_p"]
    assert level == 0.30
    group = {k for k, e in ents.items() if e["review_group"]}
    assert group == {k for k, e in ents.items() if e["p_top3"] >= level} == {"PWR-02", "PWR-03", "PWR-06", "BFS-02", "BFS-06"}


def test_overview_order_glance_missing_group_rank():
    view = APP_JS[APP_JS.index("async function viewOverview("):APP_JS.index("/* ---------- entities ---------- */")]
    marks = [view.index(s) for s in ('"This period at a glance"', "Missing submissions (", 'tableSec("Review group"', 'tableSec("Concern by capability area"')]
    assert marks == sorted(marks)
    assert '["Missing submissions", missing.length ? fmtInt(missing.length) : "none"]' in view                          # stated even when there is nothing to list


def test_missing_submission_is_listed_in_the_overview_and_the_report(scored, monkeypatch, tmp_path, capsys):
    from types import SimpleNamespace
    from socrix import api, cli, config as C
    res, db = scored(ALL, lambda root: (next(root.iterdir()) / "PWR-04" / "alerts.csv").unlink())
    monkeypatch.setattr(C, "DB_PATH", db)
    monkeypatch.setattr(C, "DATA", db.parent)
    monkeypatch.setattr(api, "_cache", {})
    listed = [(e["entity_id"], e["missing_reason"], e["review_group"]) for e in api.overview()["entities"] if e["submission"] != "usable"]
    assert listed == [("PWR-04", "alerts.csv was not submitted", False)]
    html = cli.export_static(tmp_path / "r.html").read_text()
    data = json.loads(html.split("window.SOCRIX_DATA=", 1)[1].split(";</script>", 1)[0])
    assert [e["entity_id"] for e in data["/api/overview"]["entities"] if e["submission"] != "usable"] == ["PWR-04"]
    cli._score(SimpleNamespace())
    assert "Missing submissions: PWR-04 (alerts.csv was not submitted)" in capsys.readouterr().out
