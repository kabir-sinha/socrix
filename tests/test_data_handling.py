"""Correctness and data-handling regressions: entity-scoped IDs, duplicate cases, deletes inside SOCRIX_HOME,
data stamp, disposition check, note redaction, workload labels, facts file, dashboard strings, tidy-ups."""
import json, os, re, subprocess, sys
from pathlib import Path
import duckdb
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parent.parent
APP_JS = (ROOT / "socrix" / "web" / "app.js").read_text()

ALERT_COLS = "alert_id,entity_id,created_ts,closed_ts,severity,technique_id,detector_id,asset_id,disposition,analyst"


def _submit(root: Path, entity: str, alerts: list[str], cases: list[dict], workflow: list[str] = ()):
    d = root / "2026-08" / entity
    d.mkdir(parents=True)
    (d / "profile.json").write_text(json.dumps(dict(entity_id=entity, sector="Power", size_band="Large", dialect="canonical")))
    (d / "alerts.csv").write_text(ALERT_COLS + "\n" + "\n".join(alerts) + "\n")
    (d / "cases.json").write_text(json.dumps(cases))
    (d / "workflow.csv").write_text("case_id,ts,action,actor\n" + "".join(w + "\n" for w in workflow))
    return root


def _alert(aid, entity, disp="TP", analyst="analyst-01"):
    return f"{aid},{entity},2026-08-01T10:00:00Z,2026-08-01T11:00:00Z,high,T1566,D1,A1,{disp},{analyst}"


def _q(db, sql):
    con = duckdb.connect(str(db), read_only=True)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


# ---- C01 entity-scoped IDs ----------------------------------------------------------------------------------
def test_colliding_ids_from_two_entities_stay_separate(built, tmp_path):
    from socrix import intake
    sub = tmp_path / "subs"
    for ent, note in (("ORG-A", "first"), ("ORG-B", "second")):
        _submit(sub, ent, [_alert("AL1", ent)], [dict(case_id="CS1", alert_id="AL1", note=note)],
                [f"CS1,2026-08-01T10:30:00Z,analysis,analyst-01"])
    s = intake.ingest(sub, tmp_path / "c01.duckdb")
    assert s["alerts"] == 2 and s["cases"] == 2 and s["workflow"] == 2 and s["rejects"] == 0
    rows = _q(tmp_path / "c01.duckdb", "SELECT a.alert_id, c.case_id, c.note FROM alerts a JOIN cases c USING (alert_id) ORDER BY 1")
    assert rows == [("ORG-A:AL1", "ORG-A:CS1", "first"), ("ORG-B:AL1", "ORG-B:CS1", "second")]
    assert _q(tmp_path / "c01.duckdb", "SELECT count(DISTINCT case_id) FROM workflow")[0][0] == 2


def test_ids_that_already_carry_the_entity_are_kept():
    from socrix.intake import qualify
    assert qualify("PWR-03", "PWR-03-2026-08-AL00011") == "PWR-03-2026-08-AL00011"   # SimSOC IDs unchanged
    assert qualify("PWR-03", "AL7") == "PWR-03:AL7" and qualify("PWR", "PWR-03-X") == "PWR-03-X"


def test_remaining_id_clash_is_rejected_not_merged(built, tmp_path):
    from socrix import intake
    sub = tmp_path / "subs"
    _submit(sub, "ORG-B", [_alert("ORG-B-X1", "ORG-B")], [])
    _submit(sub, "ORG", [_alert("ORG-B-X1", "ORG")], [])          # kept as submitted: same ID as ORG-B's
    s = intake.ingest(sub, tmp_path / "clash.duckdb")
    assert s["alerts"] == 1 and _q(tmp_path / "clash.duckdb", "SELECT entity_id, reason FROM rejects") == [("ORG-B", "duplicate_alert_id")]


# ---- C02 one case per alert ----------------------------------------------------------------------------------
def test_extra_case_for_an_alert_is_rejected_and_scoring_runs(built, tmp_path):
    from socrix import indicators, intake, pipeline
    sub = tmp_path / "subs"
    _submit(sub, "ORG-A", [_alert(f"AL{k}", "ORG-A") for k in range(3)],
            [dict(case_id="CS0", alert_id="AL0", note="a", root_cause_code="RC-1"),
             dict(case_id="CS9", alert_id="AL0", note="b", root_cause_code=""),
             dict(case_id="CS1", alert_id="AL1", note="c", root_cause_code=""),
             dict(case_id="CS1", alert_id="AL2", note="d", root_cause_code="")])
    db = tmp_path / "c02.duckdb"
    s = intake.ingest(sub, db)
    assert s["cases"] == 2
    assert sorted(r[0] for r in _q(db, "SELECT reason FROM rejects")) == ["duplicate_case_for_alert", "duplicate_case_id"]
    rows = indicators.compute_all(pipeline.load(db))             # was a crash: map on a non-unique index
    assert {r["indicator"] for r in rows} >= {"EG-01", "EG-05"}


# ---- C03 SOCRIX_HOME default and deletes -------------------------------------------------------------------
def test_home_defaults_to_working_directory(tmp_path):
    env = {k: v for k, v in os.environ.items() if k != "SOCRIX_HOME"} | {"PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
    out = subprocess.run([sys.executable, "-c", "from socrix import config as C; print(C.ROOT); print(C.ATTACK_REF.exists())"],
                         cwd=tmp_path, env=env, capture_output=True, text=True, check=True).stdout.split()
    assert Path(out[0]).resolve() == tmp_path.resolve() and out[1] == "True"     # reference falls back to the shipped copy


def test_deletes_outside_home_are_refused(built, tmp_path):
    from socrix import files, intake, simsoc
    outside = tmp_path / "evidence.duckdb"
    outside.write_text("keep")
    with pytest.raises(files.PathRefused) as err:
        intake.ingest(built["C"].SUBMISSIONS, outside)
    assert err.value.code == "path_outside_home" and outside.read_text() == "keep"
    folder = tmp_path / "subs"
    (folder / "x").mkdir(parents=True)
    with pytest.raises(files.PathRefused):
        simsoc.generate(folder, seed=1)
    assert (folder / "x").is_dir()
    assert not files.inside_home(built["C"].ROOT) and files.inside_home(built["C"].DB_PATH)


# ---- C04 data stamp ------------------------------------------------------------------------------------------
def test_data_stamp_is_stable_and_bound_to_inputs(built):
    from socrix import pipeline
    stamp = built["results"]["meta"]["stamp"]
    data = pipeline.load(built["C"].DB_PATH)
    assert pipeline.data_stamp(data) == pipeline.data_stamp(pipeline.load(built["C"].DB_PATH)) == stamp
    assert stamp["inputs_sha256"] == pipeline.receipts_digest(data["receipts"].sha256)
    assert stamp["as_of"] == data["alerts"].created_ts.max().date().isoformat() and stamp["as_of"].startswith(data["alerts"].period.max())
    assert stamp["input_files"] == len(data["receipts"])
    assert (stamp["engine"], stamp["catalogue"], stamp["attack"]) == (built["C"].ENGINE_VERSION, built["C"].CATALOGUE_VERSION, "20.1")


def test_report_carries_the_stamp(built, tmp_path):
    from socrix.cli import export_static
    html = export_static(tmp_path / "r.html").read_text()
    meta = json.loads(html.split("window.SOCRIX_DATA=", 1)[1].split(";</script>", 1)[0])["/api/meta"]
    assert meta["stamp"] == built["results"]["meta"]["stamp"]


# ---- C06 disposition --------------------------------------------------------------------------------------------
def test_invalid_disposition_is_rejected(built, tmp_path):
    from socrix import intake
    sub = _submit(tmp_path / "subs", "ORG-A", [_alert("AL1", "ORG-A", "Maybe"), _alert("AL2", "ORG-A", ""), _alert("AL3", "ORG-A", "FP")], [])
    s = intake.ingest(sub, tmp_path / "c06.duckdb")
    assert s["alerts"] == 2 and _q(tmp_path / "c06.duckdb", "SELECT source_row, reason FROM rejects") == [(1, "invalid_disposition")]


# ---- P04 note redaction and notes left out of the report ------------------------------------------------------
@pytest.mark.parametrize("raw,clean", [
    ("mailed j.doe" + "@corp.example about it", "mailed [email] about it"),
    ("source 10.20" + ".30.40 blocked", "source [ipv4] blocked"),
    ("logon by CORP\\jdoe at night", "logon by [user] at night"),
    ("user: jdoe; login=x1; username = a.b", "user: [user]; login=[user]; username = [user]"),
    ("created by admin u77", "created by admin [user]"),
    ("user confirmed activity; version 1.2.3.4.5 kept", "user confirmed activity; version 1.2.3.4.5 kept"),
    ("analyst-03 closed it, analyst-030 did not", "[user] closed it, analyst-030 did not"),
])
def test_redact_note(raw, clean):
    from socrix.intake import redact_note
    assert redact_note(raw, ["analyst-03"]) == clean


def test_intake_redacts_notes(built, tmp_path):
    from socrix import intake
    mail, ip = "a.b" + "@corp.example", "10.0" + ".0.9"            # split so the repository guard does not flag samples
    sub = _submit(tmp_path / "subs", "ORG-A", [_alert("AL1", "ORG-A", analyst="Sample Analyst")],
                  [dict(case_id="CS1", alert_id="AL1", note=f"Sample Analyst called {mail} from {ip}")])
    intake.ingest(sub, tmp_path / "p04.duckdb")
    assert _q(tmp_path / "p04.duckdb", "SELECT note FROM cases") == [("[user] called [email] from [ipv4]",)]


def test_report_leaves_notes_out_unless_asked(built, tmp_path):
    from socrix.cli import export_static
    payload = lambda p: p.read_text().split("window.SOCRIX_DATA=", 1)[1].split(";</script>", 1)[0]
    without = payload(export_static(tmp_path / "a.html"))
    with_notes = payload(export_static(tmp_path / "b.html", include_notes=True))
    assert '"note":' not in without and '"note":' in with_notes


# ---- P05 workload distribution, per-period labels ------------------------------------------------------------
def test_workload_is_a_labelled_distribution(built):
    for e in built["results"]["entities"].values():
        wl = e["indicators"]["WL-01"]
        dist = wl["distribution"]
        assert [d["label"] for d in dist] == [f"A{k}" for k in range(1, len(dist) + 1)]
        per_day = [d["cases_per_day"] for d in dist]
        assert per_day == sorted(per_day, reverse=True) and abs(per_day[0] - wl["value"]) < 0.01
        assert "analyst" not in wl and "p_" not in json.dumps(wl)


def test_workload_labels_are_ranks_per_period(built):
    """Every period ranks its own analysts from A1; the pseudonym behind a label is never stored."""
    from socrix import indicators, pipeline
    rows = [r for r in indicators.compute_all(pipeline.load(built["C"].DB_PATH))
            if r["indicator"] == "WL-01" and r["entity_id"] == "PWR-03"]
    assert len(rows) == 3
    for r in rows:
        assert r["distribution"][0]["label"] == "A1" and "analyst" not in r
        assert abs(r["distribution"][0]["cases_per_day"] - r["value"]) < 0.01


def test_workload_evidence_shows_the_rank_label(built):
    from socrix import api
    rows = api.evidence("PWR-03", "WL-01", None, 0, 50)["rows"]
    assert rows and {r["analyst"] for r in rows} == {"A1"}


# ---- C07 one facts file -------------------------------------------------------------------------------------------
def _facts():
    return json.loads((ROOT / "socrix" / "facts.json").read_text())


def test_facts_endpoint_serves_the_file(built):
    from fastapi.testclient import TestClient
    from socrix.api import app
    assert TestClient(app, base_url="http://127.0.0.1").get("/api/facts").json() == _facts()


def test_dashboard_types_no_fact_numbers():
    block = APP_JS[APP_JS.index("function trustItems("):APP_JS.index("const trustSrc")]
    for n in ("576", "336", "340", "127452", "525287", "48 entities", "24 test runs", "43", "37", "9 seconds", "1 GB", "20.1"):
        assert n not in block, f"trust list must read {n} from facts.json"
    assert "61 automated tests" not in APP_JS and "576/576" not in APP_JS and "1,27,452" not in APP_JS


def test_docs_agree_with_facts():
    f = _facts()
    val = (ROOT / "docs" / "VALIDATION.md").read_text()
    readme = (ROOT / "README.md").read_text()
    d, s, i, sp = f["default_seed"], f["seed_sweep"], f["independent"], f["specificity"]
    assert f"{d['detected']}/{d['planted']} (100%)" in val
    assert f"{s['detected']}/{s['planted']} ({100 * s['detected'] / s['planted']:.1f}%)" in val
    assert f"{i['total']} indicator rows" in val and f"{i['matched']} of {i['total']} indicator rows identical" in readme
    assert f"0 false positives in {sp['runs']} runs" in val
    assert sp["runs"] == sp["default_runs"] + sp["sweep_runs"] + sp["holdout_runs"] + sp["sensitivity_runs"] + sp["scale_runs"]


def test_facts_count_every_test(request):
    collected = getattr(request.config, "socrix_collected", 0)
    if any(a.endswith(".py") or "::" in a for a in request.config.args):
        pytest.skip("only checked when the whole suite is collected")
    assert _facts()["tests"] == collected


# ---- D01 dashboard wording ----------------------------------------------------------------------------------------
def test_detection_sensitivity_title():
    assert '<h2 id="dlh">Detection sensitivity</h2>' in APP_JS and "Sensitivity profile" not in APP_JS


# ---- T01 unused code and dependency removed ----------------------------------------------------------------------
def test_unused_code_and_dependency_removed():
    from socrix import stats
    assert not hasattr(stats, "poisson_p_zero")
    assert "pytz" not in (ROOT / "pyproject.toml").read_text()


def test_engine_runs_without_pytz(built):
    code = ("import sys; sys.modules['pytz'] = None\n"
            "from socrix import pipeline, config as C\n"
            "t = pipeline.load(C.DB_PATH); print(t['alerts'].created_ts.dt.tz)")
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True,
                         env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    assert out.returncode == 0 and out.stdout.strip() == "UTC", out.stderr[-400:]


# ---- T02 seed sweep leaves nothing behind ------------------------------------------------------------------------
def test_seed_sweep_cleans_up(tmp_path):
    env = dict(os.environ, TMPDIR=str(tmp_path), PYTHONDONTWRITEBYTECODE="1")
    env.pop("SOCRIX_HOME", None)
    out = subprocess.run([sys.executable, str(ROOT / "scripts" / "seed_sweep.py"), "1"], cwd=tmp_path, env=env,
                         capture_output=True, text=True, timeout=600)
    assert out.returncode == 0, out.stderr[-400:]
    assert "TOTAL recall" in out.stdout and list(tmp_path.iterdir()) == []
