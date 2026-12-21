"""Security regression tests: API surface, headers, CSV export, audit chain, report embedding, intake key rule."""
import base64, hashlib, importlib.util, json, os, re, subprocess, sys
from pathlib import Path
import pandas as pd
import pytest
from fastapi.testclient import TestClient
from socrix.htmlblocks import inline_blocks

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("check_static_site", ROOT / "scripts" / "check_static_site.py")
CHK = importlib.util.module_from_spec(spec)
spec.loader.exec_module(CHK)
CSV = "/api/entity/PWR-03/review-pack.csv"


@pytest.fixture(scope="module")
def client(built):
    from socrix.api import app
    return TestClient(app, base_url="http://127.0.0.1")


def _lines():
    from socrix import config as C
    return [l for l in C.AUDIT_LOG.read_text().splitlines() if l.strip()]


# ---- S01 no interactive docs or schema ------------------------------------------------------------------
@pytest.mark.parametrize("path", ["/api/docs", "/docs", "/redoc", "/openapi.json", "/api/openapi.json"])
def test_docs_and_schema_are_off(client, path):
    r = client.get(path)
    assert r.status_code == 404 and r.json() == {"code": "not_found", "message": "Not found."}


# ---- S02 host allow-list and non-loopback warning -------------------------------------------------------
@pytest.mark.parametrize("host,code", [("127.0.0.1:8157", 200), ("localhost:8157", 200), ("[::1]:8157", 200),
                                       ("LOCALHOST", 200), ("evil.example", 400), ("127.0.0.1.evil.example", 400),
                                       ("localhost.evil.example:8157", 400), ("0.0.0.0:8157", 400), ("", 400)])
def test_host_allow_list(client, host, code):
    r = client.get("/api/overview", headers={"host": host})
    assert r.status_code == code
    if code == 400:
        assert r.json()["code"] == "bad_host"


def test_serve_warns_on_non_loopback(monkeypatch, capsys):
    import uvicorn
    from socrix import cli
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: None)
    cli.main(["serve", "--host", "0.0.0.0"])
    assert "Warning: binding to 0.0.0.0 makes the dashboard reachable from other machines." in capsys.readouterr().err
    for host in ("127.0.0.1", "localhost", "::1"):
        cli.main(["serve", "--host", host])
        assert "Warning" not in capsys.readouterr().err


# ---- S03 security headers and the report's CSP ----------------------------------------------------------
@pytest.mark.parametrize("path", ["/", "/static/app.js", "/api/overview", "/api/entity/NOPE"])
def test_security_headers(client, path):
    h = client.get(path).headers
    csp = h["content-security-policy"]
    assert "frame-ancestors 'none'" in csp and "default-src 'none'" in csp and "'unsafe-eval'" not in csp
    assert h["x-content-type-options"] == "nosniff" and h["referrer-policy"] == "no-referrer"


def test_server_csp_allows_only_the_theme_script(client):
    html = client.get("/").text
    inline = inline_blocks(html, "script")
    assert len(inline) == 1
    digest = base64.b64encode(hashlib.sha256(inline[0].encode()).digest()).decode()
    script_src = next(d for d in client.get("/").headers["content-security-policy"].split("; ") if d.startswith("script-src "))
    assert script_src == f"script-src 'self' 'sha256-{digest}'"


@pytest.fixture(scope="module")
def report(built, tmp_path_factory):
    from socrix.cli import export_static
    return export_static(tmp_path_factory.mktemp("rep") / "r.html").read_text()


def test_report_csp_is_first_in_head(report):
    head = report.split("<head>", 1)[1]
    assert head.lstrip().startswith('<meta http-equiv="Content-Security-Policy"')
    assert report.index('<meta charset="utf-8">') < 1024
    assert '<meta name="referrer" content="no-referrer">' in report


def test_report_csp_hashes_every_inline_block(report):
    policy = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', report).group(1)
    d = dict(x.split(" ", 1) for x in policy.split("; "))
    sha = lambda b: "'sha256-%s'" % base64.b64encode(hashlib.sha256(b.encode()).digest()).decode()
    scripts = inline_blocks(report, "script")
    styles = inline_blocks(report, "style")
    assert len(scripts) == 3 and len(styles) == 1
    assert d["script-src"].split() == [sha(s) for s in scripts] and d["style-src"].split() == [sha(s) for s in styles]
    assert d["connect-src"] == "'none'" and d["default-src"] == "'none'" and "unsafe-eval" not in policy
    assert "font-src" not in d and d["img-src"] == "data:"
    page = CHK.Page(report)
    assert not [a for t, a in page.tags if t == "script" and "src" in a]
    assert [a["href"][:19] for t, a in page.tags if t == "link"] == ["data:image/svg+xml,"]      # the favicon


# ---- S04 CSV formula guard ------------------------------------------------------------------------------
@pytest.mark.parametrize("raw,safe", [("=1+1", "'=1+1"), ("+1", "'+1"), ("-1", "'-1"), ("@SUM(A1)", "'@SUM(A1)"),
                                      ("\tx", "'\tx"), ("\rx", "'\rx"), ("PWR-03", "PWR-03"), (None, ""), (52.5, "52.5")])
def test_csv_cell(raw, safe):
    from socrix.api import csv_cell
    assert csv_cell(raw) == safe


def test_server_csv_guards_formulas(client, built, monkeypatch):
    from socrix import api
    real = api.results()
    fake = json.loads(json.dumps(real))
    fake["entities"]["PWR-03"]["review_pack"]["items"] = [dict(alert_id="=HYPERLINK(\"x\")", reason="@cmd", concern=None)]
    monkeypatch.setattr(api, "results", lambda: fake)
    rows = client.get(CSV).text.splitlines()
    assert rows[1].startswith("PWR-03,\"'=HYPERLINK(\"\"x\"\")\",'@cmd,")


def test_dashboard_csv_guards_formulas():
    import shutil
    if not shutil.which("node"):
        pytest.skip("node not installed")
    js = (ROOT / "socrix" / "web" / "app.js").read_text()
    start = js.index("const csvCell =")
    end = js.index("function packHtml(")
    code = js[start:end] + ";process.stdout.write(packCsv('E', {items: [{alert_id: '=1+1', reason: '-x', concern: null}]}))"
    out = subprocess.run(["node", "-e", code], capture_output=True).stdout.decode()    # bytes: keep the CRLF
    assert out.split("\r\n")[1] == "E,'=1+1,'-x,,,"


# ---- S05 cross-site requests to audit-writing endpoints -------------------------------------------------
def test_cross_site_csv_refused_and_not_logged(client):
    before = len(_lines())
    for site in ("cross-site", "same-site"):
        r = client.get(CSV, headers={"sec-fetch-site": site})
        assert r.status_code == 403 and r.json()["code"] == "cross_site"
    assert len(_lines()) == before
    assert client.get(CSV, headers={"sec-fetch-site": "same-origin"}).status_code == 200
    assert client.get(CSV).status_code == 200                        # command-line clients send no fetch metadata
    assert len(_lines()) == before + 2
    assert client.get("/api/overview", headers={"sec-fetch-site": "cross-site"}).status_code == 200


# ---- S06 locked, synced appends; malformed lines break the chain ----------------------------------------
def test_concurrent_appends_keep_the_chain(built):
    from socrix import audit as A
    before = len(_lines())
    code = "from socrix.audit import audit\nfor k in range(5): audit('concurrency_test', {'k': k})"
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    procs = [subprocess.Popen([sys.executable, "-c", code], cwd=ROOT, env=env) for _ in range(20)]
    assert all(p.wait(timeout=120) == 0 for p in procs)
    ok, n = A.verify()
    assert ok and n == before + 100


def test_malformed_line_breaks_the_chain(built):
    from socrix import audit as A, config as C
    original = C.AUDIT_LOG.read_text()
    try:
        n = len(_lines())
        for bad in ("{not json\n", "[1, 2]\n", '{"ts": "x"}\n'):
            C.AUDIT_LOG.write_text(original + bad)
            assert A.verify() == (False, n + 1)
    finally:
        C.AUDIT_LOG.write_text(original)
    assert A.verify()[0]


# ---- S07 head in results; keyed chain --------------------------------------------------------------------
def test_results_bind_the_audit_head(built):
    meta = built["results"]["meta"]["audit"]
    entries = [json.loads(l) for l in _lines()]
    runs = [k for k, e in enumerate(entries, 1) if e["event"] == "score_run"]
    assert meta["entries"] == runs[0] and meta["head"] == entries[runs[0] - 1]["hash"]


def test_keyed_chain(tmp_path, monkeypatch):
    from socrix import audit as A, config as C
    monkeypatch.setattr(C, "AUDIT_LOG", tmp_path / "audit.jsonl")
    monkeypatch.setattr(C, "AUDIT_KEY", b"key-one")
    for k in range(3):
        A.audit("keyed_test", {"k": k})
    assert all(json.loads(l)["alg"] == "hmac-sha256" for l in C.AUDIT_LOG.read_text().splitlines())
    assert A.verify() == (True, 3)
    assert A.verify(b"key-two") == (False, 1)
    monkeypatch.setattr(C, "AUDIT_KEY", None)
    assert A.verify() == (False, 1)                       # a keyed chain does not pass as a plain one
    plain = tmp_path / "plain.jsonl"
    monkeypatch.setattr(C, "AUDIT_LOG", plain)
    A.audit("plain_test")
    assert A.verify() == (True, 1) and A.verify(b"key-one") == (False, 1)   # nor a plain one as keyed


# ---- S08 score run binds every receipt -------------------------------------------------------------------
def test_score_run_binds_all_receipts(built):
    import duckdb
    from socrix.pipeline import receipts_digest
    con = duckdb.connect(str(built["C"].DB_PATH), read_only=True)
    hashes = [r[0] for r in con.execute("SELECT sha256 FROM receipts").fetchall()]
    con.close()
    run = next(json.loads(l) for l in _lines() if json.loads(l)["event"] == "score_run")
    assert run["detail"]["receipts"] == len(hashes) > 3
    assert run["detail"]["receipts_digest"] == receipts_digest(hashes) == receipts_digest(list(reversed(hashes)))
    assert receipts_digest(hashes[1:]) != run["detail"]["receipts_digest"]


# ---- S09 keyed review-pack sampling -----------------------------------------------------------------------
def test_sampling_fixed_without_key_and_unpredictable_with_key(built):
    from socrix import prioritise as P
    from socrix.pipeline import sample_seeds
    seeds, info = sample_seeds(["A", "B"])
    assert seeds == {"A": 26157, "B": 26157} and info == {"mode": "fixed", "seed": 26157}
    s1, i1 = sample_seeds(["A", "B"], b"k")
    s2, i2 = sample_seeds(["A", "B"], b"k")
    assert i1["mode"] == "keyed" and i1["run_id"] != i2["run_id"] and s1 != s2 and s1["A"] != s1["B"]
    empty = pd.DataFrame(columns=["indicator", "name", "concern", "evidence"]).astype({"concern": float})
    alerts = [f"AL{k}" for k in range(500)]
    picks = lambda s: [i["alert_id"] for i in P.review_pack(empty, seed=s, all_alerts=alerts)["items"]]
    assert picks(s1["A"]) != picks(s2["A"]) and picks(26157) == picks(26157)
    run = next(json.loads(l) for l in _lines() if json.loads(l)["event"] == "score_run")
    assert run["detail"]["sampling"] == {"mode": "fixed", "seed": 26157}


# ---- S10 fixed reason codes, input never echoed -----------------------------------------------------------
@pytest.mark.parametrize("url,status,code", [
    ("/api/entity/%3Cscript%3Ealert(1)%3C!--", 404, "unknown_entity"),
    ("/api/entity/PWR-03/indicator/%3Cimg%20src%3Dx%3E", 404, "unknown_indicator"),
    ("/api/entity/PWR-03/indicator/EG-01/evidence?period=%3Csvg%3E", 404, "unknown_period"),
    ("/api/case/%3Cb%3Exss%3C%5Cb%3E", 404, "unknown_alert"),
    ("/api/lineage/%3Cb%3Exss%3C%5Cb%3E", 404, "unknown_alert"),
    ("/api/entity/PWR-03/indicator/EG-01/evidence?limit=%3Cscript%3E", 422, "invalid_parameter"),
    ("/no/such/%3Cscript%3E", 404, "not_found"),
])
def test_errors_use_fixed_codes(client, url, status, code):
    r = client.get(url)
    assert r.status_code == status and r.json()["code"] == code and set(r.json()) == {"code", "message"}
    assert "<" not in r.text and "script" not in r.text.lower() and "xss" not in r.text


def test_write_methods_get_a_fixed_code(client):
    r = client.post("/api/overview")
    assert r.status_code == 405 and r.json()["code"] == "method_not_allowed"


# ---- S11 embedded JSON cannot close its script element ----------------------------------------------------
def test_embedded_json_is_inert():
    from socrix.cli import embed_json
    data = {"note": "</script><!--<script>alert(1)</script>", "amp": "a&b>c"}
    s = embed_json(data)
    assert "<" not in s and ">" not in s and "&" not in s and json.loads(s) == data


def test_report_data_has_no_raw_angle_brackets(report):
    payload = report.split("window.SOCRIX_DATA=", 1)[1].split(";</script>", 1)[0]
    assert "<" not in payload and json.loads(payload)["/api/meta"]["engine"]


# ---- S12 crash-safe results write --------------------------------------------------------------------------
def test_atomic_write_keeps_old_file_on_crash(tmp_path, monkeypatch):
    from socrix import files
    target = tmp_path / "results.json"
    files.atomic_write_text(target, '{"v": 1}')
    def boom(fd):
        raise OSError("disk full")
    monkeypatch.setattr(files.os, "fsync", boom)
    with pytest.raises(OSError):
        files.atomic_write_text(target, '{"v": 2, "partial": ')
    assert json.loads(target.read_text()) == {"v": 1} and [p.name for p in tmp_path.iterdir()] == ["results.json"]


# ---- S14 demonstration key refused for non-synthetic data -------------------------------------------------
def _submission(root: Path, dataset):
    d = root / "2026-08" / "ORG-01"
    d.mkdir(parents=True)
    prof = dict(entity_id="ORG-01", sector="Power", size_band="Large", dialect="canonical")
    if dataset:
        prof["dataset"] = dataset
    (d / "profile.json").write_text(json.dumps(prof))
    return root


def test_demo_key_refuses_non_synthetic_data(tmp_path, monkeypatch, capsys):
    from socrix import cli, config as C, intake
    monkeypatch.setattr(C, "PSEUDONYM_KEY", C.DEMO_PSEUDONYM_KEY)
    db = tmp_path / "keep.duckdb"
    db.write_text("existing")
    for dataset in (None, "real", "SIMSOC-SYNTHETIC"):
        sub = _submission(tmp_path / f"s_{dataset}", dataset)
        with pytest.raises(intake.IntakeRefused) as err:
            intake.ingest(sub, db)
        assert err.value.code == "demo_key_with_non_synthetic_data"
    assert db.read_text() == "existing"                       # refused before anything was deleted
    with pytest.raises(SystemExit) as ex:
        cli.main(["ingest", "--submissions", str(tmp_path / "s_None")])
    assert ex.value.code == 2 and "demo_key_with_non_synthetic_data" in capsys.readouterr().err
    intake._check_key(_submission(tmp_path / "ok", "simsoc-synthetic"))     # synthetic data passes
    monkeypatch.setattr(C, "PSEUDONYM_KEY", b"private-key")
    intake._check_key(tmp_path / "s_None")                     # a private key passes


def test_simsoc_profiles_are_marked_synthetic(built):
    profiles = list(built["C"].SUBMISSIONS.glob("*/*/profile.json"))
    assert profiles and all(json.loads(p.read_text())["dataset"] == "simsoc-synthetic" for p in profiles)


def test_config_has_no_operator_wording():
    text = (ROOT / "socrix" / "config.py").read_text().lower()
    assert "deploy" + "ment" not in text and "held " + "by" not in text
