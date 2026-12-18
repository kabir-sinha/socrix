"""Release items: evidence snapshot (F01), version (F02), dashboard wording and number format (F03)."""
import hashlib, json, re, subprocess, sys, tomllib
from pathlib import Path
import duckdb
import pytest

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "socrix" / "web"
APP_JS = (WEB / "app.js").read_text()
INDEX = (WEB / "index.html").read_text()


# ---- F01 evidence snapshot -----------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def snapshot(built, tmp_path_factory):
    from socrix.audit import head
    from socrix.cli import export_evidence
    before = head()["entries"]
    out = export_evidence(tmp_path_factory.mktemp("ev") / "evidence")
    return out, before


def test_manifest_hashes_match_files(snapshot):
    out, _ = snapshot
    m = json.loads((out / "manifest.json").read_text())
    names = sorted(p.name for p in out.iterdir())
    assert names == sorted([f["file"] for f in m["files"]] + ["manifest.json", "SHA256SUMS"])
    for f in m["files"]:
        data = (out / f["file"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == f["sha256"] and len(data) == f["bytes"]
    sums = (out / "SHA256SUMS").read_text().splitlines()
    assert sums == [f"{f['sha256']}  {f['file']}" for f in m["files"]]


def test_parquet_matches_the_store(snapshot, built):
    from socrix.cli import EVIDENCE_TABLES
    out, _ = snapshot
    m = {f["table"]: f for f in json.loads((out / "manifest.json").read_text())["files"]}
    assert set(m) == set(EVIDENCE_TABLES)
    con = duckdb.connect(str(built["C"].DB_PATH), read_only=True)
    try:
        for t in EVIDENCE_TABLES:
            n_store = con.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
            n_file = con.execute(f"SELECT count(*) FROM read_parquet('{out / (t + '.parquet')}')").fetchone()[0]
            assert n_store == n_file == m[t]["rows"], t
        diff = con.execute(f"""SELECT count(*) FROM (SELECT alert_id, severity, disposition FROM alerts
                               EXCEPT SELECT alert_id, severity, disposition FROM read_parquet('{out / 'alerts.parquet'}'))""").fetchone()[0]
        assert diff == 0
    finally:
        con.close()


def test_snapshot_is_audit_logged_and_stamped(snapshot, built):
    from socrix.audit import head, verify
    out, before = snapshot
    m = json.loads((out / "manifest.json").read_text())
    assert m["stamp"] == built["results"]["meta"]["stamp"] and m["engine"] == "1.0.0"
    entries = [json.loads(l) for l in built["C"].AUDIT_LOG.read_text().splitlines() if l.strip()]
    ev = [e for e in entries if e["event"] == "evidence_export"]
    assert ev and ev[-1]["detail"]["manifest_sha256"] == hashlib.sha256((out / "manifest.json").read_bytes()).hexdigest()
    assert ev[-1]["detail"]["folder"] == "evidence" and str(out.parent) not in json.dumps(ev[-1])   # no full path logged
    assert head()["entries"] > before and verify()[0]


def test_snapshot_refuses_a_folder_with_files(built, tmp_path, capsys):
    from socrix import cli
    (tmp_path / "keep.txt").write_text("x")
    with pytest.raises(cli.ExportRefused):
        cli.export_evidence(tmp_path)
    with pytest.raises(SystemExit) as ex:
        cli.main(["export", "--evidence", str(tmp_path)])
    assert ex.value.code == 2 and "evidence_dir_not_empty" in capsys.readouterr().err
    assert sorted(p.name for p in tmp_path.iterdir()) == ["keep.txt"]


# ---- F02 version ---------------------------------------------------------------------------------------------
def test_version_is_one_point_zero():
    import socrix
    from socrix import config as C
    py = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert py["version"] == socrix.__version__ == C.ENGINE_VERSION == "1.0.0"
    assert py["requires-python"] == ">=3.12"


def test_api_reports_the_version(built):
    from fastapi.testclient import TestClient
    from socrix.api import app
    assert TestClient(app, base_url="http://127.0.0.1").get("/api/meta").json()["engine"] == "1.0.0"


# ---- F03 dashboard wording ------------------------------------------------------------------------------------
NOTE = "Demonstration dataset (SimSOC, synthetic). Not data from any real organisation."


def test_one_synthetic_data_note():
    assert APP_JS.count(NOTE) == 1                                       # defined once in SITE
    assert APP_JS.count("${esc(SITE.disclosure)}") == 2                  # screen footer + print footer
    css = (WEB / "style.css").read_text()
    printed = css[css.index("@media print"):]
    assert re.search(r"\.foot\b[^{]*\{\s*display:\s*none", printed)        # the screen footer is not printed
    assert not re.search(r"(?i)demonstration dataset[:(]", APP_JS.replace(NOTE, ""))


def test_affiliation_wording():
    assert "Built for SIH26157 (problem statement from NTRO/NCIIPC)" in APP_JS
    assert "Not affiliated with or endorsed by NTRO, NCIIPC or MITRE." in APP_JS
    # split literals: no tracked file contains a banned phrase whole
    patterns = (r"\bfor " + "NCIIPC\\b", "Government of " + "India", r"(?i)\bdeploy" + r"ed\b", r"(?i)\boffic" + r"ial\b",
              "UX" + "4G", "NCIIPC " + "look")
    for banned in patterns:
        assert not re.search(banned, APP_JS + INDEX), banned


def test_international_number_format():
    assert '<html lang="en-GB">' in INDEX and "en-IN" not in APP_JS + INDEX
    line = next(l for l in APP_JS.splitlines() if l.startswith("const fmtInt ="))
    if not __import__("shutil").which("node"):
        pytest.skip("node not installed")
    out = subprocess.run(["node", "-e", line.split("//")[0] + "; const nil = (v) => v == null; process.stdout.write(fmtInt(127452))"],
                         capture_output=True, text=True).stdout
    assert out == "127,452"


def test_external_links_carry_noopener():
    for m in re.finditer(r"<a\b[^>]*\bhref=\"(https?:)?//[^\"]*\"[^>]*>", APP_JS + INDEX):
        assert 'rel="noopener noreferrer"' in m.group(0), m.group(0)
    assert 'target="_blank"' not in APP_JS + INDEX or all(
        'rel="noopener noreferrer"' in m.group(0) for m in re.finditer(r"<a\b[^>]*target=\"_blank\"[^>]*>", APP_JS + INDEX))


def test_privacy_page():
    assert '["privacy", "Privacy", "#/privacy"]' in APP_JS and 'p[0] === "privacy"' in APP_JS
    body = APP_JS[APP_JS.index("function viewPrivacy()"):APP_JS.index("/* ---------- theme toggle")]
    assert "socrix-theme" in body and "GitHub, which may log visitor IP addresses" in body and "no requests to other sites" in body
    assert NOTE not in body                                              # the note stays in the footer only


def test_accessibility_claim_is_an_aim():
    assert APP_JS.lower().count("aims to meet wcag 2.2 aa") == 2          # trust list and privacy page
    assert "WCAG 2 A/AA" not in APP_JS and "0 automated" not in APP_JS


def test_theme_key_is_the_only_stored_item():
    keys = set(re.findall(r"localStorage\.(?:setItem|getItem)\(\s*\"([^\"]+)\"", APP_JS + INDEX))
    assert keys == {"socrix-theme"} and "document.cookie" not in APP_JS and "sessionStorage" not in APP_JS


def test_no_tracked_file_says_proto_type():
    """The writing standard bans the word; ATT&CK reference data (third-party text) is exempt."""
    word = "proto" + "type"
    files = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout.decode().split("\0")
    hits = [f for f in files if f and not f.startswith("data/reference/") and (ROOT / f).is_file()
            and word in (ROOT / f).read_bytes().decode("utf-8", "ignore").lower()]
    assert hits == []
