"""GitHub Pages demonstration: site export (G01), the static-site checker with planted defects (G02)
and the Pages workflow's pins and permissions (G03)."""
import importlib.util, re, shutil, stat
from pathlib import Path
import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("check_static_site", ROOT / "scripts" / "check_static_site.py")
CHK = importlib.util.module_from_spec(spec)
spec.loader.exec_module(CHK)


@pytest.fixture(scope="module")
def site(built, tmp_path_factory):
    from socrix.cli import export_site
    return export_site(tmp_path_factory.mktemp("site") / "_site")


def _copy(site, tmp_path):
    dst = tmp_path / "s"
    shutil.copytree(site, dst)
    return dst


# ---- G01 site export --------------------------------------------------------------------------------------------
def test_site_has_only_the_report_and_404(site):
    assert sorted(p.name for p in site.iterdir()) == ["404.html", "index.html"]
    for p in site.iterdir():
        assert stat.S_IMODE(p.stat().st_mode) == 0o644


def test_index_is_the_report_without_notes(site):
    html = (site / "index.html").read_text()
    assert html.split("<head>\n", 1)[1].startswith('<meta http-equiv="Content-Security-Policy"')
    assert "window.SOCRIX_DATA=" in html and '"note":' not in html and "sourceMappingURL" not in html


def test_404_links_back_and_runs_no_script(site):
    html = (site / "404.html").read_text()
    assert 'href="/socrix/"' in html and "<script" not in html
    assert html.split("<head>\n", 1)[1].startswith('<meta http-equiv="Content-Security-Policy"')
    assert '<meta name="referrer" content="no-referrer">' in html


def test_site_export_refuses_a_folder_with_files(built, tmp_path):
    from socrix.cli import ExportRefused, export_site
    (tmp_path / "old.html").write_text("x")
    with pytest.raises(ExportRefused):
        export_site(tmp_path)


# ---- G02 checker ------------------------------------------------------------------------------------------------
def test_checker_passes_the_real_site(site):
    assert CHK.check_site(site) == []
    assert CHK.main([str(site)]) == 0


def _plant(path: Path, old: str, new: str):
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new, 1))


USERS = "Us" + "ers"
DEFECTS = [
    ("unexpected_file", lambda s: (s / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n")),
    ("unexpected_file", lambda s: (s / "app.js.map").write_text("{}")),
    ("csp_not_first", lambda s: _plant(s / "index.html", "<head>\n", '<head>\n<meta name="generator" content="x">\n')),
    ("csp_weak", lambda s: _plant(s / "index.html", "connect-src 'none'", "connect-src https://cdn.example")),
    ("csp_hash_mismatch", lambda s: _plant(s / "index.html", "window.SOCRIX_DATA=", "window.SOCRIX_DATA_X=1;window.SOCRIX_DATA=")),
    ("no_referrer_policy", lambda s: _plant(s / "index.html", '<meta name="referrer" content="no-referrer">', "")),
    ("external_reference", lambda s: _plant(s / "index.html", "</body>", '<img src="//cdn.example/x.gif"></body>')),
    ("unexpected_url", lambda s: _plant(s / "index.html", "</body>", "<p>see https://example.org/page</p></body>")),
    ("local_api_reference", lambda s: _plant(s / "index.html", "</body>", "<p>localhost:8157/api/meta</p></body>")),
    ("home_path", lambda s: _plant(s / "index.html", "</body>", f"<p>/{USERS}/someone/socrix/data</p></body>")),
    ("source_map", lambda s: _plant(s / "index.html", "</script>", "//# sourceMappingURL=app.js.map\n</script>")),
    ("external_favicon", lambda s: _plant(s / "index.html", 'href="data:image/svg+xml,', 'href="favicon.ico?')),
    ("webfont", lambda s: _plant(s / "404.html", "<style>", "<style>@font-face{font-family:x;src:url(data:font/woff2;base64,AA)}")),
    ("long_dash", lambda s: _plant(s / "404.html", "Page not found - ", "Page not found \u2014 ")),
    ("long_dash", lambda s: _plant(s / "index.html", '"/api/overview":', '"x":"a \\u2013 b","/api/overview":')),
    ("missing_404", lambda s: (s / "404.html").unlink()),
    ("missing_404", lambda s: _plant(s / "404.html", 'href="/socrix/"', 'href="/"')),
]


@pytest.mark.parametrize("code,plant", DEFECTS, ids=[f"{c}-{k}" for k, (c, _) in enumerate(DEFECTS)])
def test_checker_catches_planted_defects(site, tmp_path, code, plant, capsys):
    s = _copy(site, tmp_path)
    plant(s)
    codes = [c for c, _ in CHK.check_site(s)]
    assert code in codes
    assert CHK.main([str(s)]) == 1 and "FAILED" in capsys.readouterr().out


def test_checker_private_terms_fail_closed(site, tmp_path, monkeypatch):
    s = _copy(site, tmp_path)
    import sys
    sys.path.insert(0, str(ROOT / "scripts"))
    import privacy_guard as G
    monkeypatch.setattr(G, "load_terms", lambda root: [])
    assert CHK.private_checks(s) == [("terms_missing", "no private term list")]
    monkeypatch.setattr(G, "load_terms", lambda root: [re.compile("zq" + "xv-planted", re.I)])
    monkeypatch.setattr(G, "load_denylist", lambda root: ())
    monkeypatch.setattr(G, "load_local_identity", lambda: {})
    assert CHK.private_checks(s) == []
    _plant(s / "index.html", "</body>", "<p>ZQ" + "XV-planted</p></body>")
    assert CHK.private_checks(s) == [("private_term", "index.html: term #1")]


# ---- G03 workflow -------------------------------------------------------------------------------------------------
WF = yaml.safe_load((ROOT / ".github" / "workflows" / "pages.yml").read_text())
WF_TEXT = (ROOT / ".github" / "workflows" / "pages.yml").read_text()


def test_workflow_triggers_and_default_permissions():
    on = WF.get("on", WF.get(True))                                  # YAML 1.1 reads the key "on" as True
    assert on["push"] == {"branches": ["main"]} and "pull_request" not in on
    assert WF["permissions"] == {} and WF["concurrency"]["cancel-in-progress"] is False


def test_every_action_is_pinned_by_full_sha():
    uses = re.findall(r"uses:\s*(\S+)(.*)", WF_TEXT)
    assert len(uses) == 4
    for ref, comment in uses:
        assert re.fullmatch(r"actions/[a-z-]+@[0-9a-f]{40}", ref), ref
        assert re.search(r"# v\d+\.\d+\.\d+", comment), ref


def test_jobs_get_only_what_they_need():
    build, deploy = WF["jobs"]["build"], WF["jobs"]["deploy"]
    assert build["permissions"] == {"contents": "read"}
    assert deploy["permissions"] == {"pages": "write", "id-token": "write"}
    assert deploy["environment"]["name"] == "github-pages" and deploy["if"] == "github.ref == 'refs/heads/main'"
    checkout = build["steps"][0]
    assert checkout["uses"].startswith("actions/checkout@") and checkout["with"]["persist-credentials"] is False
    assert "secrets" not in str(deploy)                              # the Pages environment holds no secrets


def test_build_checks_the_site_before_upload():
    names = [s.get("name", s.get("uses", "")) for s in WF["jobs"]["build"]["steps"]]
    check = next(i for i, s in enumerate(WF["jobs"]["build"]["steps"]) if "check_static_site.py" in s.get("run", ""))
    upload = next(i for i, n in enumerate(names) if n.startswith("actions/upload-pages-artifact@"))
    assert check < upload
    step = WF["jobs"]["build"]["steps"][check]
    assert "--private-terms" in step["run"] and "--base /socrix/" in step["run"]
    assert "--require-hashes" in WF_TEXT
