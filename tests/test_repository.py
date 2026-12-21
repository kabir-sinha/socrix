"""Repository hygiene: CI and Dependabot configuration, .gitignore, reference-data source record, problem
statement mapping and the release documents."""
import hashlib, json, re
from pathlib import Path
import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WF_DIR = ROOT / ".github" / "workflows"
CI_TEXT = (WF_DIR / "ci.yml").read_text()
CI = yaml.safe_load(CI_TEXT)
SHA_PIN = re.compile(r"[a-z0-9-]+/[a-z0-9-]+@[0-9a-f]{40}")


# ---- I01 CI ---------------------------------------------------------------------------------------------------
def test_only_the_new_workflows_exist():
    assert sorted(p.name for p in WF_DIR.iterdir()) == ["ci.yml", "pages.yml"]


def test_ci_triggers_and_permissions():
    on = CI.get("on", CI.get(True))
    assert set(on) == {"push", "pull_request", "schedule", "workflow_dispatch"} and on["push"] == {"branches": ["main"]}
    assert CI["permissions"] == {}
    for name, job in CI["jobs"].items():
        assert job["permissions"] == {"contents": "read"}, name


def test_ci_actions_pinned_and_checkout_without_credentials():
    uses = re.findall(r"uses:\s*(\S+)(.*)", CI_TEXT)
    assert uses
    for ref, comment in uses:
        assert SHA_PIN.fullmatch(ref) and re.search(r"# v\d+\.\d+\.\d+", comment), ref
    for name, job in CI["jobs"].items():
        co = next(s for s in job["steps"] if s.get("uses", "").startswith("actions/checkout@"))
        assert co["with"]["persist-credentials"] is False, name


def test_ci_tests_on_oldest_and_newest_python_with_hash_pinned_installs():
    job = CI["jobs"]["test"]
    assert job["strategy"]["matrix"]["python-version"] == ["3.12", "3.15"]
    run = "\n".join(s.get("run", "") for s in job["steps"])
    assert "--require-hashes -r requirements/ci.txt" in run and "-p no:cacheprovider" in run
    assert "pip_audit --strict --disable-pip --require-hashes -r requirements/ci.txt" in run


def test_ci_privacy_scans_cover_own_commits_and_full_history():
    guard = "\n".join(s.get("run", "") for s in CI["jobs"]["privacy-guard"]["steps"])
    assert "privacy_guard.py tree" in guard and 'commits --from "$FROM" --to HEAD' in guard and "privacy_guard.py history" in guard
    assert "git merge-base" in guard
    leaks = CI["jobs"]["gitleaks"]
    run = "\n".join(s.get("run", "") for s in leaks["steps"])
    assert "github.com/zricethezav/gitleaks/v8@83d9cd684c87d95d656c1458ef04895a7f1cbd8e" in run   # v8.30.1 tag commit
    assert '--log-opts="$FROM..HEAD"' in run and '[ -z "${FROM//0/}" ]' in run                # range, and root-commit handling
    for job in ("privacy-guard", "gitleaks"):
        co = next(s for s in CI["jobs"][job]["steps"] if s.get("uses", "").startswith("actions/checkout@"))
        assert co["with"]["fetch-depth"] == 0
    on = CI.get("on", CI.get(True))
    assert on["schedule"] == [{"cron": "17 3 * * 1"}]


def test_ci_uses_only_the_privacy_terms_secret():
    assert set(re.findall(r"secrets\.([A-Z_]+)", CI_TEXT)) == {"PRIVACY_TERMS"}


# ---- I02 Dependabot -------------------------------------------------------------------------------------------
def test_dependabot_weekly_for_pip_and_actions():
    d = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text())
    assert d["version"] == 2
    assert {(u["package-ecosystem"], u["schedule"]["interval"]) for u in d["updates"]} == {("pip", "weekly"), ("github-actions", "weekly")}


# ---- I03 .gitignore -------------------------------------------------------------------------------------------
def test_gitignore_lists_only_generated_and_private_files():
    entries = [l for l in (ROOT / ".gitignore").read_text().splitlines() if l and not l.startswith("#")]
    assert entries == [".venv/", "__pycache__/", "*.pyc", "*.egg-info/", "build/", "dist/", ".pytest_cache/",
                       "data/*", "!data/reference/", "*.duckdb", "_site/", "*.local", ".DS_Store"]


# ---- D03 source record and problem-statement mapping ----------------------------------------------------------
def test_source_record_matches_the_reference_and_its_build_script():
    src = (ROOT / "data" / "reference" / "SOURCE.md").read_text()
    build = (ROOT / "scripts" / "build_attack_ref.py").read_text()
    ref_path = ROOT / "data" / "reference" / "attack_ref_v20_1.json"
    ref = json.loads(ref_path.read_text())
    commit = re.search(r'TAG_COMMIT = "([0-9a-f]{40})"', build).group(1)
    bundle = re.search(r'BUNDLE_SHA256 = "([0-9a-f]{64})"', build).group(1)
    assert commit in src and bundle in src and ref["source_sha256"] == bundle
    assert hashlib.sha256(ref_path.read_bytes()).hexdigest() in src
    subs = sum("." in t["id"] for t in ref["techniques"])
    assert f"{len(ref['tactics'])} tactics, {len(ref['techniques'])} techniques and sub-techniques, {len(ref['data_components'])} data components" in src
    assert subs > 0 and "terms-of-use" in src and "Retrieved | 20" in src


def test_mapping_covers_every_indicator_with_its_brief_reference():
    import yaml as y
    cat = y.safe_load((ROOT / "socrix" / "catalogue.yaml").read_text())
    text = (ROOT / "docs" / "PS_MAPPING.md").read_text()
    for iid, meta in cat.items():
        assert re.search(rf"\| {re.escape(meta['brief'])} \| {iid} ", text), iid
        assert re.search(rf"\| {re.escape(meta['area'])} \|[^\n]*{iid}", text), iid


def test_mapping_paths_exist():
    text = (ROOT / "docs" / "PS_MAPPING.md").read_text()
    for p in re.findall(r"`((?:socrix|scripts|data)/[^`]+)`", text):
        assert (ROOT / p).exists(), p


# ---- D02 release documents ------------------------------------------------------------------------------------
README = (ROOT / "README.md").read_text()
PENDING = set()                                                          # every README link resolves
PLACEHOLDERS = {"{{9}}", "{{ALERTS_16}}", "{{WORKFLOW_16}}", "{{T16}}", "{{T48}}", "{{MEM48}}", "{{61}}"}   # filled in Batch 7
DOC_PLACEHOLDERS = {
    "docs/ARCHITECTURE.md": {"{{ALERTS_16}}", "{{WORKFLOW_16}}", "{{T16}}", "{{T48}}", "{{MEM48}}"},
    "docs/VALIDATION.md": {"{{ALERTS_16}}", "{{WORKFLOW_16}}", "{{T16}}", "{{T48}}", "{{T48_RUNS}}", "{{MEM16}}", "{{MEM48}}",
                           "{{MEM48_SCORE}}", "{{DEMO16}}", "{{RUN_DATE}}", "{{AXE_VERSION}}", "{{AXE_VIEWS}}",
                           "{{AXE_VIOLATIONS}}", "{{AXE_DATE}}", "{{KEYBOARD_RESULT}}"},
}


def test_readme_local_links_resolve():
    links = {l.split("#")[0] for l in re.findall(r"\]\(([^)]+)\)", README) if not re.match(r"https?:", l)}
    missing = {l for l in links if l and not (ROOT / l).exists()}
    assert missing <= PENDING, missing


def test_placeholders_are_only_the_batch_7_values():
    assert set(re.findall(r"\{\{[^}]*\}\}", README)) == PLACEHOLDERS
    for f in ("CHANGELOG.md", "CITATION.cff"):
        assert set(re.findall(r"\{\{[^}]*\}\}", (ROOT / f).read_text())) == {"{{RELEASE_DATE}}"}
    for f, want in DOC_PLACEHOLDERS.items():
        assert set(re.findall(r"\{\{[^}]*\}\}", (ROOT / f).read_text())) == want, f
    for f in ("NOTICE", "SECURITY.md", "docs/privacy.md", "docs/PS_MAPPING.md", "data/reference/SOURCE.md", "LICENSE"):
        assert "{{" not in (ROOT / f).read_text(), f
    assert "<!-- DRAFT" not in README


def test_readme_wording():
    note = "Demonstration dataset (SimSOC, synthetic). Not data from any real organisation."
    assert README.count(note) == 1
    assert "problem statement from NTRO/NCIIPC" in README and "Not affiliated with or endorsed by NTRO, NCIIPC or MITRE." in README
    assert "actions/workflows/ci.yml/badge.svg" in README and "tests.yml" not in README


def test_citation_and_changelog():
    import socrix
    cff = yaml.safe_load((ROOT / "CITATION.cff").read_text())
    assert cff["version"] == socrix.__version__ and cff["license"] == "Apache-2.0" and cff["cff-version"] == "1.2.0"
    log = (ROOT / "CHANGELOG.md").read_text()
    assert "## [1.0.0] — {{RELEASE_DATE}}" in log and "[1.0.0]: https://github.com/kabir-sinha/socrix/releases/tag/v1.0.0" in log
    assert "Keep a Changelog" in log


def test_security_policy_matches_the_hooks():
    sec = (ROOT / "SECURITY.md").read_text()
    hooks = " ".join(p.read_text() for p in (ROOT / ".githooks").iterdir())
    assert "gitleaks" not in hooks and "the privacy check also runs in the local git hooks" in sec


# ---- L01 licence ------------------------------------------------------------------------------------------------
def test_licence_is_the_apache_text():
    data = (ROOT / "LICENSE").read_bytes()
    assert hashlib.sha256(data).hexdigest() == "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"   # apache.org, 2026-12-18
    assert b"Apache License" in data and b"Version 2.0, January 2004" in data


# ---- I01 constraints ------------------------------------------------------------------------------------------------
def test_constraints_are_fully_hash_pinned():
    text = (ROOT / "requirements" / "ci.txt").read_text()
    reqs = re.findall(r"^([a-z0-9._-]+)==([^\s;]+)", text, flags=re.M)
    blocks = re.split(r"\n(?=[a-z0-9._-]+==)", text.strip())
    assert len(reqs) >= 40 and all("--hash=sha256:" in b for b in blocks if "==" in b)
    names = {n for n, _ in reqs}
    assert {"pandas", "numpy", "duckdb", "fastapi", "uvicorn", "pytest", "httpx", "scipy", "pip-audit", "setuptools"} <= names
    assert "pytz" not in names and "{{" not in text and "socrix" not in names


# ---- D04 docs edits ---------------------------------------------------------------------------------------------------
def test_validation_issue_numbers_run_without_gaps():
    nums = [int(n) for n in re.findall(r"^\| (\d+) \|", (ROOT / "docs" / "VALIDATION.md").read_text(), flags=re.M)]
    assert nums == list(range(1, len(nums) + 1))


def test_docs_use_international_numbers_and_no_stale_claims():
    for f in ("docs/ARCHITECTURE.md", "docs/VALIDATION.md", "README.md"):
        t = (ROOT / f).read_text()
        assert not re.search(r"\b\d{1,2},\d{2},\d{3}\b", t), f            # 1,27,452 style grouping
        for stale in ("43 additional clean", "under 1 GB", "0.999 GB", "held by", "WCAG 2 A/AA", "docs/ui/"):
            assert stale not in t, (f, stale)


# ---- E2 how to evaluate -----------------------------------------------------------------------------------------------
def test_how_to_evaluate_uses_facts():
    f = json.loads((ROOT / "socrix" / "facts.json").read_text())
    sec = README.split("## How to evaluate", 1)[1].split("\n## ", 1)[0]
    rows = [l.split("|")[1].strip() for l in sec.splitlines() if l.startswith("| ") and "---" not in l][1:]
    assert rows == ["Novelty", "Complexity", "Feasibility", "Explainability", "Scalability", "User experience"]
    d, i, sc = f["default_seed"], f["independent"], f["scale"]
    for fact in (f"{d['detected']} of {d['planted']}", f"{d['false_positives']} false positives",
                 f"{i['matched']} of {i['total']}", f"{sc['alerts']:,}", f"{sc['workflow_rows']:,}", f"({sc['entities']} entities)",
                 f"{f['catalogue']['indicators']} indicators"):
        assert fact in sec, fact


def test_quick_start_ends_with_verify():
    block = README.split("## Quick start", 1)[1].split("```", 2)[1]
    assert [l for l in block.splitlines() if l.strip()][-1].startswith("socrix verify")


# ---- D05 screenshot -----------------------------------------------------------------------------------------------
def test_one_vp8_only_webp_screenshot():
    shots = sorted(p.name for p in (ROOT / "docs" / "screenshots").iterdir())
    assert shots == ["socrix_overview.webp"]
    data = (ROOT / "docs" / "screenshots" / "socrix_overview.webp").read_bytes()
    assert data[:4] == b"RIFF" and data[8:12] == b"WEBP" and int.from_bytes(data[4:8], "little") == len(data) - 8
    chunks, i = [], 12
    while i < len(data):
        size = int.from_bytes(data[i + 4:i + 8], "little")
        chunks.append(data[i:i + 4])
        i += 8 + size + (size & 1)
    assert chunks == [b"VP8 "]                                         # image data only: no EXIF, XMP, ICC or C2PA chunk
