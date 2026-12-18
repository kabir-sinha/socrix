"""Tests run the real pipeline once in an isolated SOCRIX_HOME (never touches ./data).
TZ is set to Canada/Newfoundland on purpose: a host time zone given by a legacy alias name, which reproduces the DuckDB time zone failure seen during the build."""
import os, shutil
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.hookimpl(trylast=True)          # after pytest's own tmp_path set-up; before any test module imports socrix
def pytest_configure(config):
    home = config._tmp_path_factory.mktemp("socrix_home", numbered=True)
    (home / "data" / "reference").mkdir(parents=True)
    for f in (ROOT / "data" / "reference").iterdir():
        shutil.copy(f, home / "data" / "reference" / f.name)
    os.environ["SOCRIX_HOME"] = str(home)
    os.environ["TZ"] = "Canada/Newfoundland"
    os.environ["SOCRIX_PSEUDONYM_KEY"] = "test-key"


def pytest_collection_modifyitems(session, config, items):
    config.socrix_collected = len(items)     # read by the facts test (C07)


@pytest.fixture(scope="session")
def built():
    from socrix import config as C, simsoc, intake, pipeline, benchmark
    simsoc.generate(C.SUBMISSIONS, seed=C.RANDOM_SEED)
    summary = intake.ingest(C.SUBMISSIONS, C.DB_PATH)
    results = pipeline.run(C.DB_PATH)
    bench = benchmark.run(C.DB_PATH, C.DATA / "ground_truth.json")
    return dict(summary=summary, results=results, bench=bench, C=C)
