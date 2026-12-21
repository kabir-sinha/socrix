"""Golden numbers and `socrix verify`.

The demonstration run (SimSOC seed 26157) must always give the values in tests/golden/demo_seed_26157.json.
`socrix verify` reruns that demo in a temporary folder, compares it with the golden file, runs the independent
re-implementation (scripts/independent/) and checks the audit chains, then prints one PASS/FAIL table.
It needs a source checkout (the golden file and the independent scripts are not part of the installed package)."""
from __future__ import annotations
import json, math, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path
from . import config as C

SOURCE = Path(__file__).resolve().parent.parent
GOLDEN = SOURCE / "tests" / "golden" / "demo_seed_26157.json"
COMPARE = SOURCE / "scripts" / "independent" / "compare.py"
INDICATOR_FIELDS = ("status", "k", "n", "value", "median", "modz", "concern")
ENTITY_FIELDS = ("sai", "coverage", "findings", "rank_min", "rank_max", "p_rank1", "p_top3")
BENCH_FIELDS = ("planted", "detected", "missed", "false_positives", "clean_entity_false_positives", "missed_list", "fp_list")


def _r(v):
    return round(v, 6) if isinstance(v, float) and not math.isnan(v) else (None if isinstance(v, float) else v)


def snapshot(results: dict, bench: dict) -> dict:
    """Every published value of a run, rounded to 6 decimals: the content of the golden file."""
    ents = {}
    for e, x in sorted(results["entities"].items()):
        ents[e] = {f: _r(x[f]) for f in ENTITY_FIELDS}
        ents[e]["areas"] = {a: _r(v) for a, v in sorted(x["areas"].items())}
        ents[e]["trend"] = [[t["period"], _r(t["sai"]), t["n_findings"]] for t in x["trend"]]
        ents[e]["indicators"] = {i: {f: _r(d[f]) for f in INDICATOR_FIELDS} for i, d in sorted(x["indicators"].items())}
        ents[e]["review_pack"] = [[it["alert_id"], it["reason"]] for it in x["review_pack"]["items"]]
    snap = dict(counts=results["meta"]["counts"], latest=results["meta"]["latest"], entities=ents,
                benchmark={f: bench[f] for f in BENCH_FIELDS} | {"related": len(bench["related_list"])})
    return json.loads(json.dumps(snap))


def diff(want, got, path: str = "") -> list[str]:
    """Paths whose values differ between two snapshots."""
    if isinstance(want, dict) and isinstance(got, dict):
        out = [f"{path}/{k}: missing" for k in want if k not in got] + [f"{path}/{k}: unexpected" for k in got if k not in want]
        return out + [d for k in want if k in got for d in diff(want[k], got[k], f"{path}/{k}")]
    return [] if want == got else [f"{path}: golden {want!r}, now {got!r}"]


def count_fields(o) -> int:
    if isinstance(o, dict):
        return sum(count_fields(v) for v in o.values())
    return 1


def _audit_ok(env: dict) -> bool:
    out = subprocess.run([sys.executable, "-m", "socrix.cli", "verify", "--audit"], env=env, capture_output=True, text=True)
    return out.returncode == 0


def run(golden: Path = GOLDEN) -> tuple[list[tuple[str, str, str]], bool]:
    """Rerun the demo in a temporary SOCRIX_HOME and check it. Returns (rows, all_passed); a row is (check, result, status)."""
    if not golden.is_file() or not COMPARE.is_file():
        raise FileNotFoundError("socrix verify needs a source checkout (tests/golden and scripts/independent).")
    rows = []
    with tempfile.TemporaryDirectory(prefix="socrix_verify_") as tmp:
        home = Path(tmp)
        (home / "data" / "reference").mkdir(parents=True)
        for f in Path(C.REFERENCE).iterdir():
            if f.is_file():
                shutil.copy(f, home / "data" / "reference" / f.name)
        env = {k: v for k, v in os.environ.items() if not k.startswith("SOCRIX_")} | {
            "SOCRIX_HOME": str(home), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(SOURCE)}
        demo = subprocess.run([sys.executable, "-m", "socrix.cli", "demo"], env=env, cwd=home, capture_output=True, text=True)
        if demo.returncode != 0:
            return [("Demonstration run", "failed", "FAIL")], False
        results = json.loads((home / "data" / "results.json").read_text())
        bench = json.loads((home / "data" / "benchmark.json").read_text())
        rows.append(("Planted weaknesses detected", f"{bench['detected']}/{bench['planted']}",
                     "PASS" if bench["detected"] == bench["planted"] else "FAIL"))
        rows.append(("False positives", str(bench["false_positives"]), "PASS" if bench["false_positives"] == 0 else "FAIL"))
        rows.append(("Findings on clean entities", str(bench["clean_entity_false_positives"]),
                     "PASS" if bench["clean_entity_false_positives"] == 0 else "FAIL"))
        cmp = subprocess.run([sys.executable, str(COMPARE), str(home / "data")], env=env, cwd=home, capture_output=True, text=True)
        m = re.search(r"(\d+) rows compared", cmp.stdout)
        total = int(m.group(1)) if m else 0
        rows.append(("Independent re-implementation", f"{total if cmp.returncode == 0 else 0}/{total} rows match",
                     "PASS" if cmp.returncode == 0 and total else "FAIL"))
        want = json.loads(golden.read_text())
        moved = diff(want, snapshot(results, bench))
        n = count_fields(want)
        rows.append(("Golden numbers (seed 26157)", f"{n - len(moved)}/{n} fields", "PASS" if not moved else "FAIL"))
        chain = _audit_ok(env)
        rows.append(("Audit chain (verification run)", "intact" if chain else "broken", "PASS" if chain else "FAIL"))
    if C.AUDIT_LOG.exists():
        from .audit import verify
        ok, entries = verify()
        rows.append(("Audit chain (this folder)", f"{'intact' if ok else 'broken'}, {entries} entries", "PASS" if ok else "FAIL"))
    return rows, all(r[2] == "PASS" for r in rows)


def table(rows: list[tuple[str, str, str]]) -> str:
    w = [max(len(r[i]) for r in rows + [("Check", "Result", "Status")]) for i in range(3)]
    line = lambda r: f"{r[0]:<{w[0]}}  {r[1]:<{w[1]}}  {r[2]}"
    return "\n".join([line(("Check", "Result", "Status")), line(("-" * w[0], "-" * w[1], "-" * w[2]))] + [line(r) for r in rows])
