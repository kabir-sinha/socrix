"""Golden numbers: the demonstration run (SimSOC seed 26157) must give exactly these values. A change to
presentation, wording or packaging must not move any of them. When the method changes on purpose, rebuild
the file with SOCRIX_UPDATE_GOLDEN=1 and explain the difference in the commit."""
import json, math, os
from pathlib import Path
import pytest

GOLDEN = Path(__file__).resolve().parent / "golden" / "demo_seed_26157.json"
INDICATOR_FIELDS = ("status", "k", "n", "value", "median", "modz", "concern")
ENTITY_FIELDS = ("sai", "coverage", "findings", "rank_min", "rank_max", "p_rank1", "p_top3")
BENCH_FIELDS = ("planted", "detected", "missed", "false_positives", "clean_entity_false_positives", "missed_list", "fp_list")


def _r(v):
    return round(v, 6) if isinstance(v, float) and not math.isnan(v) else (None if isinstance(v, float) else v)


def snapshot(results: dict, bench: dict) -> dict:
    ents = {}
    for e, x in sorted(results["entities"].items()):
        ents[e] = {f: _r(x[f]) for f in ENTITY_FIELDS}
        ents[e]["areas"] = {a: _r(v) for a, v in sorted(x["areas"].items())}
        ents[e]["trend"] = [[t["period"], _r(t["sai"]), t["n_findings"]] for t in x["trend"]]
        ents[e]["indicators"] = {i: {f: _r(d[f]) for f in INDICATOR_FIELDS} for i, d in sorted(x["indicators"].items())}
        ents[e]["review_pack"] = [[it["alert_id"], it["reason"]] for it in x["review_pack"]["items"]]
    return dict(counts=results["meta"]["counts"], latest=results["meta"]["latest"], entities=ents,
                benchmark={f: bench[f] for f in BENCH_FIELDS} | {"related": len(bench["related_list"])})


def _diff(want, got, path=""):
    if isinstance(want, dict) and isinstance(got, dict):
        out = [f"{path}/{k}: missing" for k in want if k not in got] + [f"{path}/{k}: unexpected" for k in got if k not in want]
        return out + [d for k in want if k in got for d in _diff(want[k], got[k], f"{path}/{k}")]
    return [] if want == got else [f"{path}: golden {want!r}, now {got!r}"]


def test_golden_numbers(built):
    got = json.loads(json.dumps(snapshot(built["results"], built["bench"])))
    if os.environ.get("SOCRIX_UPDATE_GOLDEN") == "1":
        GOLDEN.write_text(json.dumps(got, indent=1, sort_keys=True) + "\n")
        pytest.skip("golden file rebuilt")
    diffs = _diff(json.loads(GOLDEN.read_text()), got)
    assert not diffs, f"{len(diffs)} value(s) moved:\n" + "\n".join(diffs[:40])
