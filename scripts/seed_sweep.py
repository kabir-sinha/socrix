"""Robustness: regenerate SimSOC with N different seeds and benchmark each, every seed in its own
SOCRIX_HOME inside one temporary folder (system temp dir) that is removed at the end.
Usage: python scripts/seed_sweep.py [seed ...]   (default seeds 1-5)"""
import importlib, os, shutil, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
MODULES = ("config", "attack", "audit", "files", "simsoc", "intake", "indicators", "scoring", "prioritise", "pipeline", "benchmark")


def run_seed(home: Path, seed: int) -> dict:
    (home / "data" / "reference").mkdir(parents=True)
    for f in (ROOT / "data" / "reference").iterdir():
        shutil.copy(f, home / "data" / "reference" / f.name)
    os.environ["SOCRIX_HOME"] = str(home)
    mods = {name: importlib.reload(importlib.import_module(f"socrix.{name}")) for name in MODULES}
    C = mods["config"]
    mods["simsoc"].generate(C.SUBMISSIONS, seed=seed)
    mods["intake"].ingest(C.SUBMISSIONS, C.DB_PATH)
    mods["pipeline"].run(C.DB_PATH)
    return mods["benchmark"].run(C.DB_PATH, C.DATA / "ground_truth.json")


def main(seeds: list[int]) -> None:
    rows = []
    with tempfile.TemporaryDirectory(prefix="socrix_sweep_") as base:
        for s in seeds:
            b = run_seed(Path(base) / str(s), s)
            rows.append((b["detected"], b["planted"], b["false_positives"]))
            print(s, f"recall {b['detected']}/{b['planted']}", f"FP {b['false_positives']} (clean {b['clean_entity_false_positives']})",
                  "missed:", b["missed_list"], "fp:", b["fp_list"], flush=True)
    det, plant, fp = (sum(r[k] for r in rows) for k in range(3))
    print(f"TOTAL recall {det}/{plant} = {det / plant:.1%}; FP {fp}; precision {det / (det + fp):.1%}")


if __name__ == "__main__":
    main([int(s) for s in sys.argv[1:]] or [1, 2, 3, 4, 5])
