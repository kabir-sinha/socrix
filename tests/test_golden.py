"""Golden numbers: the demonstration run (SimSOC seed 26157) must give exactly these values. A change to
presentation, wording or packaging must not move any of them. When the method changes on purpose, rebuild
the file with SOCRIX_UPDATE_GOLDEN=1 and explain the difference in the commit. Also `socrix verify` (E1)."""
import json, os
import pytest
from socrix import golden as G


def test_golden_numbers(built):
    got = G.snapshot(built["results"], built["bench"])
    if os.environ.get("SOCRIX_UPDATE_GOLDEN") == "1":
        G.GOLDEN.write_text(json.dumps(got, indent=1, sort_keys=True) + "\n")
        pytest.skip("golden file rebuilt")
    diffs = G.diff(json.loads(G.GOLDEN.read_text()), got)
    assert not diffs, f"{len(diffs)} value(s) moved:\n" + "\n".join(diffs[:40])


def test_diff_reports_a_moved_value():
    want = {"a": {"sai": 53.5, "findings": ["EG-01"]}, "b": 1}
    got = {"a": {"sai": 53.6, "findings": ["EG-01"]}, "c": 1}
    assert G.diff(want, got) == ["/b: missing", "/c: unexpected", "/a/sai: golden 53.5, now 53.6"]
    assert G.count_fields(want) == 3


def test_verify_passes_and_prints_one_table(capsys):
    from socrix import cli
    with pytest.raises(SystemExit) as ex:
        cli.main(["verify"])
    out = capsys.readouterr().out
    assert ex.value.code == 0 and "socrix verify: PASS" in out
    f = json.loads((G.SOURCE / "socrix" / "facts.json").read_text())
    d, i = f["default_seed"], f["independent"]
    for check, result in (("Planted weaknesses detected", f"{d['detected']}/{d['planted']}"), ("False positives", "0"),
                          ("Independent re-implementation", f"{i['matched']}/{i['total']} rows match"),
                          ("Golden numbers (seed 26157)", "fields"), ("Audit chain (verification run)", "intact")):
        line = next(l for l in out.splitlines() if l.startswith(check))
        assert result in line and line.rstrip().endswith("PASS"), line


def test_verify_fails_when_a_golden_value_moves(tmp_path, monkeypatch, capsys):
    from socrix import cli
    want = json.loads(G.GOLDEN.read_text())
    want["entities"]["PWR-03"]["sai"] += 0.5
    bad = tmp_path / "golden.json"
    bad.write_text(json.dumps(want))
    monkeypatch.setattr(G, "GOLDEN", bad)
    monkeypatch.setattr(G.run, "__defaults__", (bad,))
    with pytest.raises(SystemExit) as ex:
        cli.main(["verify"])
    out = capsys.readouterr().out
    assert ex.value.code == 1 and "socrix verify: FAIL" in out
    assert next(l for l in out.splitlines() if l.startswith("Golden numbers")).rstrip().endswith("FAIL")


def test_verify_audit_only_keeps_the_old_check(built, capsys):
    from socrix import cli
    with pytest.raises(SystemExit) as ex:
        cli.main(["verify", "--audit"])
    assert ex.value.code == 0 and "Audit chain INTACT" in capsys.readouterr().out
