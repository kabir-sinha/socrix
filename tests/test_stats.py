import math
from socrix import stats as S


def test_wilson_known_value():            # 9/11 -> 0.523 (published worked example)
    assert round(S.wilson_lower(9, 11), 3) == 0.523


def test_wilson_edges():
    assert math.isnan(S.wilson_lower(0, 0))
    assert S.wilson_lower(0, 10) == 0.0
    assert 0 < S.wilson_lower(10, 10) < 1


def test_modified_z_orientation_and_floor():
    m, med, mad = S.modified_z(10, [1, 2, 3, 4, 5], higher_is_worse=True)
    assert med == 3 and mad == 1 and round(m, 3) == round(0.6745 * 7, 3)
    m2, *_ = S.modified_z(10, [1, 2, 3, 4, 5], higher_is_worse=False)
    assert m2 == -m
    m3, _, mad3 = S.modified_z(0.1, [0, 0, 0, 0, 0], mad_floor=0.05)   # all-equal peers must not divide by zero
    assert mad3 == 0.05 and math.isfinite(m3)


def test_concern_mapping():
    assert S.concern_from_modz(3.5) == 50.0
    assert S.concern_from_modz(7) == 100.0 and S.concern_from_modz(20) == 100.0
    assert S.concern_from_modz(-3) == 0.0


def test_power_mean_limits_dilution_and_skips_nan():
    assert round(S.power_mean([100, 0, 0, 0], p=1), 6) == 25.0
    assert S.power_mean([100, 0, 0, 0], p=3) > 60
    assert S.power_mean([50, float("nan")], p=3) == 50.0
    assert S.power_mean([0, 0, 0, 0], p=3) == 0.0          # no 8e-16 float noise in displayed areas
    assert math.isnan(S.power_mean([float("nan")]))


def test_binomial_helpers():
    assert abs(S.binomial_sf(0, 40, 0.1) - 1) < 1e-12
    assert abs(S.binomial_sf(1, 40, 0.0032) - (1 - (1 - 0.0032) ** 40)) < 1e-12
    assert S.binomial_se(0.0, 20) > 0            # p=0 still has sampling noise (continuity guard)


# ---- A10 effective intensity of the dose study ------------------------------------------------------------------
DOSES = (0.15, 0.25, 0.5, 0.75, 1.0)


def test_effective_intensity_table_in_the_docs():
    from pathlib import Path
    from socrix.simsoc import effective_intensity
    text = (Path(__file__).resolve().parent.parent / "docs" / "VALIDATION.md").read_text()
    for a, (unit, _) in effective_intensity(1.0).items():
        assert f"| {a} | {unit} | " + " | ".join(f"{effective_intensity(d)[a][1]:g}" for d in DOSES) + " |" in text, a


def test_effective_intensity_matches_the_generator(monkeypatch):
    """Generate the planted entities at each dose and measure what was really planted."""
    import random
    from socrix import attack, simsoc
    pool = simsoc._technique_pool(random.Random(26157))
    expected = {t for x in pool for t in attack.tactics_for(x)}
    for dose in DOSES[:4]:
        monkeypatch.setattr(simsoc, "DOSE", dose)
        want = {a: v for a, (_, v) in simsoc.effective_intensity(dose).items()}
        make = lambda e, seed=7: simsoc._entity_period(e, "2026-08", pool, seed)
        silent = []                                       # planted assets are silent for every seed, chance ones are not
        for s in range(3):
            a7 = make("PWR-05", s)
            silent.append(set(a7["assets"][a7["assets"].criticality == "critical"].asset_id) - set(a7["alerts"].asset_id))
        assert len(set.intersection(*silent)) == want["A7"]
        a8 = make("BFS-04")["alerts"]
        assert len(expected - {t for x in a8.technique_id.unique() for t in attack.tactics_for(x)}) == want["A8"]
        a9 = make("PWR-08")
        assert abs(100 * (1 - a9["workflow"].case_id.nunique() / len(a9["cases"])) - want["A9"]) < 5
        a11 = make("PWR-02")["alerts"]
        assert abs(100 * (a11.severity.isna() | (a11.closed_ts < a11.created_ts)).mean() - want["A11"]) < 0.3
        a4 = make("BFS-02")["cases"]
        assert abs(100 * (a4.note == simsoc.BOILERPLATE).mean() - (want["A4"] + 0.03 * (100 - want["A4"]))) < 5
        a10 = sum(len(make("BFS-06", s)["alerts"]) for s in range(3)) / 3
        assert abs(100 * (1 - a10 / 900) - want["A10"]) < 6
