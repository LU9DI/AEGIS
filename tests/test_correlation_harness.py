"""Regression tests: determinism, labelling, client metrics, delay baseline.

Synthetic only; no test asserts any arm is resistant to correlation.
"""
import pytest

from anonlab.correlation_harness import (
    PREREGISTERED, TEMPERATURE_GRID, CoverArm, HarnessConfig,
    run_experiment, run_preregistered,
)


def small(**kw):
    cfg = dict(n_clients=6, n_calibration_clients=4, n_open_world=2,
               events_per_client=8, top_k=3)
    cfg.update(kw)
    return HarnessConfig(**cfg)


def test_same_seed_config_same_digest():
    a, b = run_experiment(small()), run_experiment(small())
    assert a["digest"] == b["digest"] and a == b


def test_different_seed_changes_digest():
    assert run_experiment(small(seed=1))["digest"] != \
        run_experiment(small(seed=2))["digest"]


def test_synthetic_label_and_no_resistance_claim():
    r = run_experiment(small())
    assert r["label"] == "synthetic" and r["resistance_claim"] is False
    assert "not anonymity" in r["interpretation"]


def test_client_level_metrics_and_open_world():
    r = run_experiment(small())
    assert len(r["metrics_per_client"]) == 6
    assert r["groups"] == {"calibration_clients": 4, "evaluation_clients": 6,
                           "open_world_distractors": 2, "group_disjoint": True, "temperature_fitted_on": "calibration_only"}
    for c in r["metrics_per_client"]:
        assert 1 <= c["rank"] <= 8  # 6 clients + 2 open-world candidates
        assert c["false_pairing"] is (not c["top1"])
        assert 0.0 < c["confidence"] <= 1.0
    agg = r["aggregate"]
    assert agg["topk_rate"] >= agg["top1_rate"]
    assert agg["false_pairing_rate"] == pytest.approx(1 - agg["top1_rate"])
    assert 0.0 <= agg["ece"] <= 1.0


@pytest.mark.parametrize("arm", list(CoverArm))
def test_all_four_arms_run(arm):
    r = run_experiment(small(arm=arm))
    assert r["config"]["arm"] == arm.value
    if arm is CoverArm.NONE:
        assert r["cost"]["cover_events"] == 0
        assert r["cost"]["bandwidth_overhead_ratio"] == 0
    else:
        assert r["cost"]["cover_events"] > 0


def test_threshold_arm_records_activation_transitions():
    r = run_experiment(HarnessConfig(
        arm=CoverArm.THRESHOLD, n_clients=12, threshold_k=8,
        n_calibration_clients=2, n_open_world=0, events_per_client=4))
    assert r["cost"]["activation_transitions"] >= 1
    fixed = run_experiment(HarnessConfig(
        arm=CoverArm.FIXED, n_clients=12, n_calibration_clients=2,
        n_open_world=0, events_per_client=4))
    assert fixed["cost"]["activation_transitions"] == 0


def test_preregistered_grid_complete_no_dropped_cells():
    reports = run_preregistered()
    expected = (len(PREREGISTERED["seeds"]) * len(PREREGISTERED["arms"])
                * len(PREREGISTERED["concurrency_clients"]))
    assert len(reports) == expected == 36
    assert all(r["label"] == "synthetic" for r in reports)


def test_invalid_config_rejected():
    with pytest.raises(ValueError):
        run_experiment(small(top_k=99))
    with pytest.raises(ValueError):
        run_experiment(small(mean_delay=0))



def test_temperature_fitted_on_calibration_only():
    r = run_experiment(small())
    assert r["aggregate"]["calibration_temperature"] in TEMPERATURE_GRID
    assert r["groups"]["temperature_fitted_on"] == "calibration_only"
    assert 0.0 <= r["aggregate"]["ece_uncalibrated"] <= 1.0
    assert run_experiment(small())["aggregate"] == r["aggregate"]
