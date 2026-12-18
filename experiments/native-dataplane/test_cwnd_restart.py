import math, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import pytest
from cwnd_restart import RestartConfig, restart_cwnd, burst_allowance, paired

ON = RestartConfig(enabled=True)

def test_default_off_legacy_exact():
    for idle in (0, 1, 10, 1000):
        assert restart_cwnd(120.0, idle, 0.2) == 120.0
        assert burst_allowance(120.0, idle, 0.2) == 120

def test_short_idle_no_decay():
    assert restart_cwnd(120.0, 0.2, 0.2, ON) == 120.0  # == threshold

def test_decay_halves_per_extra_rto():
    assert restart_cwnd(160.0, 2.0, 1.0, ON) == 80.0
    assert restart_cwnd(160.0, 3.0, 1.0, ON) == 40.0

def test_floor_is_initial_window():
    assert restart_cwnd(160.0, 100.0, 1.0, ON) == ON.initial_window

def test_never_increases_small_cwnd():
    assert restart_cwnd(5.0, 100.0, 1.0, ON) == 5.0  # below IW: unchanged

def test_monotonic_in_idle():
    vals = [restart_cwnd(200.0, i, 1.0, ON) for i in range(0, 20)]
    assert vals == sorted(vals, reverse=True)

def test_burst_allowance_floor_int():
    assert burst_allowance(160.0, 3.0, 1.0, ON) == 40
    assert burst_allowance(1.0, 100.0, 1.0, ON) >= 1

@pytest.mark.parametrize("kw", [dict(cwnd=0), dict(cwnd=math.nan),
                                dict(idle_s=-1), dict(rto_s=0),
                                dict(rto_s=math.inf)])
def test_fail_closed_inputs(kw):
    a = dict(cwnd=100.0, idle_s=5.0, rto_s=1.0); a.update(kw)
    with pytest.raises(ValueError):
        restart_cwnd(a["cwnd"], a["idle_s"], a["rto_s"], ON)

@pytest.mark.parametrize("kw", [dict(initial_window=0), dict(decay_per_rto=1),
                                dict(decay_per_rto=0), dict(idle_threshold_rtts=-1),
                                dict(max_decay_rto=0)])
def test_fail_closed_config(kw):
    with pytest.raises(ValueError):
        RestartConfig(enabled=True, **kw)

def test_paired_capacity_fell_helps():
    r = paired(trials=60)["capacity_fell"]
    assert r["restart"]["drops"] < r["legacy"]["drops"]
    assert r["restart"]["peak_queue"] <= r["legacy"]["peak_queue"]

def test_paired_short_idle_identical():
    r = paired(trials=20)["short_idle"]
    assert r["restart"] == r["legacy"]

def test_paired_deterministic():
    assert paired(trials=10) == paired(trials=10)
