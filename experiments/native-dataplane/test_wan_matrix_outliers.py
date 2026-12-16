#!/usr/bin/env python3
"""Standalone checks for wan_matrix outliers preset logic (pure helpers).

Asserts the 8 #191 outlier cells, arm-order rotation (contention not
arm-confounded), and median-of-per-rep-ratios semantics.
Run: python3 experiments/native-dataplane/test_wan_matrix_outliers.py
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("wan_matrix", HERE / "wan_matrix.py")
wm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wm)


def main():
    assert wm.OUTLIER_CELLS == [(10, 20, 10), (10, 20, 20), (100, 20, 0),
                                (100, 20, 1), (500, 20, 10), (500, 50, 10),
                                (500, 150, 10), (500, 150, 20)]
    assert [wm.rotated_arms(r) for r in range(4)] == [[0, 1, 3], [1, 3, 0],
                                                      [3, 0, 1], [0, 1, 3]]
    # Median of per-rep ratios, not ratio of medians: ratios 90/100/110 -> 100
    assert wm.median_ratio([90.0, 200.0, 330.0], [100.0, 200.0, 300.0]) == 100.0
    # A single contention-collapsed rep does not move the median ratio.
    assert abs(wm.median_ratio([99.0, 50.0, 100.0], [100.0, 100.0, 100.0]) - 99.0) < 1e-9
    print("PASS outlier cells + rotation + median-ratio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
