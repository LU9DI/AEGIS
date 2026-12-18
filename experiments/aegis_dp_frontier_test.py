"""Teste falsificável da fronteira (eps, delta, L, B) para perfis do AEGIS.

Mede B_real, L_real e um limite inferior empírico de TV via classificador
em split treino/teste separado (50/50). Rejeita a alegação de (eps, delta)-DP
se o limite inferior de confiança (95%) de TV_emp > TV_dp(eps, delta).

CONSISTENT_NOT_PROVEN nunca certifica DP para todo atacante: só diz que
este classificador linear não quebrou a alegação nesta simulação.
"""
from __future__ import annotations

import argparse
import json
import math

import numpy as np


def tv_dp_bound(eps: float, delta: float) -> float:
    return (math.exp(eps) - 1.0 + 2.0 * delta) / (math.exp(eps) + 1.0)


def advanced_composition_eps(eps: float, delta: float, q: int, delta_p: float = 1e-6) -> float:
    return (
        math.sqrt(2.0 * q * math.log(1.0 / delta_p)) * eps
        + q * eps * (math.exp(eps) - 1.0)
    )


def simulate_profile(
    profile: str,
    world: int,
    rng: np.random.Generator,
    n_candidates: int = 8,
    window_s: float = 10.0,
    slot_s: float = 0.05,
    delta_shift_s: float = 0.1,
    cover_scale: float = 1.0,
) -> tuple[np.ndarray, float, float]:
    """Retorna (features_por_candidato, B_real, L_real_s)."""
    n_slots = int(round(window_s / slot_s))
    useful = np.zeros((n_candidates, n_slots), dtype=np.float64)
    cover = np.zeros((n_candidates, n_slots), dtype=np.float64)
    target = world  # mundo 0 -> receptor 0, mundo 1 -> receptor 1

    if profile == "interativo":
        # Rajada de 20 células, atraso <= 0.2s, cover constante parcial (testa se vaza!)
        m_cells = 20
        t0 = 2.0 + (delta_shift_s if world == 1 else 0.0)
        delay = float(rng.uniform(0.0, 0.20))
        slot = min(n_slots - 1, int((t0 + delay) / slot_s))
        useful[target, slot] += m_cells
        # Cover Poisson moderado (B ~ 2x-4x; mude lam_cover para testar B ~ 24x)
        lam_cover = 0.25 * cover_scale
        cover += rng.poisson(lam_cover, size=cover.shape)
        l_real = delay
    elif profile == "loopix":
        # Atraso Erlang(3, 0.5s) com cover Poisson contínuo
        m_cells = 10
        t0 = 1.0
        delay = float(rng.gamma(shape=3.0, scale=0.5))
        slot = min(n_slots - 1, int((t0 + delay) / slot_s))
        useful[target, slot] += m_cells
        cover += rng.poisson(0.15 * cover_scale, size=cover.shape)
        l_real = delay
    elif profile == "streaming":
        # Blocos de 32 células, framing regular + 15% overhead/cover
        m_cells = 32
        base_rate = 0.6 * cover_scale
        for s in range(n_slots):
            useful[target, s] += m_cells if (s % 4 == 0) else 0
            cover[:, s] += rng.poisson(base_rate, size=n_candidates)
        l_real = float(rng.uniform(0.0, 2.5))
    else:
        raise ValueError(f"perfil desconhecido: {profile}")

    obs = useful + cover
    u_sum = max(float(useful.sum()), 1.0)
    b_real = float(obs.sum()) / u_sum

    # Features compactas: soma total, pico por slot e tempo do pico por candidato
    feats = np.concatenate([
        obs.sum(axis=1),
        obs.max(axis=1),
        obs.argmax(axis=1).astype(np.float64) * slot_s,
    ])
    return feats, b_real, l_real


def fit_eval_logreg(X: np.ndarray, y: np.ndarray, rng: np.random.Generator) -> tuple[float, float]:
    """Regressão logística em pure numpy com split treino/teste 50/50."""
    idx = rng.permutation(len(y))
    half = len(y) // 2
    tr, te = idx[:half], idx[half:]
    Xtr, ytr = X[tr], y[tr]
    Xte, yte = X[te], y[te]

    mu = Xtr.mean(axis=0)
    sd = np.where(Xtr.std(axis=0) > 1e-9, Xtr.std(axis=0), 1.0)
    Xtr = (Xtr - mu) / sd
    Xte = (Xte - mu) / sd

    w = np.zeros(Xtr.shape[1], dtype=np.float64)
    b = 0.0
    lr = 0.15
    for _ in range(180):
        z = np.clip(Xtr @ w + b, -30.0, 30.0)
        p = 1.0 / (1.0 + np.exp(-z))
        err = p - ytr
        w -= lr * ((Xtr.T @ err) / len(ytr) + 1e-3 * w)
        b -= lr * float(err.mean())

    preds = (Xte @ w + b >= 0.0).astype(np.float64)
    acc = float((preds == yte).mean())
    se = math.sqrt(max(acc * (1.0 - acc), 1e-12) / len(yte))
    acc_lo = max(0.5, acc - 1.96 * se)
    return 2.0 * (acc - 0.5), 2.0 * (acc_lo - 0.5)  # (tv_hat, tv_lower_95)


def run_benchmark(profile: str, eps: float = 0.1, delta: float = 1e-6, q: int = 120,
                  n: int = 2000, cover_scale: float = 1.0, seed: int = 20261218) -> dict:
    rng = np.random.default_rng(seed)
    xs, ys, bs, ls = [], [], [], []
    for world in (0, 1):
        for _ in range(n // 2):
            f, b_val, l_val = simulate_profile(profile, world, rng, cover_scale=cover_scale)
            xs.append(f); ys.append(world); bs.append(b_val); ls.append(l_val)
    X = np.array(xs); y = np.array(ys, dtype=np.float64)
    tv_hat, tv_lo = fit_eval_logreg(X, y, rng)
    tv_bound = tv_dp_bound(eps, delta)
    eps_comp = advanced_composition_eps(eps, delta, q)
    status = "FALSIFIED" if tv_lo > tv_bound else "CONSISTENT_NOT_PROVEN"
    result = {
        "profile": profile,
        "cover_scale": cover_scale,
        "eps": eps,
        "delta": delta,
        "q": q,
        "n": n,
        "delta_shift_s": 0.1,
        "B_med": float(np.median(bs)),
        "L_p95_s": float(np.percentile(ls, 95)),
        "TV_hat": tv_hat,
        "TV_lo95": tv_lo,
        "TV_bound": tv_bound,
        "eps_comp": eps_comp,
        "status": status,
    }
    print(
        f"{profile:10s} | cover_x={cover_scale:<6g} | B_med={result['B_med']:6.2f}x "
        f"| L_p95={result['L_p95_s']:5.2f}s "
        f"| TV_hat={tv_hat:.3f} (lo95={tv_lo:.3f}) vs bound={tv_bound:.3f} "
        f"| eps_comp(q={q})={eps_comp:.2f} | {status}"
    )
    return result


def sweep(profile: str, scales: list[float]) -> list[dict]:
    """Varre cover até lo95 <= bound (ou esgotar a grade)."""
    rows = []
    for scale in scales:
        row = run_benchmark(profile, cover_scale=scale)
        rows.append(row)
        if row["status"] == "CONSISTENT_NOT_PROVEN":
            break
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sweep", action="store_true",
                        help="varre cover_scale até lo95 ficar abaixo do bound")
    parser.add_argument("--json-out", default=None, help="grava resultados em JSON")
    args = parser.parse_args()
    scales = [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024]
    all_rows: list[dict] = []
    for p in ("interativo", "loopix", "streaming"):
        if args.sweep:
            all_rows.extend(sweep(p, scales))
        else:
            all_rows.append(run_benchmark(p))
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump({"claim": "no DP proof; CONSISTENT_NOT_PROVEN only",
                       "rows": all_rows}, fh, indent=2)
