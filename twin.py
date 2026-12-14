"""Physics twin: single-machine swing equation + droop governor, Euler, vectorised."""
import math
import numpy as np


def simulate(f_start, x, cfg, horizon_ms=None):
    """x = power imbalance (P_mech_eff - P_elec) in pu, scalar or array.
    Returns (lowest f, highest f, final f) as arrays."""
    t = cfg["twin"]
    f0, H, R = t["f0"], t["H"], t["droop_R"]
    dt = t["step_ms"] / 1000.0
    steps = max(1, int(round((horizon_ms or t["horizon_ms"]) / t["step_ms"])))
    x = np.atleast_1d(np.asarray(x, dtype=float))
    f = np.full_like(x, float(f_start))
    lo = f.copy()
    hi = f.copy()
    k, d = f0 / (2 * H), 1.0 / (f0 * R)
    for _ in range(steps):
        f = f + k * (x - d * (f - f0)) * dt
        np.minimum(lo, f, out=lo)
        np.maximum(hi, f, out=hi)
    return lo, hi, f


def p_elec_pu(v, i, cfg):
    t = cfg["twin"]
    return math.sqrt(3) * v * i * t["cos_phi"] / t["s_base_va"]


def classify(lo, hi, cfg):
    """0 green, 1 yellow, 2 red (vectorised)."""
    g, r = cfg["bands"]["green"], cfg["bands"]["red"]
    lo, hi = np.asarray(lo), np.asarray(hi)
    out = np.zeros(lo.shape, dtype=float)
    out[(lo < g[0]) | (hi > g[1])] = 1
    out[(lo < r[0]) | (hi > r[1])] = 2
    return out
