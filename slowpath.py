#!/usr/bin/env python3
"""SLOW PATH: state estimator + spoof-resilient consistency check + envelope builder.
Publishes a lookup table (verdict/min/max Hz for every possible post-write imbalance)
into shared memory every refresh_ms. The fast path only does lookups."""
import time
import numpy as np
from common import load_config, open_state, views, grid, H
import twin


def main():
    cfg = load_config()
    m, n = open_state(cfg, create=True)
    hdr, ver, lo, hi = views(m, n)
    g = grid(cfg)
    env, cons = cfg["envelope"], cfg["consistency"]
    f0 = cfg["twin"]["f0"]
    trim_gain = cons.get("trim_gain", 0.15)
    trim_max = cons.get("trim_max_pu", 0.35)

    prev = None
    f_est = f0
    p_trim = 0.0
    consistent_streak = 0
    freeze_streak = 0
    prev_suspect = 0
    seq = 0
    last_print = 0.0

    print(f"[slow] envelope grid of {n} points, refresh {env['refresh_ms']} ms", flush=True)
    while True:
        t0, now = time.perf_counter(), time.time()
        telem_t = hdr[H["telem_t"]]
        if telem_t > 0 and now - telem_t < 2.0:
            f, V, I, sp = hdr[H["f"]], hdr[H["v"]], hdr[H["i"]], hdr[H["sp"]]
            x_raw = sp - twin.p_elec_pu(V, I, cfg)
            suspect = 0

            if prev is not None and telem_t > prev["t"]:
                dt = min(telem_t - prev["t"], 1.0)
                x_mid = (prev["x_eff"] + (x_raw + p_trim)) / 2.0
                _, _, end_est = twin.simulate(f_est, x_mid, cfg, horizon_ms=dt * 1000.0)
                _, _, end_step = twin.simulate(prev["f"], x_mid, cfg, horizon_ms=dt * 1000.0)
                f_pred = float(end_est[0])
                f_step = float(end_step[0])
                step_err = abs(f - f_step)
                expected_df = abs(f_step - prev["f"])
                actual_df = abs(f - prev["f"])
                roc = actual_df / max(dt, 1e-3)

                if expected_df > 0.03 and actual_df < 0.012:
                    freeze_streak += 1
                else:
                    freeze_streak = 0

                step_tol = cons["freq_tol_hz"] + 0.40 * dt
                triggered = (
                    roc > cons["roc_limit_hz_s"]
                    or step_err > step_tol
                    or freeze_streak >= 2
                )
                mismatch = abs(f - f_pred)
                suspect = int(triggered or (prev_suspect and mismatch > cons["freq_tol_hz"]))

                if suspect:
                    if not triggered and step_err < 0.06:
                        consistent_streak += 1
                    else:
                        consistent_streak = 0
                    if consistent_streak >= 3:
                        f_est = 0.5 * f + 0.5 * f_pred
                    else:
                        f_est = f_pred
                else:
                    consistent_streak = 0
                    f_est = f
                    if actual_df < 0.04 and roc < 0.3:
                        p_trim = max(-trim_max, min(trim_max, p_trim + trim_gain * ((-x_raw) - p_trim)))
                prev_suspect = suspect
            elif prev is None:
                f_est = f

            x_eff = x_raw + p_trim
            if prev is None or telem_t > prev["t"]:
                prev = dict(t=telem_t, f=f, x_eff=x_eff)

            f_used = f_est if suspect else f
            l, h, _ = twin.simulate(f_used, g, cfg)
            lo[:], hi[:], ver[:] = l, h, twin.classify(l, h, cfg)
            hdr[H["x_now"]] = x_eff
            hdr[H["suspect"]] = suspect
            hdr[H["f_est"]] = f_est
            hdr[H["expires"]] = now + env["ttl_ms"] / 1000.0
            seq += 1
            hdr[H["seq"]] = seq
            if now - last_print > 3.0:
                print(
                    f"[slow] f={f:.2f} Hz  f_est={f_est:.2f} Hz  imbalance={x_eff:+.3f} pu  "
                    f"suspect={suspect}  table#{seq}  rebuild={1000*(time.perf_counter()-t0):.2f} ms",
                    flush=True,
                )
                last_print = now

        hdr[H["slow_hb"]] = now
        time.sleep(max(0.0, env["refresh_ms"] / 1000.0 - (time.perf_counter() - t0)))


if __name__ == "__main__":
    main()
