#!/usr/bin/env python3
"""PASSIVE GOOSE MONITOR (SPAN/mirror tap, alert-only, zero risk to protection).
Listens on a mirrored UDP tap for EtherType 0x88B8 GOOSE payloads and checks:
  1. Unknown publisher MAC address
  2. confRev configuration drift
  3. stNum / sqNum replay or sequence jump
  4. Flooding above configured retransmission rate
  5. Physics mismatch: trip command when grid is healthy or trip would push f outside red band
Never sits inline, never blocks or delays protection traffic."""
import json
import socket
import time
from collections import deque
from common import load_config, open_state, views, H, resolve_path
import twin


def main():
    cfg = load_config()
    gcfg = cfg["goose"]
    m, n = open_state(cfg, create=False)
    hdr, _, _, _ = views(m, n)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((gcfg["listen_host"], gcfg["listen_port"]))
    sock.settimeout(0.5)

    out_path = resolve_path(cfg, "goose_events")
    out_fp = open(out_path, "a", encoding="utf-8", buffering=1)

    allowed_macs = set(gcfg.get("allowed_macs", []))
    last_st = None
    last_sq = None
    msg_times = deque()

    print(f"[goose] passive SPAN tap listening on {gcfg['listen_host']}:{gcfg['listen_port']} (alert-only)", flush=True)
    try:
        while True:
            try:
                raw, _ = sock.recvfrom(4096)
            except socket.timeout:
                continue
            now = time.time()
            try:
                pkt = json.loads(raw.decode("utf-8"))
            except Exception:
                continue

            reasons = []
            mac = pkt.get("src_mac", "")
            if allowed_macs and mac not in allowed_macs:
                reasons.append(f"unknown publisher MAC {mac}")

            if pkt.get("confRev") != gcfg["conf_rev"]:
                reasons.append(f"confRev drift ({pkt.get('confRev')} != {gcfg['conf_rev']})")

            st = int(pkt.get("stNum", 0))
            sq = int(pkt.get("sqNum", 0))
            if last_st is not None:
                if st < last_st or (st == last_st and sq <= last_sq):
                    reasons.append(f"replay/backward counter (st={st}, sq={sq})")
                elif st > last_st + 5:
                    reasons.append(f"suspicious stNum jump ({last_st} -> {st})")
            last_st, last_sq = st, sq

            msg_times.append(now)
            while msg_times and now - msg_times[0] > 1.0:
                msg_times.popleft()
            if len(msg_times) > gcfg["max_rate_hz"]:
                reasons.append(f"GOOSE flood ({len(msg_times)} msg/s)")

            if pkt.get("trip"):
                f_now = float(hdr[H["f_est"]] or hdr[H["f"]] or cfg["twin"]["f0"])
                x_now = float(hdr[H["x_now"]])
                dx_trip = cfg["breaker"]["load_pu"]
                lo, hi, _ = twin.simulate(f_now, x_now + dx_trip, cfg)
                cls = int(twin.classify(lo, hi, cfg)[0])
                if abs(f_now - cfg["twin"]["f0"]) < 0.08 and cls == 2:
                    reasons.append(
                        f"physics mismatch: trip while grid healthy (f={f_now:.2f} Hz, predicted {float(lo[0]):.2f}-{float(hi[0]):.2f} Hz)"
                    )

            verdict = "ALERT" if reasons else "OK"
            ev = {
                "t": round(now, 3),
                "ethertype": pkt.get("ethertype", "0x88B8"),
                "src_mac": mac,
                "gocbRef": pkt.get("gocbRef", ""),
                "stNum": st,
                "sqNum": sq,
                "trip": bool(pkt.get("trip")),
                "verdict": verdict,
                "reasons": reasons or ["valid GOOSE status"],
            }
            out_fp.write(json.dumps(ev, separators=(",", ":")) + "\n")
            out_fp.flush()
            print(f"[goose] {verdict:5s} mac={mac} st={st} sq={sq} -> {'; '.join(ev['reasons'])}", flush=True)
    finally:
        out_fp.close()
        sock.close()


if __name__ == "__main__":
    main()
