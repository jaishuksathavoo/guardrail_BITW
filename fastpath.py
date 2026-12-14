#!/usr/bin/env python3
"""FAST PATH: inline Modbus TCP proxy with v2 security hardening.
- Reads (0x03/0x01) pass untouched.
- Writes get a microsecond envelope lookup; stale table falls back to live twin (10 ms deadline).
- Hardening: client IP allowlist, default-deny unknown writes, write flood limiter,
  spoof-resilient f_est vetting, signed time-limited override, hash-chained audit log."""
import asyncio
import json
import os
import struct
import time
from collections import deque
import numpy as np
from common import (
    load_config,
    open_state,
    views,
    exception_reply,
    WRITE_FCS,
    H,
    HashChainLogger,
    verify_override_token,
    write_json_atomic,
    resolve_path,
)
import twin


class Guard:
    def __init__(self, cfg):
        self.cfg, self.R = cfg, cfg["registers"]
        self.sec = cfg.get("security", {})
        self.m, n = open_state(cfg, create=False)
        self.hdr, self.ver, self.lo, self.hi = views(self.m, n)
        e = cfg["envelope"]
        self.gmin, self.gstep, self.n = e["grid_min"], e["grid_step"], n
        self.st = dict(f=cfg["twin"]["f0"], v=400.0, i=0.0, extra=0.0, sp=0.0, brk=1, have=False)
        self.opt_load_dx = 0.0
        self.yellow = deque()
        self.flood = deque()
        self.last_breaker = 0.0
        self.events = []
        self.telem_buf = []
        self.stats = dict(
            reads=0,
            writes=0,
            green=0,
            yellow=0,
            red=0,
            timeout=0,
            override=0,
            passed=0,
            blocked=0,
            security_drops=0,
            spoof_alerts=0,
        )
        self.lat = deque(maxlen=5000)
        self.audit = HashChainLogger(resolve_path(cfg, "events"))

    # ---- telemetry sniffed from read responses ----
    def sniff(self, req, resp):
        start, _ = struct.unpack(">HH", req[1:5])
        n = resp[1] // 2
        regs = struct.unpack(">%dH" % n, resp[2:2 + 2 * n])
        R, st = self.R, self.st

        def get(name):
            a = R[name]["addr"]
            return regs[a - start] * R[name]["scale"] if start <= a < start + n else None

        for key, name in (
            ("f", "frequency"),
            ("v", "voltage"),
            ("i", "current"),
            ("extra", "extra_load"),
            ("sp", "gen_setpoint"),
            ("brk", "breaker"),
        ):
            val = get(name)
            if val is not None:
                st[key] = val

        if get("frequency") is not None:
            st["have"] = True
            self.opt_load_dx = 0.0
            now = time.time()
            h = self.hdr
            h[H["f"]] = st["f"]
            h[H["v"]] = st["v"]
            h[H["i"]] = st["i"]
            h[H["extra"]] = st["extra"]
            h[H["sp"]] = st["sp"]
            h[H["brk"]] = st["brk"]
            h[H["telem_t"]] = now
            h[H["telem_seq"]] = h[H["telem_seq"]] + 1

            true_f = regs[22 - start] * R["frequency"]["scale"] if start <= 22 < start + n else st["f"]
            telem_rec = {
                "t": round(now, 3),
                "f": round(st["f"], 3),
                "f_true": round(true_f, 3),
                "f_est": round(float(h[H["f_est"]]) or st["f"], 3),
                "v": round(st["v"], 2),
                "i": round(st["i"], 2),
                "sp": round(st["sp"], 3),
                "brk": int(st["brk"]),
                "suspect": int(h[H["suspect"]]),
                "x_now": round(float(h[H["x_now"]]), 3),
            }
            self.telem_buf.append(json.dumps(telem_rec, separators=(",", ":")))

    # ---- parse a write into its physical effect & security allowlist check ----
    def effect(self, fc, pdu):
        regs, coils = [], []
        if fc == 5:
            a, v = struct.unpack(">HH", pdu[1:5])
            if v not in (0x0000, 0xFF00):
                raise ValueError("invalid coil value")
            coils = [(a, v == 0xFF00)]
        elif fc == 6:
            regs = [struct.unpack(">HH", pdu[1:5])]
        elif fc == 15:
            a, q, bc = struct.unpack(">HHB", pdu[1:6])
            if q == 0 or len(pdu) < 6 + bc or bc != (q + 7) // 8:
                raise ValueError("malformed fc15")
            coils = [(a + i, bool(pdu[6 + i // 8] >> (i % 8) & 1)) for i in range(q)]
        elif fc == 16:
            a, q, bc = struct.unpack(">HHB", pdu[1:6])
            if q == 0 or len(pdu) < 6 + 2 * q or bc != 2 * q:
                raise ValueError("malformed fc16")
            regs = [(a + i, struct.unpack(">H", pdu[6 + 2 * i:8 + 2 * i])[0]) for i in range(q)]

        allow_regs = set(self.sec.get("controllable_registers", []))
        allow_coils = set(self.sec.get("controllable_coils", []))
        default_deny = self.sec.get("default_deny_unknown_writes", True)

        cur, R = dict(self.st), self.R
        dx_sp = 0.0
        dx_load = 0.0
        relevant = brk = unauthorized = False
        desc = []

        for a, v in regs:
            desc.append(f"HR{a}={v}")
            if default_deny and a not in allow_regs:
                unauthorized = True
            if a == R["extra_load"]["addr"]:
                new = v * R["extra_load"]["scale"]
                dx_load -= new - cur["extra"]
                cur["extra"] = new
                relevant = True
            elif a == R["gen_setpoint"]["addr"]:
                new = v * R["gen_setpoint"]["scale"]
                dx_sp += new - cur["sp"]
                cur["sp"] = new
                relevant = True

        for a, on in coils:
            desc.append(f"COIL{a}={'on' if on else 'off'}")
            if default_deny and a not in allow_coils:
                unauthorized = True
            if a == self.cfg["breaker"]["coil"]:
                want = 1 if on else 0
                relevant = brk = True
                if want != cur["brk"]:
                    dx_load += self.cfg["breaker"]["load_pu"] * (1 if want == 0 else -1)
                cur["brk"] = want

        return dx_sp, dx_load, relevant, brk, unauthorized, cur, ",".join(desc)

    def lookup(self, x):
        idx = int(round((x - self.gmin) / self.gstep))
        if idx < 0 or idx >= self.n:
            return 2, 0.0, 0.0, True
        return int(self.ver[idx]), float(self.lo[idx]), float(self.hi[idx]), False

    async def decide(self, fc, pdu, peer="127.0.0.1"):
        now, cfg, st = time.time(), self.cfg, self.st

        # 1. Global write flood protection (DoS mitigation)
        fl = self.sec.get("flood_limit")
        if fl:
            while self.flood and now - self.flood[0] > fl["per_seconds"]:
                self.flood.popleft()
            if len(self.flood) >= fl["max_writes"]:
                self.stats["security_drops"] += 1
                return self._d("RED", False, 0x06, "write flood rate exceeded (DoS protection)", desc="flood", peer=peer)
            self.flood.append(now)

        # 2. Parse & validate write frame
        try:
            dx_sp, dx_load, relevant, brk, unauthorized, new, desc = self.effect(fc, pdu)
        except (ValueError, struct.error):
            self.stats["security_drops"] += 1
            return self._d("RED", False, 0x03, "malformed write frame", desc="?", peer=peer)

        if unauthorized:
            self.stats["security_drops"] += 1
            return self._d("RED", False, 0x02, "unauthorized register/coil write (default-deny)", desc=desc, peer=peer)

        if not relevant:
            return self._d("GREEN", True, 0, "not physics-relevant", desc=desc, peer=peer)

        # 3. Signed, time-limited operator override check
        if os.path.exists(resolve_path(cfg, "override")):
            ok, info = verify_override_token(cfg)
            if ok:
                self.stats["override"] += 1
                self._apply(new, brk, dx_load, now)
                return self._d(
                    "YELLOW",
                    True,
                    0,
                    f"OPERATOR OVERRIDE [{info.get('token_id')}] by {info.get('operator')}",
                    desc=desc,
                    peer=peer,
                )
            else:
                self.stats["security_drops"] += 1
                # Invalid or expired token -> do NOT bypass safety; proceed with normal physics check

        if not st["have"]:
            return self._d("TIMEOUT", False, 0x06, "no telemetry yet: busy, retry", desc=desc, peer=peer)

        # 4. Sequence rule against rapid breaker toggling
        if brk and new["brk"] != st["brk"] and now - self.last_breaker < cfg["breaker_min_interval_s"]:
            return self._d(
                "RED",
                False,
                0x04,
                f"breaker toggled less than {cfg['breaker_min_interval_s']} s ago (sequence rule)",
                desc=desc,
                peer=peer,
            )

        # 5. Compute current effective imbalance (including slow-path trim + optimistic writes)
        dx = dx_sp + dx_load
        raw_x_telem = self.hdr[H["sp"]] - twin.p_elec_pu(self.hdr[H["v"]], self.hdr[H["i"]], cfg)
        p_trim = self.hdr[H["x_now"]] - raw_x_telem if self.hdr[H["telem_t"]] > 0 else 0.0
        x_now = (st["sp"] - twin.p_elec_pu(st["v"], st["i"], cfg)) + p_trim + self.opt_load_dx

        suspect = bool(self.hdr[H["suspect"]])
        if suspect:
            self.stats["spoof_alerts"] += 1
        f_eff = float(self.hdr[H["f_est"]]) if (suspect and self.hdr[H["f_est"]] > 0) else st["f"]

        src = "table"
        if now < self.hdr[H["expires"]]:
            vp, lop, hip, oob = self.lookup(x_now + dx)
            vb, lob, hib, _ = self.lookup(x_now)
            if oob:
                lop, hip = (0.0, 0.0)
        else:
            src = "live-twin"
            loop = asyncio.get_running_loop()
            fut = loop.run_in_executor(None, twin.simulate, f_eff, np.array([x_now + dx, x_now]), cfg)
            try:
                lo, hi, _ = await asyncio.wait_for(fut, cfg["twin"]["timeout_ms"] / 1000.0)
            except asyncio.TimeoutError:
                return self._d("TIMEOUT", False, 0x06, "twin exceeded deadline: busy, retry", desc=desc, peer=peer)
            lop, hip, lob, hib = float(lo[0]), float(hi[0]), float(lo[1]), float(hi[1])
            vp, vb = map(int, twin.classify([lop, lob], [hip, hib], cfg))

        f0 = cfg["twin"]["f0"]
        dev_p, dev_b = max(f0 - lop, hip - f0), max(f0 - lob, hib - f0)
        why = f"if passed {lop:.2f}-{hip:.2f} Hz, if blocked {lob:.2f}-{hib:.2f} Hz"
        extra = dict(lo_p=lop, hi_p=hip, lo_b=lob, hi_b=hib, src=src, suspect=int(suspect))

        # 6. Spoofed/inconsistent telemetry tightening: block non-recovery writes
        is_recovery = (f_eff < f0 and dx > 0 and hip <= f0 + 0.25) or (f_eff > f0 and dx < 0 and lop >= f0 - 0.25)
        if suspect and (abs(dx) > 0.015 or (brk and new["brk"] != st["brk"])) and not is_recovery and dev_p >= dev_b - 0.01:
            return self._d(
                "RED",
                False,
                0x04,
                f"telemetry spoof/mismatch detected (f_est={f_eff:.2f} Hz): non-recovery write blocked ({why})",
                desc=desc,
                peer=peer,
                **extra,
            )

        # 7. Red band check (with "blocking would be worse" safeguard)
        if vp == 2:
            if is_recovery or dev_p < dev_b - 0.002 or (not suspect and abs(dx) <= 0.005 and dev_p <= dev_b + 0.015):
                self._apply(new, brk, dx_load, now)
                return self._d("YELLOW", True, 0, f"blocking would be worse: {why}", desc=desc, peer=peer, **extra)
            return self._d("RED", False, 0x04, f"frequency would leave 49.5-50.5 Hz: {why}", desc=desc, peer=peer, **extra)

        # 8. Yellow band / suspect check (rate-limited tier)
        if vp == 1 or suspect:
            tag = "telemetry mismatch (using f_est); " if suspect else ""
            if is_recovery or dev_p <= dev_b + 0.02:
                self._apply(new, brk, dx_load, now)
                return self._d("YELLOW", True, 0, f"{tag}no worse than blocking: {why}", desc=desc, peer=peer, **extra)
            rl = cfg["rate_limit"]
            while self.yellow and now - self.yellow[0] > rl["per_seconds"]:
                self.yellow.popleft()
            if len(self.yellow) >= rl["max_writes"]:
                return self._d("YELLOW", False, 0x04, f"{tag}rate-limited: {why}", desc=desc, peer=peer, **extra)
            self.yellow.append(now)
            self._apply(new, brk, dx_load, now)
            return self._d("YELLOW", True, 0, f"{tag}passed, rate-limited tier: {why}", desc=desc, peer=peer, **extra)

        # 9. Green band
        self._apply(new, brk, dx_load, now)
        return self._d("GREEN", True, 0, f"safe: {why}", desc=desc, peer=peer, **extra)

    def _apply(self, new, brk, dx_load, now):
        if brk and new["brk"] != self.st["brk"]:
            self.last_breaker = now
        self.opt_load_dx += dx_load
        self.st.update(extra=new["extra"], sp=new["sp"], brk=new["brk"])

    def _d(self, verdict, forward, exc, reason, desc="", **kw):
        return dict(verdict=verdict, forward=forward, exc=exc, reason=reason, desc=desc, **kw)

    # ---- connection handling ----
    async def handle(self, reader, writer):
        peer_info = writer.get_extra_info("peername")
        peer_ip = peer_info[0] if peer_info else "unknown"
        allowed = self.sec.get("allowed_clients")
        if allowed and peer_ip not in allowed:
            self.stats["security_drops"] += 1
            d = self._d("RED", False, 0x04, f"unauthorized client IP {peer_ip}", desc="allowlist", peer=peer_ip)
            self._log(0, d, 0)
            writer.close()
            return

        try:
            pr, pw = await asyncio.open_connection(self.cfg["plc"]["host"], self.cfg["plc"]["port"])
        except OSError:
            writer.close()
            return

        try:
            while True:
                hdr = await reader.readexactly(7)
                tid, pid, ln, unit = struct.unpack(">HHHB", hdr)
                if pid != 0 or ln < 2 or ln > 260:
                    self.stats["security_drops"] += 1
                    d = self._d("RED", False, 0x03, f"malformed MBAP header (pid={pid}, len={ln})", desc="mbap", peer=peer_ip)
                    self._log(0, d, 0)
                    writer.write(exception_reply(tid, unit, 0, 0x03))
                    await writer.drain()
                    break
                pdu = await reader.readexactly(ln - 1)
                fc = pdu[0]
                if fc in WRITE_FCS:
                    t0 = time.perf_counter()
                    d = await self.decide(fc, pdu, peer=peer_ip)
                    us = int((time.perf_counter() - t0) * 1e6)
                    self.lat.append(us)
                    self._log(fc, d, us)
                    if not d["forward"]:
                        writer.write(exception_reply(tid, unit, fc, d["exc"]))
                        await writer.drain()
                        continue
                else:
                    self.stats["reads"] += 1
                pw.write(hdr + pdu)
                await pw.drain()
                rh = await pr.readexactly(7)
                rl = struct.unpack(">H", rh[4:6])[0]
                rb = await pr.readexactly(rl - 1)
                if fc == 3 and not (rb[0] & 0x80):
                    try:
                        self.sniff(pdu, rb)
                    except Exception:
                        pass
                writer.write(rh + rb)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            for w in (writer, pw):
                try:
                    w.close()
                except Exception:
                    pass

    def _log(self, fc, d, us):
        s = self.stats
        s["writes"] += 1
        key = d["verdict"].lower()
        if key in s:
            s[key] += 1
        s["passed" if d["forward"] else "blocked"] += 1
        e = dict(
            t=round(time.time(), 3),
            type="write",
            fc=fc,
            **{k: (round(v, 3) if isinstance(v, float) else v) for k, v in d.items() if k != "forward"},
            action="pass" if d["forward"] else ("busy" if d["exc"] == 6 else "reject"),
            decision_us=us,
        )
        self.events.append(e)
        print(f"[fast] {d['verdict']:7s} {e['action']:6s} {d['desc']:<22s} {us:5d} us  {d['reason']}", flush=True)

    async def background(self):
        telem_path = resolve_path(self.cfg, "telemetry")
        stats_path = resolve_path(self.cfg, "stats")
        telem_fp = open(telem_path, "a", encoding="utf-8", buffering=1)
        try:
            while True:
                await asyncio.sleep(0.2)
                if self.events:
                    for ev_obj in self.events:
                        self.audit.append(ev_obj)
                    self.audit.flush()
                    self.events.clear()
                if self.telem_buf:
                    telem_fp.write("\n".join(self.telem_buf) + "\n")
                    telem_fp.flush()
                    self.telem_buf.clear()
                self.hdr[H["fast_hb"]] = time.time()
                lat = sorted(self.lat)
                q = lambda p: lat[min(len(lat) - 1, int(p * len(lat)))] if lat else 0
                write_json_atomic(stats_path, dict(self.stats, p50_us=q(0.5), p99_us=q(0.99)))
        finally:
            telem_fp.close()
            self.audit.close()


async def main():
    cfg = load_config()
    guard = Guard(cfg)
    p = cfg["proxy"]
    asyncio.create_task(guard.background())
    server = await asyncio.start_server(guard.handle, p["listen_host"], p["listen_port"])
    print(f"[fast] guardrail on {p['listen_host']}:{p['listen_port']} -> PLC {cfg['plc']['host']}:{cfg['plc']['port']}", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
