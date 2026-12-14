#!/usr/bin/env python3
"""Simulated legacy PLC (Modbus TCP) + a plant model that differs from the twin."""
import asyncio
import math
import random
import struct
import time
from common import load_config


class Plant:
    def __init__(self, cfg):
        self.cfg, self.p = cfg, cfg["plant"]
        self.R = cfg["registers"]
        self.f = cfg["twin"]["f0"]
        self.regs = [0] * 64
        self.brk = 1
        self.extra, self.sp = 0.0, self.p["initial_sp"]
        self.dist, self.dist_until = 0.0, 0.0
        self.spoof_freq_reg = 0  # demo-only: 0 = honest telemetry; >0 = spoofed reg[2] value
        self.p_gov = self.p_sec = self.load_noise = 0.0
        self.regs[self.R["gen_setpoint"]["addr"]] = int(self.sp * 1000)

    # ---- register / coil writes (what a real PLC would act on) ----
    def set_reg(self, addr, val):
        R = self.R
        self.regs[addr] = val
        if addr == R["extra_load"]["addr"]:
            self.extra = val * R["extra_load"]["scale"]
        elif addr == R["gen_setpoint"]["addr"]:
            self.sp = val * R["gen_setpoint"]["scale"]
        elif addr == R["disturbance"]["addr"]:
            self.dist = val * R["disturbance"]["scale"]
            self.dist_until = time.time() + self.p["disturbance_secs"] if val else 0.0
        elif addr == 21:
            self.spoof_freq_reg = val

    def set_coil(self, addr, on):
        if addr == self.cfg["breaker"]["coil"]:
            self.brk = 1 if on else 0

    def process(self, fc, pdu):
        if fc == 3:
            a, q = struct.unpack(">HH", pdu[1:5])
            if a + q > 64:
                return bytes([fc | 0x80, 2])
            return bytes([3, 2 * q]) + b"".join(
                struct.pack(">H", max(0, min(65535, self.regs[a + i]))) for i in range(q)
            )
        if fc == 1:
            a, q = struct.unpack(">HH", pdu[1:5])
            if a + q > 64:
                return bytes([fc | 0x80, 2])
            bits = [self.brk] + [0] * 63
            data = bytearray((q + 7) // 8)
            for i in range(q):
                if bits[a + i]:
                    data[i // 8] |= 1 << (i % 8)
            return bytes([1, len(data)]) + bytes(data)
        if fc == 6:
            a, v = struct.unpack(">HH", pdu[1:5])
            if a >= 64:
                return bytes([fc | 0x80, 2])
            self.set_reg(a, v)
            return pdu[:5]
        if fc == 5:
            a, v = struct.unpack(">HH", pdu[1:5])
            if a >= 64:
                return bytes([fc | 0x80, 2])
            self.set_coil(a, v == 0xFF00)
            return pdu[:5]
        if fc == 16:
            a, q, bc = struct.unpack(">HHB", pdu[1:6])
            if a + q > 64 or bc != 2 * q:
                return bytes([fc | 0x80, 2])
            for i in range(q):
                self.set_reg(a + i, struct.unpack(">H", pdu[6 + 2 * i:8 + 2 * i])[0])
            return pdu[:5]
        if fc == 15:
            a, q, bc = struct.unpack(">HHB", pdu[1:6])
            if a + q > 64:
                return bytes([fc | 0x80, 2])
            for i in range(q):
                self.set_coil(a + i, bool(pdu[6 + i // 8] >> (i % 8) & 1))
            return pdu[:5]
        return bytes([fc | 0x80, 1])

    async def handle(self, reader, writer):
        try:
            while True:
                hdr = await reader.readexactly(7)
                tid, _, ln, unit = struct.unpack(">HHHB", hdr)
                if ln < 2 or ln > 260:
                    break
                pdu = await reader.readexactly(ln - 1)
                try:
                    resp = self.process(pdu[0], pdu)
                except Exception:
                    resp = bytes([pdu[0] | 0x80, 3])
                writer.write(struct.pack(">HHHB", tid, 0, len(resp) + 1, unit) + resp)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    # ---- the physics (richer than the twin on purpose) ----
    async def simulate(self):
        p, f0, R, T = self.p, self.cfg["twin"]["f0"], self.R, self.cfg["twin"]
        last = time.perf_counter()
        while True:
            await asyncio.sleep(p["dt_ms"] / 1000)
            now = time.perf_counter()
            dt = min(now - last, 0.05)
            last = now
            if self.dist and time.time() > self.dist_until:
                self.dist = 0.0
                self.regs[R["disturbance"]["addr"]] = 0
            self.load_noise = 0.9 * self.load_noise + random.gauss(0, p["noise_load"])
            dev = self.f - f0
            p_load = (
                p["base_load"]
                + self.cfg["breaker"]["load_pu"] * self.brk
                + self.extra
                + self.dist
                + self.load_noise
            )
            p_mech = self.sp + self.p_gov + self.p_sec
            self.f += f0 / (2 * p["H"]) * (p_mech - p_load - p["D"] * dev / f0) * dt
            self.p_gov += ((-dev / (f0 * p["droop_R"])) - self.p_gov) / p["gov_tau"] * dt
            self.p_sec = max(-0.4, min(0.4, self.p_sec - p["sec_gain"] * dev * dt))
            self.f = max(40.0, min(60.0, self.f))
            v = 400 * (1 - 0.03 * (p_load - 0.7)) + random.gauss(0, 0.2)
            amps = max(0.0, p_load) * T["s_base_va"] / (math.sqrt(3) * v * p["cos_phi"])
            self.regs[R["voltage"]["addr"]] = int(round(v / R["voltage"]["scale"]))
            self.regs[R["current"]["addr"]] = int(round(amps / R["current"]["scale"]))
            true_f_reg = int(round((self.f + random.gauss(0, p["noise_f"])) / R["frequency"]["scale"]))
            self.regs[R["frequency"]["addr"]] = self.spoof_freq_reg if self.spoof_freq_reg > 0 else true_f_reg
            self.regs[22] = int(round(self.f / R["frequency"]["scale"]))  # ground-truth diagnostic register
            self.regs[R["gen_setpoint"]["addr"]] = int(round(self.sp / R["gen_setpoint"]["scale"]))
            self.regs[R["breaker"]["addr"]] = self.brk


async def main():
    cfg = load_config()
    plant = Plant(cfg)
    server = await asyncio.start_server(plant.handle, cfg["plc"]["host"], cfg["plc"]["port"])
    asyncio.create_task(plant.simulate())
    print(f"[plant] PLC listening on {cfg['plc']['host']}:{cfg['plc']['port']}", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
