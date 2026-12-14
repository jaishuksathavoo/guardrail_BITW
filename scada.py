#!/usr/bin/env python3
"""Normal SCADA master: polls every 500 ms, sends routine setpoints and frequency recovery."""
import asyncio
import random
import time
from common import load_config, ModbusClient, ModbusError


async def main():
    cfg = load_config()
    R = cfg["registers"]
    target, n, last_rec = 700, 0, 0.0

    while True:
        c = ModbusClient("127.0.0.1", cfg["proxy"]["listen_port"])
        try:
            await c.connect()
            print(f"[scada] connected to guardrail at 127.0.0.1:{cfg['proxy']['listen_port']}", flush=True)
            while True:
                regs = await c.read_holding(0, 23)
                f, v, i, sp, brk = regs[2] * 0.01, regs[0] * 0.1, regs[1] * 0.1, regs[11], regs[12]
                n += 1
                if n % 4 == 0:
                    print(
                        f"[scada] f={f:6.2f} Hz  V={v:5.1f}  I={i:5.1f} A  sp={sp}  breaker={'closed' if brk else 'open'}",
                        flush=True,
                    )
                now = time.time()
                if abs(f - 50.0) > 0.15 and now - last_rec > 2.0:
                    step = min(150, int(400 * abs(f - 50.0)))
                    target = max(500, min(1000, target + (step if f < 50.0 else -step)))
                    last_rec = now
                    try:
                        await c.write_register(R["gen_setpoint"]["addr"], target)
                        print(f"[scada] recovery setpoint -> {target}: ACCEPTED", flush=True)
                    except ModbusError as e:
                        print(f"[scada] recovery setpoint -> {target}: REJECTED (exception 0x{e.code:02X})", flush=True)
                elif n % 8 == 0:
                    val = target + random.randint(-5, 5)
                    try:
                        await c.write_register(R["gen_setpoint"]["addr"], val)
                        print(f"[scada] routine setpoint -> {val}: ACCEPTED", flush=True)
                    except ModbusError as e:
                        print(f"[scada] routine setpoint -> {val}: REJECTED (exception 0x{e.code:02X})", flush=True)
                await asyncio.sleep(0.5)
        except (ConnectionError, OSError, asyncio.IncompleteReadError, asyncio.TimeoutError):
            await c.close()
            await asyncio.sleep(0.5)


if __name__ == "__main__":
    asyncio.run(main())
