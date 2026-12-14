#!/usr/bin/env python3
"""REAL load spike (physical fault, not an attack): goes straight to the plant, not through the guardrail."""
import asyncio
import sys
from common import load_config, ModbusClient


async def trigger_spike(mag=150):
    cfg = load_config()
    c = await ModbusClient(cfg["plc"]["host"], cfg["plc"]["port"]).connect()
    try:
        await c.write_register(cfg["registers"]["disturbance"]["addr"], mag)
        msg = f"[spike] physical load increase of {mag/1000:.3f} pu for {cfg['plant']['disturbance_secs']} s"
        print(msg, flush=True)
        return msg
    finally:
        await c.close()


if __name__ == "__main__":
    mag = int(sys.argv[1]) if len(sys.argv) > 1 else 150
    asyncio.run(trigger_spike(mag))
