#!/usr/bin/env python3
"""Cross-platform one-command hackathon launcher (Windows, macOS, Linux).
Starts: plant.py -> slowpath.py -> fastpath.py -> goose_monitor.py -> scada.py -> dashboard.py"""
import os
import signal
import subprocess
import sys
import time
from common import BASE_DIR, load_config, resolve_path


def main():
    cfg = load_config()
    logs_dir = os.path.join(BASE_DIR, "logs")
    os.makedirs(logs_dir, exist_ok=True)

    # Clean transient runtime files from previous session
    for key in ("events", "telemetry", "goose_events", "stats", "override"):
        p = resolve_path(cfg, key)
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError:
                pass

    plan = [
        ("plant", "plant.py", 0.4),
        ("slow", "slowpath.py", 0.5),
        ("fast", "fastpath.py", 0.4),
        ("goose", "goose_monitor.py", 0.2),
        ("scada", "scada.py", 0.2),
        ("dash", "dashboard.py", 0.2),
    ]

    procs = []
    files = []
    try:
        for name, script, wait_s in plan:
            log_fp = open(os.path.join(logs_dir, f"{name}.log"), "w", encoding="utf-8")
            files.append(log_fp)
            p = subprocess.Popen(
                [sys.executable, os.path.join(BASE_DIR, script)],
                cwd=BASE_DIR,
                stdout=log_fp,
                stderr=subprocess.STDOUT,
            )
            procs.append((name, p))
            time.sleep(wait_s)
            if p.poll() is not None:
                print(f"[launcher] ERROR: {script} exited early! Check logs/{name}.log", flush=True)
                raise SystemExit(1)

        dcfg = cfg.get("dashboard", {})
        url = f"http://{dcfg.get('host', '127.0.0.1')}:{dcfg.get('port', 8501)}"
        print("=" * 64)
        print("  PHYSICS-AWARE BITW GUARDRAIL IS LIVE")
        print(f"  Dashboard HMI : {url}")
        print(f"  Modbus Proxy  : 127.0.0.1:{cfg['proxy']['listen_port']} -> PLC 127.0.0.1:{cfg['plc']['port']}")
        print(f"  GOOSE Tap     : 127.0.0.1:{cfg['goose']['listen_port']} (passive alert-only)")
        print("  CLI Demo Commands (in another terminal):")
        print("    python spike.py")
        print("    python attack.py breaker | load | spoof | flood | malformed | unauthorized | goose_replay")
        print("    python benchmark.py")
        print("  Press Ctrl-C to stop all services.")
        print("=" * 64, flush=True)

        while True:
            for name, p in procs:
                if p.poll() is not None:
                    print(f"[launcher] WARNING: {name} exited with code {p.returncode} (see logs/{name}.log)", flush=True)
                    return
            time.sleep(1.0)
    except KeyboardInterrupt:
        print("\n[launcher] Shutting down guardrail stack...", flush=True)
    finally:
        for _, p in reversed(procs):
            if p.poll() is None:
                p.terminate()
        for _, p in reversed(procs):
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
        for fp in files:
            try:
                fp.close()
            except Exception:
                pass


if __name__ == "__main__":
    main()
