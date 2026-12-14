# Physics-Aware BITW Digital Twin Guardrail (v2 — Hackathon Ready)

Bump-in-the-wire (BITW) Modbus TCP guardrail for legacy PLCs: dry-runs every write command against a single-machine swing-equation digital twin using a two-plane fast/slow architecture, plus passive GOOSE SPAN monitoring and v2 ICS security hardening.

## Quick Start (One Command, Zero Admin Rights)

### Requirements
Only `numpy` and `pyyaml` are required (no Streamlit/Scapy/admin/WinPcap needed):
```bash
pip install -r requirements.txt
```

### Launch Full Stack
**Windows:**
```powershell
python run_demo.py
# or double-click run_demo.bat
```
**Linux / macOS:**
```bash
python3 run_demo.py
# or ./run_demo.sh
```
Then open the live HMI dashboard in your browser:
**http://127.0.0.1:8501**

## Architecture (Two-Plane Fast Path / Slow Path)
```
                 SCADA / HMI (scada.py)
                     |  Modbus TCP (port 5020)
                     v
+--------------------------------------------------+
| FAST PATH (fastpath.py - deterministic proxy)    |
|  - IP allowlist, flood limit, default-deny       |
|  - Reads pass untouched; writes -> envelope      |
|    table lookup (us) or 10ms live-twin fallback  |
|  - Signed override & hash-chained audit logs     |
+--------------------------------------------------+
     ^ reads envelope (mmap)          | telemetry & writes
     |                                v
+--------------------------------------------------+
| SLOW PATH (slowpath.py - Python control plane)   |
|  - Spoof-resilient f_est + physics consistency   |
|  - Rebuilds 401-point envelope every 200 ms      |
+--------------------------------------------------+
     |
     | (fastpath forwards approved writes to port 1502)
     v
Legacy PLC / Plant (plant.py)  ---  Passive GOOSE Tap (goose_monitor.py, UDP 5021, alert-only)
```

## Run Benchmark & Security Suite
Generates `benchmark_results.json` (displayed automatically on the dashboard):
```bash
python benchmark.py
```

## CLI Demo Commands (or click buttons in the Dashboard)
- `python spike.py` — Injects a physical `+0.15 pu` load disturbance directly at the plant (SCADA recovery **passes**).
- `python attack.py breaker` — Rapid breaker-toggle attack (**blocked** by physics & sequence rule).
- `python attack.py load` — Malicious `0.60 pu` load injection (**blocked**).
- `python attack.py setpoint` — Malicious `0.20 pu` generator drop (**blocked**).
- `python attack.py spoof` — Spoofed telemetry (`50.00 Hz`) + hidden drop (**caught** by twin-tracked `f_est`).
- `python attack.py flood` — Write DoS burst (**rate-capped**).
- `python attack.py malformed` — Malformed MBAP/PDU fuzzing (**rejected**).
- `python attack.py unauthorized` — Write to non-whitelisted register (**blocked** by default-deny).
- `python attack.py goose_replay` — Spoofed GOOSE trip frame to passive SPAN tap (**alerted**).

## 3-Minute Live Hackathon Demo Script
1. **Show Limits First**: Single-generator islanded microgrid scope, passive-only GOOSE monitoring (first, do no harm), and model-aware attacker limitation.
2. **Real Load Spike (`1. Real Load Spike` button)**: Plant frequency dips naturally. Telemetry matches the twin (`TRUSTED`), so SCADA's recovery command **passes** (GREEN/YELLOW).
3. **Breaker / Load / Spoof Attacks**: Trigger `2. Breaker Toggle` and `4. Spoofed Telemetry`. Commands are **rejected** in microseconds (`RED`, Modbus exception `0x04`) while frequency holds steady.
4. **Operator Override & Tamper-Evident Audit**: Enter PIN `2026` to issue a time-limited HMAC-signed override, verify the hash-chained audit log badge (`VERIFIED`), and show `benchmark.py` numbers (`p50`/`p99` µs, detection rate, false-positive rate).
