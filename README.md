# Guardrail

**A physics-aware safety gate for legacy power-grid controllers.**

Guardrail is an inline proxy that sits between SCADA and an unmodified PLC. Before any write command reaches the PLC, it runs a dry-run simulation of the grid's swing equation and checks whether the command would push frequency out of range. Reads pass straight through, and the PLC is never touched.

> **Track:** Critical Infrastructure / OT Security
> **Team:** `PRICKZO`
> **Event:** HACKZ'26

---

## The Problem

Legacy PLCs run breakers, generators, and valves on microgrids such as campuses, hospitals, factories, and remote sites. They often cannot be patched, and Modbus has no authentication.

- **Valid but harmful commands:** A perfectly valid write can push grid frequency out of range within milliseconds.
- **Existing tools fall short:** Firewalls and IDS check packet format, not physical effect. Blocking everything during a fault can stop operator recovery and deepen an outage. Software in the protection path risks the 3–4 ms trip deadline.

**Real incidents**
- **Ukraine 2015:** Legitimate commands tripped breakers at about 30 substations, leaving around 225,000 customers without power. Industroyer automated the attack in 2016.
- **Oldsmar 2021:** A remote setpoint change raised lye dosing from 100 ppm to 11,100 ppm.

---

## The Solution

Guardrail is a small box between SCADA and the PLC. Every write command is test-run on a physics model of the grid before it is allowed through.

1. **Reads** pass straight through.
2. **Writes** (Modbus function codes `0x05`, `0x06`, `0x0F`, `0x10`) are inspected.
3. The model compares two futures over the next 500 ms: **command applied** vs. **command blocked**.
4. Safe commands are forwarded. Harmful commands are rejected, and the PLC keeps its last safe state. Recovery commands pass if blocking would be worse.

### Verdicts

| Verdict | Predicted frequency | Action |
|---|---|---|
| `GREEN` | 49.8–50.2 Hz | Forward |
| `YELLOW` | 49.5–49.8 or 50.2–50.5 Hz | Rate-limit to 1 write per 2 s, alert |
| `RED` | Outside 49.5–50.5 Hz | Reject with `0x04` (unless blocking is worse) |
| `TIMEOUT` | Over 10 ms | Reads pass, writes return `0x06` (Busy) |

### Problem → Answer

| Problem | Our answer |
|---|---|
| PLC can't be patched | External proxy, no PLC change |
| Firewalls ignore physics | Swing-equation dry run |
| Blocking can make things worse | Two-future comparison |
| GOOSE needs a 3–4 ms response | Passive monitoring only |

**Why not ML?** The approach is deterministic physics. It needs no attack dataset, and every decision comes with a human-readable reason.

---

## Architecture

```
SCADA ──► [ Allowlist → Flood & default-deny checks → Table lookup ] ──► PLC (:1502)
              │                    ▲                       (unmodified)
              │          Slow Path twin (200 ms)
              │          refreshes the envelope table
              ▼
        events.jsonl (hash-chained) · telemetry.jsonl · goose_events.jsonl · stats.json
              │
              ▼
        Live HMI dashboard (:8501)

GOOSE traffic is mirrored read-only (UDP :5021).
```

| Layer | Components |
|---|---|
| Interface | Live HMI `dashboard.py` (:8501), SCADA master `scada.py` |
| Application | Inline Modbus proxy / Fast Path `fastpath.py` (:5020) |
| Processing | Slow Path estimator and envelope builder `slowpath.py`, `twin.py`; GOOSE monitor (UDP :5021) |
| Storage | Shared-memory envelope table, `events.jsonl`, `telemetry.jsonl`, `goose_events.jsonl`, `stats.json` |
| External | Unmodified PLC and plant (:1502), per-site `config.yaml` |

---

## Key Features

- **Fast Path:** Decides in about 24 µs using a lookup table that the Slow Path refreshes every 200 ms.
- **Two-plane design:** Heavy math runs in the background, so the live check is a single table lookup.
- **Two-future comparison:** Weighs the harm of applying a command against the harm of blocking it.
- **Spoof resilience:** Rate-of-change limits, per-step consistency checks, and a frozen-sensor detector. On suspicion, the box switches to its own estimated frequency (`f_est`).
- **Protocol guards:** Strict Modbus header and PDU validation, a 3-second breaker-toggle rule, and a flood limit of 25 writes/s.
- **Access control:** IP allowlist, default-deny (only `HR10`, `HR11`, and `COIL0` are writable), and emergency override gated by a PIN that issues a 30-second HMAC-SHA256 token.
- **Tamper-evident audit log:** Every decision is SHA-256 hash-chained, so any edited entry is detectable.
- **Fail-safe behavior:** The box never generates its own writes. Reads fail open. The GOOSE tap is passive, so it cannot delay a trip.
- **Live dashboard:** Frequency traces, verdicts, reasons, and the hash-chained log.

---

## Threats Covered

Mapped to MITRE ATT&CK for ICS:

- `T0855`: Unauthorized command message
- `T0831`: Manipulation of control
- `T0836`: Modify parameter
- `T0856`: Spoof reporting message
- `T0814`: Denial of service (write flooding)
- Malformed-packet fuzzing
- GOOSE replay

---

## Tech Stack

- Python 3.11 (`asyncio`, `mmap`, `hmac`, `hashlib`)
- NumPy, PyYAML
- HTML5 Canvas dashboard

**Core model:** A single-machine swing equation solved with 5 ms Euler steps over 500 ms, evaluated for 401 load-imbalance points at once.

---

## Getting Started

### Prerequisites

- Python 3.11+
- Modbus TCP client or SCADA master for testing (optional)

### Install

```bash
git clone <repo-url>
cd guardrail
pip install numpy pyyaml
```

### Configure

Create or edit `config.yaml` for your site. It holds the live-signal mapping (V, I, f, setpoint, breaker state) and the envelope parameters. No attack dataset is needed.

### Run

```bash
python run_demo.py
```

This starts the six cooperating processes. Then open the dashboard at `http://localhost:8501`.

---

## Evaluation

Fixed-seed benchmark covering latency, attack detection, false positives, and log integrity.

| Metric | Result |
|---|---|
| Lookup latency | 24.1 µs p50 / 50.7 µs p99 |
| Speedup vs. live twin | 20.5× (live twin takes 493.5 µs) |
| Attacks caught | 104 / 105 (99.05%) across 7 attack classes |
| False positives | 0 / 100 genuine writes during 25 real faults |
| Audit log | 306 / 306 records verified |
| Round trip (end to end) | 1.68 ms p50, well under the 100–500 ms SCADA cycle |

**Known limitation:** Spoof detection catches 14 of 15 spoofing attempts, not 100%. The live dashboard figures (p50 ≈ 345 µs, p99 ≈ 1110 µs) include the proxy, logging, and twin fallback. The 24.1 µs figure is the isolated table lookup measured by `benchmark.py`.

---

## Limitations and Roadmap

| Challenge | Mitigation |
|---|---|
| Large multi-bus grids | Focus on islanded microgrids now; multi-bus via pandapower next |
| Attacker spoofs V, I, and f consistently | Physics tracking now; independent sensing later |
| Box failure on the wire | Hardware bypass relay plus watchdog |

**Next steps:** Per-site configuration, a Rust or Go fast path, DNP3 and IEC 60870-5-104 support, and learned site baselines.

---

## Repository Structure

```
guardrail/
├── run_demo.py        # starts all six processes
├── fastpath.py        # inline Modbus proxy / Fast Path
├── slowpath.py        # envelope estimator and builder
├── twin.py            # physics twin (swing equation)
├── dashboard.py       # live HMI
├── scada.py           # SCADA master
├── benchmark.py       # fixed-seed evaluation
├── config.yaml        # per-site configuration
└── README.md
```

---

## References

- NIST SP 800-82 Rev. 3, *Guide to Operational Technology (OT) Security*
- IEC 61850 and IEC 62351
- ISA/IEC 62443
- MITRE ATT&CK for ICS (Ukraine 2015 and Industroyer 2016 campaigns)
- CISA advisories: Industroyer/CrashOverride, TRITON, Unitronics PLC
- Oldsmar water treatment plant incident reports (2021)
- `<add one or two FDIA-detection survey papers you have read, with authors and year>`

---


## License

`<choose a license, e.g. MIT>`
