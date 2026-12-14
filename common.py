"""Shared helpers: config, Modbus framing/client, shared-memory state, signed override, hash-chained audit logs."""
import asyncio
import hashlib
import hmac
import json
import os
import secrets
import struct
import tempfile
import time
import numpy as np
import yaml

WRITE_FCS = {5, 6, 15, 16}
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
GENESIS_HASH = "0" * 64


def resolve_path(cfg, key):
    p = cfg["paths"][key]
    return p if os.path.isabs(p) else os.path.join(BASE_DIR, p)


def load_config(path=None):
    path = path or os.environ.get("GUARDRAIL_CONFIG") or os.path.join(BASE_DIR, "config.yaml")
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def exception_reply(tid, unit, fc, code):
    return struct.pack(">HHHBBB", tid, 0, 3, unit, fc | 0x80, code)


class ModbusError(Exception):
    def __init__(self, code, fc):
        super().__init__(f"Modbus exception 0x{code:02X} on fc 0x{fc:02X}")
        self.code, self.fc = code, fc


class ModbusClient:
    def __init__(self, host, port, unit=1, timeout=5.0):
        self.host, self.port, self.unit, self.tid = host, port, unit, 0
        self.timeout = timeout
        self.r = self.w = None

    async def connect(self):
        self.r, self.w = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port), timeout=self.timeout
        )
        return self

    async def close(self):
        if self.w is not None:
            try:
                self.w.close()
                await self.w.wait_closed()
            except Exception:
                pass

    async def _call(self, pdu):
        self.tid = (self.tid + 1) & 0xFFFF
        self.w.write(struct.pack(">HHHB", self.tid, 0, len(pdu) + 1, self.unit) + pdu)
        await self.w.drain()
        hdr = await asyncio.wait_for(self.r.readexactly(7), timeout=self.timeout)
        _, _, ln, _ = struct.unpack(">HHHB", hdr)
        body = await asyncio.wait_for(self.r.readexactly(ln - 1), timeout=self.timeout)
        if body[0] & 0x80:
            raise ModbusError(body[1], body[0] & 0x7F)
        return body

    async def send_raw(self, raw_bytes):
        self.w.write(raw_bytes)
        await self.w.drain()
        try:
            hdr = await asyncio.wait_for(self.r.readexactly(7), timeout=1.0)
            _, _, ln, _ = struct.unpack(">HHHB", hdr)
            body = await asyncio.wait_for(self.r.readexactly(ln - 1), timeout=1.0)
            return hdr + body
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            return b""

    async def read_holding(self, addr, count):
        b = await self._call(struct.pack(">BHH", 3, addr, count))
        return list(struct.unpack(">%dH" % (b[1] // 2), b[2:2 + b[1]]))

    async def read_coils(self, addr, count):
        b = await self._call(struct.pack(">BHH", 1, addr, count))
        data = b[2:2 + b[1]]
        return [bool((data[i // 8] >> (i % 8)) & 1) for i in range(count)]

    async def write_register(self, addr, val):
        await self._call(struct.pack(">BHH", 6, addr, val))

    async def write_registers(self, addr, vals):
        await self._call(
            struct.pack(">BHHB", 16, addr, len(vals), 2 * len(vals))
            + struct.pack(">%dH" % len(vals), *vals)
        )

    async def write_coil(self, addr, on):
        await self._call(struct.pack(">BHH", 5, addr, 0xFF00 if on else 0))


# ---- shared state between fast path, slow path, and GOOSE monitor ----
N_HEADER = 16
H = dict(
    seq=0,
    expires=1,
    slow_hb=2,
    f=3,
    v=4,
    i=5,
    extra=6,
    sp=7,
    brk=8,
    telem_t=9,
    suspect=10,
    x_now=11,
    fast_hb=12,
    f_est=13,
    telem_seq=14,
)


def grid(cfg):
    e = cfg["envelope"]
    return np.arange(e["grid_min"], e["grid_max"] + 1e-9, e["grid_step"])


def state_path(cfg=None):
    port = cfg["proxy"]["listen_port"] if cfg else "default"
    return os.path.join(tempfile.gettempdir(), f"guardrail_state_{port}.bin")


def open_state(cfg, create):
    n = len(grid(cfg))
    size = N_HEADER + 3 * n
    path = state_path(cfg)
    if create:
        for attempt in range(5):
            try:
                m = np.memmap(path, dtype="float64", mode="w+", shape=(size,))
                m[:] = 0
                m.flush()
                return m, n
            except PermissionError:
                time.sleep(0.15)
        m = np.memmap(path, dtype="float64", mode="r+", shape=(size,))
        m[:] = 0
        m.flush()
        return m, n
    else:
        for _ in range(100):
            if os.path.exists(path) and os.path.getsize(path) == size * 8:
                break
            time.sleep(0.1)
        else:
            raise SystemExit("state file not found: start slowpath.py first")
        m = np.memmap(path, dtype="float64", mode="r+", shape=(size,))
    return m, n


def views(m, n):
    return (
        m[:N_HEADER],
        m[N_HEADER:N_HEADER + n],
        m[N_HEADER + n:N_HEADER + 2 * n],
        m[N_HEADER + 2 * n:],
    )


# ---- Windows-safe JSON write ----
def write_json_atomic(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)
    for _ in range(6):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            time.sleep(0.01)


# ---- Signed, time-limited operator override ----
def _override_secret(cfg):
    sec = os.environ.get("GUARDRAIL_OVERRIDE_SECRET") or cfg.get("security", {}).get("override_secret", "guardrail-default")
    return sec.encode("utf-8")


def _sign_payload(secret_bytes, payload_dict):
    canonical = json.dumps(payload_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret_bytes, canonical, hashlib.sha256).hexdigest()


def issue_override_token(cfg, operator="operator", reason="emergency_override", ttl_s=None):
    now = time.time()
    ttl = ttl_s if ttl_s is not None else cfg.get("security", {}).get("override_ttl_s", 30)
    payload = {
        "token_id": secrets.token_hex(4),
        "operator": operator,
        "reason": reason,
        "issued_at": round(now, 3),
        "expires_at": round(now + float(ttl), 3),
    }
    token = dict(payload, sig=_sign_payload(_override_secret(cfg), payload))
    path = resolve_path(cfg, "override")
    write_json_atomic(path, token)
    return token


def verify_override_token(cfg):
    path = resolve_path(cfg, "override")
    if not os.path.exists(path):
        return False, "no override token"
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return False, "invalid override token format"
    sig = data.get("sig", "")
    payload = {k: v for k, v in data.items() if k != "sig"}
    expected = _sign_payload(_override_secret(cfg), payload)
    if not hmac.compare_digest(str(sig), expected):
        return False, "override signature mismatch (tampered)"
    if time.time() > float(data.get("expires_at", 0)):
        return False, "override token expired"
    return True, data


def clear_override_token(cfg):
    path = resolve_path(cfg, "override")
    if os.path.exists(path):
        try:
            os.remove(path)
        except OSError:
            pass


# ---- Hash-chained tamper-evident audit log ----
def compute_event_hash(prev_hash, event_body):
    canonical = json.dumps(event_body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(f"{prev_hash}|{canonical}".encode("utf-8")).hexdigest()


class HashChainLogger:
    def __init__(self, path):
        self.path = path
        self.seq = 0
        self.prev_hash = GENESIS_HASH
        if os.path.exists(path) and os.path.getsize(path) > 0:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    last_line = ""
                    for line in f:
                        if line.strip():
                            last_line = line.strip()
                    if last_line:
                        obj = json.loads(last_line)
                        self.seq = int(obj.get("seq", 0))
                        self.prev_hash = obj.get("hash", GENESIS_HASH)
            except Exception:
                pass
        self._fp = open(path, "a", encoding="utf-8", buffering=1)

    def append(self, event):
        self.seq += 1
        body = dict(event, seq=self.seq, prev_hash=self.prev_hash)
        h = compute_event_hash(self.prev_hash, body)
        record = dict(body, hash=h)
        self.prev_hash = h
        line = json.dumps(record, separators=(",", ":"))
        self._fp.write(line + "\n")
        return record

    def flush(self):
        self._fp.flush()

    def close(self):
        try:
            self._fp.flush()
            self._fp.close()
        except Exception:
            pass


def verify_hash_chain(path):
    if not os.path.exists(path):
        return True, 0, None
    prev_hash = GENESIS_HASH
    count = 0
    try:
        with open(path, "r", encoding="utf-8") as f:
            for idx, line in enumerate(f, 1):
                s = line.strip()
                if not s:
                    continue
                obj = json.loads(s)
                h = obj.get("hash")
                body = {k: v for k, v in obj.items() if k != "hash"}
                if body.get("prev_hash") != prev_hash:
                    return False, count, f"line {idx}: prev_hash mismatch"
                expected = compute_event_hash(prev_hash, body)
                if h != expected:
                    return False, count, f"line {idx}: hash mismatch (tampered)"
                prev_hash = h
                count += 1
        return True, count, None
    except Exception as exc:
        return False, count, f"parse error: {exc}"
