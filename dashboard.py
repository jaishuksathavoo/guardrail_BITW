#!/usr/bin/env python3
"""Single-screen live SCADA Guardrail Dashboard (zero external UI dependencies).
Serves HTML5 Canvas waveforms, traffic-light verdict, latency panel, signed operator
override, hash-chain audit verification, and one-click hackathon demo triggers."""
import asyncio
import json
import os
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from common import (
    clear_override_token,
    issue_override_token,
    load_config,
    resolve_path,
    verify_hash_chain,
    verify_override_token,
)
import spike
import attack


def tail_jsonl(path, limit):
    if not os.path.exists(path):
        return []
    dq = deque(maxlen=limit)
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if s:
                    try:
                        dq.append(json.loads(s))
                    except Exception:
                        pass
    except Exception:
        pass
    return list(dq)


def read_json(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


HTML_PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Physics-Aware BITW Digital Twin Guardrail</title>
<style>
  :root {
    --bg: #f3f4f6; --card: #ffffff; --border: #d1d5db; --text: #111827; --muted: #4b5563;
    --green: #15803d; --yellow: #a16207; --red: #b91c1c; --blue: #1d4ed8; --purple: #6d28d9;
  }
  * { box-sizing: border-box; font-family: "Segoe UI", Arial, sans-serif; }
  body { margin: 0; background: var(--bg); color: var(--text); padding: 14px; }
  .topbar { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px;
            background:var(--card); border:1px solid var(--border); border-radius:4px; padding:10px 14px; margin-bottom:10px; }
  .title { font-size:17px; font-weight:700; }
  .sub { font-size:12px; color:var(--muted); }
  .badges { display:flex; flex-wrap:wrap; gap:6px; align-items:center; }
  .badge { padding:3px 8px; border-radius:4px; font-size:12px; font-weight:600; border:1px solid var(--border); background:#f9fafb; color:var(--text); }
  .ok { color:var(--green); border-color:#86efac; background:#f0fdf4; }
  .warn { color:var(--yellow); border-color:#fde047; background:#fefce8; }
  .bad { color:var(--red); border-color:#fca5a5; background:#fef2f2; }
  .grid { display:grid; grid-template-columns: 2fr 1fr; gap:10px; margin-bottom:10px; }
  @media (max-width:1000px){ .grid{ grid-template-columns:1fr; } }
  .card { background:var(--card); border:1px solid var(--border); border-radius:4px; padding:12px 14px; }
  .card h3 { margin:0 0 8px 0; font-size:13px; font-weight:700; color:#374151; border-bottom:1px solid #e5e7eb; padding-bottom:5px; }
  canvas { width:100%; height:220px; background:#ffffff; border:1px solid #d1d5db; border-radius:4px; display:block; }
  .light-wrap { display:flex; align-items:center; gap:14px; margin-bottom:10px; }
  .lights { display:flex; flex-direction:column; gap:6px; background:#e5e7eb; padding:7px; border-radius:4px; border:1px solid var(--border); }
  .bulb { width:24px; height:24px; border-radius:50%; opacity:0.22; }
  .bulb.g { background:#16a34a; } .bulb.y { background:#eab308; } .bulb.r { background:#dc2626; }
  .bulb.on { opacity:1; border:2px solid #111827; }
  .verdict-title { font-size:18px; font-weight:700; }
  .verdict-why { font-size:13px; color:#374151; margin-top:4px; line-height:1.35; }
  .kpis { display:grid; grid-template-columns: repeat(4, 1fr); gap:8px; margin-top:8px; }
  .kpi { background:#f9fafb; border:1px solid #e5e7eb; border-radius:4px; padding:7px 8px; }
  .kpi .lbl { font-size:11px; color:var(--muted); }
  .kpi .val { font-size:16px; font-weight:700; margin-top:2px; font-family:Consolas, monospace; }
  .controls { display:flex; flex-wrap:wrap; gap:6px; align-items:center; }
  button { cursor:pointer; border:1px solid #9ca3af; background:#f9fafb; color:var(--text);
           padding:6px 10px; border-radius:4px; font-size:12px; font-weight:600; }
  button:hover { background:#e5e7eb; }
  button.btn-g { border-color:#86efac; background:#dcfce7; color:#14532d; }
  button.btn-g:hover { background:#bbf7d0; }
  button.btn-r { border-color:#fca5a5; background:#fee2e2; color:#7f1d1d; }
  button.btn-r:hover { background:#fecaca; }
  button.btn-y { border-color:#fde047; background:#fef9c3; color:#713f12; }
  button.btn-y:hover { background:#fef08a; }
  input[type=password] { background:#ffffff; border:1px solid var(--border); color:var(--text);
                         padding:5px 8px; border-radius:4px; width:80px; font-size:12px; }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th, td { text-align:left; padding:6px 8px; border-bottom:1px solid #e5e7eb; }
  th { color:#374151; font-weight:600; position:sticky; top:0; background:#f9fafb; }
  .scroll { max-height:230px; overflow-y:auto; }
  .pill { padding:2px 6px; border-radius:3px; font-weight:700; font-size:11px; border:1px solid transparent; }
  .pill.GREEN { background:#dcfce7; color:#15803d; border-color:#86efac; }
  .pill.YELLOW { background:#fef9c3; color:#a16207; border-color:#fde047; }
  .pill.RED { background:#fee2e2; color:#b91c1c; border-color:#fca5a5; }
  .pill.TIMEOUT { background:#ede9fe; color:#6d28d9; border-color:#c4b5fd; }
  .bottom-grid { display:grid; grid-template-columns: 2fr 1fr; gap:10px; }
  @media (max-width:1000px){ .bottom-grid{ grid-template-columns:1fr; } }
  .legend { display:flex; gap:14px; font-size:11px; color:var(--muted); margin-top:6px; flex-wrap:wrap; }
  .dot { display:inline-block; width:9px; height:9px; border-radius:50%; margin-right:4px; }
</style>
</head>
<body>
  <div class="topbar">
    <div>
      <div class="title">Physics-Aware BITW Digital Twin Guardrail <span id="site-lbl" style="color:var(--blue)"></span></div>
      <div class="sub">Two-Plane Architecture: Microsecond Envelope Lookup (Fast Path) + 500ms Swing-Equation Twin (Slow Path) + Passive GOOSE SPAN Tap</div>
    </div>
    <div class="badges">
      <span id="freq-badge" class="badge">f = --.-- Hz</span>
      <span id="brk-badge" class="badge">Breaker: --</span>
      <span id="trust-badge" class="badge ok">Telemetry: TRUSTED</span>
      <span id="chain-badge" class="badge ok">Audit Chain: --</span>
      <span id="ov-badge" class="badge">Override: OFF</span>
    </div>
  </div>

  <div class="card" style="margin-bottom:12px;">
    <h3>Hackathon Live Demo Triggers &amp; Signed Operator Override</h3>
    <div class="controls">
      <button class="btn-g" onclick="trigger('spike')">1. Real Load Spike (+0.15 pu fault)</button>
      <button class="btn-r" onclick="trigger('breaker')">2. Breaker Toggle Attack</button>
      <button class="btn-r" onclick="trigger('load')">3. Load Injection Attack (0.60 pu)</button>
      <button class="btn-r" onclick="trigger('spoof')">4. Spoofed Telemetry Attack</button>
      <button class="btn-y" onclick="trigger('flood')">5. Flood DoS Burst</button>
      <button class="btn-y" onclick="trigger('unauthorized')">6. Unauthorized Reg Write</button>
      <button class="btn-y" onclick="trigger('goose_replay')">7. Passive GOOSE Replay</button>
      <span style="flex:1"></span>
      <input id="pin" type="password" value="2026" placeholder="PIN"/>
      <button class="btn-y" onclick="overrideCmd('enable')">Issue Signed Override (30s)</button>
      <button onclick="overrideCmd('clear')">Clear Override</button>
      <span id="action-msg" style="font-size:12px;color:var(--blue)"></span>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <h3>Live Grid Frequency &amp; Voltage Telemetry</h3>
      <canvas id="chart" width="820" height="220"></canvas>
      <div class="legend">
        <span><span class="dot" style="background:#0284c7"></span>Reported f (Hz)</span>
        <span><span class="dot" style="background:#7c3aed"></span>Twin-Tracked f_est (Hz)</span>
        <span><span class="dot" style="background:#16a34a"></span>True Plant f (Hz)</span>
        <span><span class="dot" style="background:#dc2626"></span>Red Limits (49.5 / 50.5 Hz)</span>
        <span><span class="dot" style="background:#ca8a04"></span>Green Band (49.8 / 50.2 Hz)</span>
      </div>
    </div>

    <div class="card">
      <h3>Traffic-Light Verdict &amp; Latency</h3>
      <div class="light-wrap">
        <div class="lights">
          <div id="bulb-r" class="bulb r"></div>
          <div id="bulb-y" class="bulb y"></div>
          <div id="bulb-g" class="bulb g"></div>
        </div>
        <div>
          <div id="verdict-title" class="verdict-title">MONITORING</div>
          <div id="verdict-why" class="verdict-why">Waiting for write commands through Modbus proxy...</div>
        </div>
      </div>
      <div class="kpis">
        <div class="kpi"><div class="lbl">p50 Latency</div><div id="kpi-p50" class="val">-- µs</div></div>
        <div class="kpi"><div class="lbl">p99 Latency</div><div id="kpi-p99" class="val">-- µs</div></div>
        <div class="kpi"><div class="lbl">Passed</div><div id="kpi-pass" class="val" style="color:var(--green)">0</div></div>
        <div class="kpi"><div class="lbl">Blocked</div><div id="kpi-blk" class="val" style="color:var(--red)">0</div></div>
      </div>
      <div class="kpis">
        <div class="kpi"><div class="lbl">Reads</div><div id="kpi-reads" class="val">0</div></div>
        <div class="kpi"><div class="lbl">Sec Drops</div><div id="kpi-sec" class="val">0</div></div>
        <div class="kpi"><div class="lbl">Spoof Alerts</div><div id="kpi-spoof" class="val">0</div></div>
        <div class="kpi"><div class="lbl">Overrides</div><div id="kpi-ov" class="val">0</div></div>
      </div>
    </div>
  </div>

  <div class="bottom-grid">
    <div class="card">
      <h3>Hash-Chained Guardrail Decision Log (events.jsonl)</h3>
      <div class="scroll">
        <table>
          <thead><tr><th>Seq</th><th>FC</th><th>Target</th><th>Verdict</th><th>Action</th><th>µs</th><th>Physical Reason</th></tr></thead>
          <tbody id="ev-body"></tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <h3>Passive GOOSE SPAN Tap &amp; Benchmark</h3>
      <div id="bench-box" style="font-size:12px;color:#1f2937;margin-bottom:8px;padding:8px;background:#f9fafb;border-radius:4px;border:1px solid #e5e7eb;">
        Run <code>python benchmark.py</code> to populate benchmark metrics.
      </div>
      <div class="scroll" style="max-height:150px;">
        <table>
          <thead><tr><th>Verdict</th><th>MAC / Seq</th><th>Reason</th></tr></thead>
          <tbody id="goose-body"></tbody>
        </table>
      </div>
    </div>
  </div>

<script>
async function trigger(kind) {
  document.getElementById('action-msg').textContent = 'Running ' + kind + '...';
  const r = await fetch('/api/trigger', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({kind})});
  const d = await r.json();
  document.getElementById('action-msg').textContent = d.message || 'Done';
}
async function overrideCmd(action) {
  const pin = document.getElementById('pin').value;
  const r = await fetch('/api/override', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({action, pin})});
  const d = await r.json();
  document.getElementById('action-msg').textContent = d.message || '';
}

function drawChart(telem) {
  const c = document.getElementById('chart'), ctx = c.getContext('2d');
  const W = c.width, H = c.height;
  ctx.clearRect(0, 0, W, H);
  const padL = 44, padR = 14, padT = 14, padB = 22;
  const fMin = 49.0, fMax = 51.0;
  const yOf = f => padT + (fMax - Math.max(fMin, Math.min(fMax, f))) / (fMax - fMin) * (H - padT - padB);

  // Red & green bands
  ctx.strokeStyle = 'rgba(239,68,68,0.65)'; ctx.lineWidth = 1.2; ctx.setLineDash([5,4]);
  [50.5, 49.5].forEach(val => { const y=yOf(val); ctx.beginPath(); ctx.moveTo(padL,y); ctx.lineTo(W-padR,y); ctx.stroke(); });
  ctx.strokeStyle = 'rgba(234,179,8,0.45)';
  [50.2, 49.8].forEach(val => { const y=yOf(val); ctx.beginPath(); ctx.moveTo(padL,y); ctx.lineTo(W-padR,y); ctx.stroke(); });
  ctx.setLineDash([]);
  ctx.strokeStyle = '#e5e7eb';
  const y50 = yOf(50.0); ctx.beginPath(); ctx.moveTo(padL,y50); ctx.lineTo(W-padR,y50); ctx.stroke();

  ctx.fillStyle = '#374151'; ctx.font = '11px Consolas, monospace';
  [51.0, 50.5, 50.0, 49.5, 49.0].forEach(v => ctx.fillText(v.toFixed(1), 6, yOf(v)+4));

  if (!telem.length) return;
  const plotLine = (key, color, width) => {
    ctx.strokeStyle = color; ctx.lineWidth = width; ctx.beginPath();
    telem.forEach((p, idx) => {
      const x = padL + (idx / Math.max(1, telem.length - 1)) * (W - padL - padR);
      const y = yOf(p[key]);
      if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.stroke();
  };
  plotLine('f_true', '#16a34a', 1.6);
  plotLine('f_est', '#7c3aed', 1.8);
  plotLine('f', '#0284c7', 2.2);
}

async function refresh() {
  try {
    const r = await fetch('/api/state');
    const d = await r.json();
    document.getElementById('site-lbl').textContent = '(' + d.site + ')';
    const lastT = d.telemetry[d.telemetry.length - 1];
    if (lastT) {
      document.getElementById('freq-badge').textContent = 'f = ' + lastT.f.toFixed(2) + ' Hz | V = ' + lastT.v.toFixed(1) + ' V';
      document.getElementById('brk-badge').textContent = 'Breaker: ' + (lastT.brk ? 'CLOSED' : 'OPEN');
      const tb = document.getElementById('trust-badge');
      tb.textContent = lastT.suspect ? 'Telemetry: SPOOF / MISMATCH' : 'Telemetry: TRUSTED';
      tb.className = 'badge ' + (lastT.suspect ? 'bad' : 'ok');
    }
    const cb = document.getElementById('chain-badge');
    cb.textContent = d.chain.ok ? ('Audit Chain: VERIFIED (' + d.chain.count + ')') : ('Audit Chain: TAMPERED!');
    cb.className = 'badge ' + (d.chain.ok ? 'ok' : 'bad');

    const ob = document.getElementById('ov-badge');
    if (d.override.active) {
      ob.textContent = 'Override: ACTIVE (' + d.override.ttl_left + 's)';
      ob.className = 'badge warn';
    } else {
      ob.textContent = 'Override: OFF';
      ob.className = 'badge';
    }

    drawChart(d.telemetry);

    const s = d.stats || {};
    document.getElementById('kpi-p50').textContent = (s.p50_us || 0) + ' µs';
    document.getElementById('kpi-p99').textContent = (s.p99_us || 0) + ' µs';
    document.getElementById('kpi-pass').textContent = s.passed || 0;
    document.getElementById('kpi-blk').textContent = s.blocked || 0;
    document.getElementById('kpi-reads').textContent = s.reads || 0;
    document.getElementById('kpi-sec').textContent = s.security_drops || 0;
    document.getElementById('kpi-spoof').textContent = s.spoof_alerts || 0;
    document.getElementById('kpi-ov').textContent = s.override || 0;

    const lastEv = d.events[d.events.length - 1];
    ['r','y','g'].forEach(x => document.getElementById('bulb-'+x).classList.remove('on'));
    if (lastEv) {
      const v = lastEv.verdict;
      if (v === 'GREEN') document.getElementById('bulb-g').classList.add('on');
      else if (v === 'YELLOW') document.getElementById('bulb-y').classList.add('on');
      else document.getElementById('bulb-r').classList.add('on');
      document.getElementById('verdict-title').textContent = v + ' (' + lastEv.action.toUpperCase() + ')';
      document.getElementById('verdict-why').textContent = lastEv.reason;
    }

    const evBody = document.getElementById('ev-body');
    evBody.innerHTML = d.events.slice().reverse().map(e =>
      `<tr><td>#${e.seq||'-'}</td><td>0x${(e.fc||0).toString(16).padStart(2,'0')}</td><td>${e.desc||''}</td>`+
      `<td><span class="pill ${e.verdict}">${e.verdict}</span></td><td>${e.action}</td><td>${e.decision_us}</td><td>${e.reason}</td></tr>`
    ).join('');

    const gBody = document.getElementById('goose-body');
    gBody.innerHTML = d.goose.slice().reverse().map(g =>
      `<tr><td><span class="pill ${g.verdict==='ALERT'?'RED':'GREEN'}">${g.verdict}</span></td><td>${g.src_mac} (${g.stNum}/${g.sqNum})</td><td>${(g.reasons||[]).join('; ')}</td></tr>`
    ).join('');

    if (d.benchmark && d.benchmark.latency) {
      const b = d.benchmark;
      document.getElementById('bench-box').innerHTML =
        `<b>Latest Benchmark:</b> Table p50/p99: <b>${b.latency.table_p50_us}/${b.latency.table_p99_us} µs</b> (${b.latency.speedup_p50x}x faster than live twin) &bull; ` +
        `Detection: <b>${b.attacks_detected}/${b.attacks_total} (${b.detection_rate_pct}%)</b> &bull; ` +
        `False Positives: <b>${b.fp_blocked}/${b.fp_total_writes} (${b.false_positive_rate_pct}%)</b>`;
    }
  } catch (e) {}
}
setInterval(refresh, 450);
refresh();
</script>
</body>
</html>
"""


def make_handler(cfg):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _send_json(self, obj, code=200):
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            p = urlparse(self.path).path
            if p == "/" or p == "/index.html":
                raw = HTML_PAGE.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if p == "/api/state":
                telem = tail_jsonl(resolve_path(cfg, "telemetry"), 120)
                events = tail_jsonl(resolve_path(cfg, "events"), 35)
                goose = tail_jsonl(resolve_path(cfg, "goose_events"), 15)
                stats = read_json(resolve_path(cfg, "stats"), {})
                bench = read_json(resolve_path(cfg, "benchmark"), None)
                ok_chain, cnt_chain, err_chain = verify_hash_chain(resolve_path(cfg, "events"))
                ov_ok, ov_info = verify_override_token(cfg)
                ttl_left = max(0, int(ov_info["expires_at"] - time.time())) if ov_ok else 0
                self._send_json({
                    "site": cfg["site"],
                    "telemetry": telem,
                    "events": events,
                    "goose": goose,
                    "stats": stats,
                    "benchmark": bench,
                    "chain": {"ok": ok_chain, "count": cnt_chain, "error": err_chain},
                    "override": {"active": ov_ok, "ttl_left": ttl_left},
                })
                return

            self.send_error(404)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length) or b"{}")
            p = urlparse(self.path).path

            if p == "/api/override":
                pin = str(body.get("pin", ""))
                expected_pin = str(cfg.get("security", {}).get("override_pin", "2026"))
                if body.get("action") == "clear":
                    clear_override_token(cfg)
                    self._send_json({"ok": True, "message": "Override token cleared"})
                    return
                if pin != expected_pin:
                    self._send_json({"ok": False, "message": "Invalid operator PIN"}, code=403)
                    return
                tok = issue_override_token(cfg, operator="hmi-operator", reason="dashboard_emergency")
                self._send_json({"ok": True, "message": f"Signed override {tok['token_id']} active for {cfg['security']['override_ttl_s']}s"})
                return

            if p == "/api/trigger":
                kind = body.get("kind", "")

                def run_bg():
                    try:
                        if kind == "spike":
                            asyncio.run(spike.trigger_spike(150))
                        elif kind in ("breaker", "load", "setpoint", "spoof", "flood", "unauthorized", "goose_replay"):
                            cnt = 6 if kind in ("breaker", "spoof") else 4
                            asyncio.run(attack.run_attack(kind, count=cnt, gap=0.25))
                    except Exception as exc:
                        print(f"[dash] trigger {kind} error: {exc}", flush=True)

                threading.Thread(target=run_bg, daemon=True).start()
                self._send_json({"ok": True, "message": f"Triggered {kind}"})
                return

            self.send_error(404)

    return Handler


def main():
    cfg = load_config()
    dcfg = cfg.get("dashboard", {})
    host, port = dcfg.get("host", "127.0.0.1"), int(dcfg.get("port", 8501))
    srv = ThreadingHTTPServer((host, port), make_handler(cfg))
    print(f"[dash] live HMI running at http://{host}:{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
