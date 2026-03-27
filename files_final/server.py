"""
server.py  —  Multi-Client Reverse Shell Server  [Enhanced CN Lab Edition]
===========================================================================
SELF-CONTAINED — no external imports needed except flask and psutil.
Install:  pip install flask psutil
Run:      python server.py
Dashboard: http://localhost:5000

NEW Features Added:
  - RTT Latency Tracker with live Chart.js graph per client
  - ARP Table viewer (Layer 2)
  - Traceroute with hop visualizer
  - DNS Lookup tool
  - Bandwidth / Throughput test
  - Live Network Stats (packets/sec, bytes/sec)
  - IDS / Sensitive Keyword Alert System (highlighted alerts)
  - IP Geolocation (city, country, ISP, lat/lon map)
  - CPU/RAM live history graph per client
  - Client sysinfo history for graph plotting
"""

import socket
import threading
import os
import struct
import json
from datetime import datetime
from flask import Flask, jsonify, request, render_template_string, send_from_directory

# ── Shared state ──────────────────────────────────────────────────────────────
clients       = {}
clients_lock  = threading.Lock()
client_id_ctr = 0
conn_log      = []
conn_log_lock = threading.Lock()

# Stores per-client RTT history for graphing: {cid: [{"ts":..,"rtts":[..]}]}
rtt_history      = {}
rtt_history_lock = threading.Lock()

# Stores per-client CPU/RAM snapshots: {cid: [{"ts":.., "cpu":.., "ram":..}]}
perf_history      = {}
perf_history_lock = threading.Lock()

# IDS alerts across all clients
ids_alerts      = []
ids_alerts_lock = threading.Lock()

# Geolocation cache: {cid: {country, city, isp, lat, lon, ...}}
geo_cache      = {}
geo_cache_lock = threading.Lock()

app = Flask(__name__)

# ── Framed transport ──────────────────────────────────────────────────────────
def _recvall(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return b""
        buf += chunk
    return buf

def send_msg(conn, text):
    payload = text.encode("utf-8")
    conn.sendall(struct.pack(">I", len(payload)) + payload)

def recv_msg(conn):
    hdr = _recvall(conn, 4)
    if not hdr:
        return ""
    n = struct.unpack(">I", hdr)[0]
    return _recvall(conn, n).decode("utf-8", errors="replace")

def send_bytes(conn, raw):
    conn.sendall(struct.pack(">I", len(raw)) + raw)

def recv_bytes(conn):
    hdr = _recvall(conn, 4)
    if not hdr:
        return b""
    n = struct.unpack(">I", hdr)[0]
    return _recvall(conn, n)

# ── IDS keyword scanner (server-side, scans all responses) ───────────────────
IDS_KEYWORDS = [
    "password", "passwd", "shadow", "secret", "token", "api_key", "apikey",
    "private_key", "id_rsa", "credentials", "admin", "root", "sudo",
    ".ssh", "authorized_keys", "BEGIN RSA", "BEGIN OPENSSH", "confidential"
]

def scan_for_ids(cid, cmd, output):
    """Scan command output for sensitive keywords and log alerts."""
    found = []
    for kw in IDS_KEYWORDS:
        if kw.lower() in output.lower():
            ctx = [l.strip() for l in output.splitlines() if kw.lower() in l.lower()]
            found.append({"keyword": kw, "context": ctx[:2]})
    if found:
        with ids_alerts_lock:
            ids_alerts.insert(0, {
                "ts"      : datetime.now().strftime("%H:%M:%S"),
                "client_id": cid,
                "command" : cmd,
                "alerts"  : found,
                "severity": "HIGH" if any(k["keyword"] in ["shadow","id_rsa","BEGIN RSA","BEGIN OPENSSH"] for k in found) else "MEDIUM"
            })
            if len(ids_alerts) > 200:
                ids_alerts.pop()

# ── Parse RTT JSON from ping output and store for graphing ───────────────────
def extract_and_store_rtt(cid, output):
    """Look for JSON:{...} line in ping output and store RTT data."""
    for line in output.splitlines():
        if line.strip().startswith("JSON:"):
            try:
                data = json.loads(line.strip()[5:])
                with rtt_history_lock:
                    if cid not in rtt_history:
                        rtt_history[cid] = []
                    rtt_history[cid].append({
                        "ts"    : datetime.now().strftime("%H:%M:%S"),
                        "target": data.get("target", "?"),
                        "rtts"  : data.get("rtts", []),
                        "avg"   : data.get("avg"),
                        "min"   : data.get("min"),
                        "max"   : data.get("max"),
                        "jitter": data.get("jitter"),
                        "lost"  : data.get("lost", 0),
                    })
                    if len(rtt_history[cid]) > 50:
                        rtt_history[cid].pop(0)
            except Exception:
                pass

# ── Parse Geolocation JSON from geoinfo output ────────────────────────────────
def extract_and_store_geo(cid, output):
    """Look for JSON:{...} line in geoinfo output and cache it."""
    for line in output.splitlines():
        if line.strip().startswith("JSON:"):
            try:
                data = json.loads(line.strip()[5:])
                if data.get("status") == "success" or "city" in data:
                    with geo_cache_lock:
                        geo_cache[cid] = data
            except Exception:
                pass

# ── Dashboard HTML ─────────────────────────────────────────────────────────────
DASHBOARD_HTML = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>CN Lab — Network Dashboard</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<style>
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Exo+2:wght@300;400;600;700&display=swap');
*{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#080c10;--bg2:#0d1520;--bg3:#111c2a;--border:#1a2d42;
  --accent:#00d4ff;--accent2:#00ff88;--accent3:#ff6b35;--accent4:#a855f7;
  --text:#c8dff0;--text2:#6b8fa8;--red:#ff4444;--yellow:#ffd700;
  --green:#00ff88;--chart1:#00d4ff;--chart2:#00ff88;--chart3:#ff6b35;
}
body{font-family:'Exo 2',sans-serif;background:var(--bg);color:var(--text);min-height:100vh;overflow-x:hidden}
body::before{content:'';position:fixed;top:0;left:0;right:0;bottom:0;
  background:radial-gradient(ellipse at 20% 10%, rgba(0,212,255,0.04) 0%, transparent 50%),
             radial-gradient(ellipse at 80% 90%, rgba(0,255,136,0.03) 0%, transparent 50%);
  pointer-events:none;z-index:0}
header{background:linear-gradient(135deg,#0a1520,#0d1f30);border-bottom:1px solid var(--border);
  padding:14px 28px;display:flex;align-items:center;gap:14px;position:relative;z-index:10;
  box-shadow:0 2px 20px rgba(0,212,255,0.1)}
.logo{display:flex;align-items:center;gap:10px}
.logo-icon{width:32px;height:32px;border:2px solid var(--accent);border-radius:6px;
  display:flex;align-items:center;justify-content:center;font-family:'Share Tech Mono',monospace;
  font-size:14px;color:var(--accent);animation:glow 3s ease-in-out infinite}
@keyframes glow{0%,100%{box-shadow:0 0 8px rgba(0,212,255,0.3)}50%{box-shadow:0 0 20px rgba(0,212,255,0.7)}}
header h1{font-size:16px;font-weight:700;color:#e8f4ff;letter-spacing:1px}
header h1 span{color:var(--accent)}
.hbadges{display:flex;gap:8px;margin-left:4px}
.badge{padding:3px 10px;border-radius:20px;font-size:10px;font-weight:600;letter-spacing:.5px}
.badge.tcp{background:rgba(0,212,255,0.1);color:var(--accent);border:1px solid rgba(0,212,255,0.3)}
.badge.ids{background:rgba(255,107,53,0.1);color:var(--accent3);border:1px solid rgba(255,107,53,0.3);cursor:pointer}
.badge.ids.alert{animation:alertpulse 1s ease-in-out infinite}
@keyframes alertpulse{0%,100%{background:rgba(255,68,68,0.1);border-color:rgba(255,68,68,0.4)}
  50%{background:rgba(255,68,68,0.25);border-color:rgba(255,68,68,0.8)}}
.clock{font-family:'Share Tech Mono',monospace;font-size:13px;color:var(--accent);margin-left:auto}
.container{padding:20px 24px;position:relative;z-index:1}
.stats{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;margin-bottom:20px}
.sc{background:var(--bg2);border:1px solid var(--border);border-radius:10px;padding:14px 12px;
  text-align:center;transition:all .3s;cursor:default}
.sc:hover{border-color:var(--accent);box-shadow:0 0 15px rgba(0,212,255,0.1)}
.sc .n{font-size:26px;font-weight:700;font-family:'Share Tech Mono',monospace}
.sc.c1 .n{color:var(--accent)} .sc.c2 .n{color:var(--accent2)} .sc.c3 .n{color:var(--accent3)}
.sc.c4 .n{color:var(--accent4)} .sc.c5 .n{color:var(--yellow)} .sc.c6 .n{color:var(--red)}
.sc .l{font-size:9px;color:var(--text2);margin-top:4px;letter-spacing:.5px;text-transform:uppercase}
.card{background:var(--bg2);border:1px solid var(--border);border-radius:10px;margin-bottom:16px;overflow:hidden}
.card-header{padding:10px 18px;background:var(--bg3);border-bottom:1px solid var(--border);
  font-size:12px;font-weight:600;color:#d0e8ff;display:flex;align-items:center;gap:8px;letter-spacing:.5px}
.ch-icon{font-size:14px}
.cbadge{background:var(--accent);color:#000;border-radius:20px;font-size:9px;padding:1px 7px;font-weight:700}
.cbadge.red{background:var(--red)}
table{width:100%;border-collapse:collapse}
th{padding:9px 16px;text-align:left;font-size:10px;color:var(--text2);text-transform:uppercase;
   letter-spacing:.6px;border-bottom:1px solid var(--border)}
td{padding:9px 16px;font-size:12px;border-bottom:1px solid #0d1520;font-family:'Share Tech Mono',monospace}
tr:last-child td{border-bottom:none} tr:hover td{background:#0d1e2e}
.ip{color:var(--accent)} .ts{color:var(--text2);font-size:11px}
.tag{display:inline-block;padding:2px 8px;border-radius:4px;font-size:10px;font-weight:600;letter-spacing:.3px}
.tag.g{background:rgba(0,255,136,0.1);color:var(--green);border:1px solid rgba(0,255,136,0.2)}
.tag.b{background:rgba(0,212,255,0.1);color:var(--accent);border:1px solid rgba(0,212,255,0.2)}
.tag.r{background:rgba(255,68,68,0.15);color:var(--red);border:1px solid rgba(255,68,68,0.3)}
.tag.y{background:rgba(255,215,0,0.1);color:var(--yellow);border:1px solid rgba(255,215,0,0.3)}
.tag.p{background:rgba(168,85,247,0.1);color:var(--accent4);border:1px solid rgba(168,85,247,0.3)}
.tabs{display:flex;gap:0;border-bottom:1px solid var(--border);margin-bottom:18px;overflow-x:auto}
.tab{padding:10px 18px;font-size:11px;cursor:pointer;color:var(--text2);border-bottom:2px solid transparent;
  background:none;border-top:none;border-left:none;border-right:none;
  font-family:'Exo 2',sans-serif;font-weight:600;letter-spacing:.5px;white-space:nowrap;transition:all .2s}
.tab:hover{color:var(--text)}
.tab.active{color:var(--accent);border-bottom-color:var(--accent)}
.tab-panel{display:none}.tab-panel.active{display:block}
.panel{padding:16px}
.row{display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap;align-items:center}
select,input[type=text]{background:var(--bg);border:1px solid var(--border);color:var(--text);
  border-radius:6px;padding:8px 12px;font-family:'Share Tech Mono',monospace;font-size:11px;flex:1;min-width:0;
  transition:border-color .2s}
select:focus,input:focus{outline:none;border-color:var(--accent)}
select{flex:0 0 175px}
button{border:none;border-radius:6px;padding:8px 14px;cursor:pointer;font-size:11px;font-weight:600;
  letter-spacing:.4px;font-family:'Exo 2',sans-serif;transition:all .2s;white-space:nowrap}
button.pri{background:linear-gradient(135deg,#005f73,#0096a8);color:#fff}
button.pri:hover{background:linear-gradient(135deg,#0096a8,#00c4d4);box-shadow:0 0 12px rgba(0,212,255,0.3)}
button.sec{background:var(--bg3);color:var(--text);border:1px solid var(--border)}
button.sec:hover{border-color:var(--accent);color:var(--accent)}
button.warn{background:linear-gradient(135deg,#7a4700,#b36800);color:#fff}
button.warn:hover{background:linear-gradient(135deg,#b36800,#d4820a);box-shadow:0 0 12px rgba(255,165,0,.3)}
button.red{background:linear-gradient(135deg,#5a1010,#8a1a1a);color:#fff}
button.red:hover{background:linear-gradient(135deg,#8a1a1a,#c42020)}
button.purple{background:linear-gradient(135deg,#3d1560,#6a22a8);color:#fff}
button.purple:hover{background:linear-gradient(135deg,#6a22a8,#8b30d4);box-shadow:0 0 12px rgba(168,85,247,.3)}
button.green{background:linear-gradient(135deg,#005c30,#008a46);color:#fff}
button.green:hover{background:linear-gradient(135deg,#008a46,#00b85e);box-shadow:0 0 12px rgba(0,255,136,.2)}
.out{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:14px;
  font-family:'Share Tech Mono',monospace;font-size:11px;color:var(--text);
  min-height:110px;max-height:360px;overflow-y:auto;white-space:pre-wrap;word-break:break-all;line-height:1.6}
.hint{font-size:10px;color:var(--text2);margin-bottom:8px;letter-spacing:.3px}
.hint code{color:var(--accent);background:rgba(0,212,255,0.05);padding:1px 5px;border-radius:3px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.grid3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:16px}
.chart-wrap{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:12px;height:240px;position:relative}
.ids-alert{padding:10px 16px;border-bottom:1px solid var(--border);font-size:11px;
  border-left:3px solid var(--red);background:rgba(255,68,68,0.03);font-family:'Share Tech Mono',monospace}
.ids-alert.medium{border-left-color:var(--yellow);background:rgba(255,215,0,0.02)}
.ids-kw{display:inline-block;background:rgba(255,68,68,0.2);color:var(--red);border-radius:3px;
  padding:1px 6px;margin:2px;font-size:10px}
.geo-card{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:14px}
.geo-row{display:flex;justify-content:space-between;padding:5px 0;border-bottom:1px solid var(--border);font-size:11px;font-family:'Share Tech Mono',monospace}
.geo-row:last-child{border-bottom:none}
.geo-label{color:var(--text2)}
.geo-val{color:var(--accent2)}
.log-entry{padding:7px 16px;border-bottom:1px solid var(--border);font-size:11px;font-family:'Share Tech Mono',monospace}
.rbar{text-align:right;padding:8px 0;font-size:10px;color:var(--text2);letter-spacing:.3px}
.spinner{display:inline-block;width:10px;height:10px;border:2px solid var(--border);
  border-top-color:var(--accent);border-radius:50%;animation:spin .6s linear infinite;margin-right:6px}
@keyframes spin{to{transform:rotate(360deg)}}
.sep{height:1px;background:var(--border);margin:12px 0}
::-webkit-scrollbar{width:5px;height:5px}
::-webkit-scrollbar-track{background:var(--bg)}
::-webkit-scrollbar-thumb{background:var(--border);border-radius:3px}
::-webkit-scrollbar-thumb:hover{background:var(--accent)}
</style>
</head>
<body>
<header>
  <div class="logo">
    <div class="logo-icon">CN</div>
    <h1>CN Lab <span>//</span> Network Dashboard</h1>
  </div>
  <div class="hbadges">
    <span class="badge tcp">⬡ TCP SOCKET SERVER</span>
    <span class="badge ids" id="ids-badge" onclick="showTab('t-ids',document.querySelectorAll('.tab')[6])">🛡 IDS: 0 ALERTS</span>
  </div>
  <div class="clock" id="clk"></div>
</header>

<div class="container">

<div class="stats">
  <div class="sc c1"><div class="n" id="s-clients">0</div><div class="l">Connected</div></div>
  <div class="sc c2"><div class="n" id="s-cmds">0</div><div class="l">Commands</div></div>
  <div class="sc c3"><div class="n" id="s-scans">0</div><div class="l">Port Scans</div></div>
  <div class="sc c4"><div class="n" id="s-bcast">0</div><div class="l">Broadcasts</div></div>
  <div class="sc c5"><div class="n" id="s-files">0</div><div class="l">Files Recv</div></div>
  <div class="sc c6"><div class="n" id="s-ids">0</div><div class="l">IDS Alerts</div></div>
</div>

<div class="card">
  <div class="card-header"><span class="ch-icon">⬡</span> Connected Clients <span class="cbadge" id="cli-count">0</span></div>
  <table>
    <thead><tr><th>ID</th><th>IP Address</th><th>Port</th><th>Status</th><th>Connected At</th><th>Location</th><th>Quick Actions</th></tr></thead>
    <tbody id="cli-body"><tr><td colspan="7" style="text-align:center;color:var(--text2);padding:24px">Awaiting connections on port 8888...</td></tr></tbody>
  </table>
</div>

<div class="tabs">
  <button class="tab active"  onclick="showTab('t-cmd',this)">⌨ Shell</button>
  <button class="tab"         onclick="showTab('t-net',this)">🌐 Network Tools</button>
  <button class="tab"         onclick="showTab('t-rtt',this)">📡 RTT / Latency</button>
  <button class="tab"         onclick="showTab('t-dns',this)">🔤 DNS Lookup</button>
  <button class="tab"         onclick="showTab('t-geo',this)">🗺 Geolocation</button>
  <button class="tab"         onclick="showTab('t-perf',this)">📊 Live Graphs</button>
  <button class="tab"         onclick="showTab('t-ids',this)">🛡 IDS Alerts</button>
  <button class="tab"         onclick="showTab('t-file',this)">📁 File Transfer</button>
  <button class="tab"         onclick="showTab('t-log',this)">📋 Conn Log</button>
</div>

<!-- ── Shell Commands ── -->
<div id="t-cmd" class="tab-panel active">
  <div class="grid2">
    <div class="card">
      <div class="card-header"><span class="ch-icon">⌨</span> Send Command to Client</div>
      <div class="panel">
        <div class="row">
          <select id="tgt"><option value="">-- Select Client --</option></select>
          <input type="text" id="cmd-in" placeholder="whoami | ls | sysinfo | netinfo | arptable | netstats" />
          <button class="pri" onclick="sendCmd()">Run ▶</button>
        </div>
        <div class="row" style="flex-wrap:wrap;gap:5px">
          <button class="sec" onclick="sendCmd('sysinfo')">Sysinfo</button>
          <button class="sec" onclick="sendCmd('netinfo')">NetInfo</button>
          <button class="sec" onclick="sendCmd('connstats')">ConnStats</button>
          <button class="sec" onclick="sendCmd('arptable')">ARP Table</button>
          <button class="sec" onclick="sendCmd('netstats')">Net Stats</button>
          <button class="sec" onclick="sendCmd('bandwidth')">Bandwidth</button>
          <button class="sec" onclick="sendCmd('idsscan')">IDS Scan</button>
          <button class="sec" onclick="sendCmd('geoinfo')">Geo Info</button>
        </div>
        <div class="hint">New: <code>ping &lt;ip&gt;</code> · <code>traceroute &lt;ip&gt;</code> · <code>dnslookup &lt;domain&gt;</code> · <code>arptable</code> · <code>bandwidth</code> · <code>netstats</code></div>
        <div class="out" id="cmd-out">Output appears here...</div>
      </div>
    </div>
    <div class="card">
      <div class="card-header"><span class="ch-icon">📡</span> Broadcast to ALL Clients</div>
      <div class="panel">
        <div class="row">
          <input type="text" id="bcast-in" placeholder="Command to send to every connected client" />
          <button class="warn" onclick="broadcast()">Broadcast ▶▶</button>
        </div>
        <div class="out" id="bcast-out" style="min-height:60px">Broadcast results appear here...</div>
      </div>
      <div class="card-header" style="border-top:1px solid var(--border)"><span class="ch-icon">📜</span> Command Log</div>
      <div id="cmd-log" style="max-height:200px;overflow-y:auto">
        <div style="text-align:center;color:var(--text2);padding:20px;font-size:11px">No commands yet.</div>
      </div>
    </div>
  </div>
</div>

<!-- ── Network Tools ── -->
<div id="t-net" class="tab-panel">
  <div class="grid2">
    <div class="card">
      <div class="card-header"><span class="ch-icon">🔍</span> Port Scanner — TCP Connect Scan</div>
      <div class="panel">
        <div class="hint">Full TCP 3-way handshake scan. Open = handshake succeeded. Filtered = timeout. Tests Layer 4 (Transport) reachability.</div>
        <div class="row">
          <select id="scan-cli"><option value="">-- Select Client --</option></select>
          <input type="text" id="scan-ip" placeholder="Target IP" style="flex:2"/>
          <input type="text" id="scan-start" placeholder="Start" style="flex:0 0 70px"/>
          <input type="text" id="scan-end" placeholder="End" style="flex:0 0 70px"/>
          <button class="purple" onclick="runScan()">Scan</button>
          <button class="sec" onclick="quickScan()">Common</button>
        </div>
        <div class="out" id="scan-out">Scan results appear here...</div>
      </div>
    </div>
    <div class="card">
      <div class="card-header"><span class="ch-icon">📡</span> Ping Sweep — Host Discovery</div>
      <div class="panel">
        <div class="hint">TCP probe on ports 80/22/445 across a /24 subnet. RST (refused) = host ALIVE. Maps Layer 3 (Network) topology.</div>
        <div class="row">
          <select id="sweep-cli"><option value="">-- Select Client --</option></select>
          <input type="text" id="sweep-subnet" placeholder="Subnet e.g. 192.168.1" />
          <button class="purple" onclick="runSweep()">Sweep</button>
        </div>
        <div class="out" id="sweep-out">Sweep results appear here...</div>
      </div>
    </div>
  </div>
  <div class="grid2">
    <div class="card">
      <div class="card-header"><span class="ch-icon">🔗</span> ARP Table — Layer 2 Discovery</div>
      <div class="panel">
        <div class="hint">ARP cache shows IP→MAC mappings. Demonstrates Data Link Layer (Layer 2) awareness. Entries age out after ~20 min.</div>
        <div class="row">
          <select id="arp-cli"><option value="">-- Select Client --</option></select>
          <button class="green" onclick="getArpTable()">Read ARP Table</button>
        </div>
        <div class="out" id="arp-out" style="min-height:80px">ARP table appears here...</div>
      </div>
    </div>
    <div class="card">
      <div class="card-header"><span class="ch-icon">🌐</span> Network Interface Info</div>
      <div class="panel">
        <div class="row">
          <select id="net-cli"><option value="">-- Select Client --</option></select>
          <button class="sec" onclick="getNetInfo()">Get Network Info</button>
          <button class="sec" onclick="getNetStats()">Live Stats</button>
        </div>
        <div class="out" id="net-out" style="min-height:80px">Network info appears here...</div>
      </div>
    </div>
  </div>
</div>

<!-- ── RTT / Latency ── -->
<div id="t-rtt" class="tab-panel">
  <div class="grid2">
    <div class="card">
      <div class="card-header"><span class="ch-icon">📡</span> RTT Latency Measurement</div>
      <div class="panel">
        <div class="hint">TCP connect-based RTT (no root needed). Measures min/avg/max/jitter. Concept: propagation + transmission + queuing delay.</div>
        <div class="row">
          <select id="rtt-cli"><option value="">-- Select Client --</option></select>
          <input type="text" id="rtt-ip" placeholder="Target IP or hostname" />
          <input type="text" id="rtt-count" placeholder="Count" style="flex:0 0 70px"/>
          <input type="text" id="rtt-port" placeholder="Port" style="flex:0 0 70px"/>
          <button class="pri" onclick="runPing()">Measure RTT</button>
        </div>
        <div class="row" style="gap:5px">
          <button class="sec" onclick="quickPing('8.8.8.8')">Ping 8.8.8.8</button>
          <button class="sec" onclick="quickPing('1.1.1.1')">Ping 1.1.1.1</button>
          <button class="sec" onclick="quickPing('google.com')">Ping google.com</button>
        </div>
        <div class="out" id="rtt-out">RTT results appear here...</div>
      </div>
    </div>
    <div class="card">
      <div class="card-header"><span class="ch-icon">📊</span> RTT Graph — Last 20 Measurements</div>
      <div class="panel" style="padding:10px">
        <div class="row" style="margin-bottom:8px">
          <select id="rtt-graph-cli"><option value="">-- Select Client --</option></select>
          <button class="sec" onclick="loadRttGraph()">Load Graph</button>
        </div>
        <div class="chart-wrap"><canvas id="rtt-chart"></canvas></div>
      </div>
    </div>
  </div>
  <div class="card">
    <div class="card-header"><span class="ch-icon">🗺</span> Traceroute — Hop-by-Hop Path</div>
    <div class="panel">
      <div class="hint">Traces the routing path to a destination. Each hop = one router. TTL (Time-To-Live) decremented at each hop — when TTL=0, router sends ICMP Time Exceeded back. Demonstrates Layer 3 routing.</div>
      <div class="row">
        <select id="tr-cli"><option value="">-- Select Client --</option></select>
        <input type="text" id="tr-ip" placeholder="Target IP or domain (e.g. 8.8.8.8 or google.com)" />
        <button class="purple" onclick="runTraceroute()">Trace Route</button>
        <button class="sec" onclick="quickTrace('8.8.8.8')">Trace 8.8.8.8</button>
      </div>
      <div class="out" id="tr-out" style="min-height:120px">Traceroute output appears here...</div>
    </div>
  </div>
</div>

<!-- ── DNS Lookup ── -->
<div id="t-dns" class="tab-panel">
  <div class="card">
    <div class="card-header"><span class="ch-icon">🔤</span> DNS Lookup — Domain Name Resolution</div>
    <div class="panel">
      <div class="hint">DNS translates domain names → IP addresses (Application Layer, Layer 7). Queries A (IPv4), AAAA (IPv6), MX (mail), NS (nameserver), PTR (reverse) records.</div>
      <div class="row">
        <select id="dns-cli"><option value="">-- Select Client --</option></select>
        <input type="text" id="dns-domain" placeholder="Domain to look up (e.g. google.com, github.com)" />
        <button class="pri" onclick="runDns()">Lookup</button>
        <button class="sec" onclick="quickDns('google.com')">google.com</button>
        <button class="sec" onclick="quickDns('github.com')">github.com</button>
        <button class="sec" onclick="quickDns('cloudflare.com')">cloudflare.com</button>
      </div>
      <div class="out" id="dns-out" style="min-height:200px">DNS results appear here...</div>
    </div>
  </div>
</div>

<!-- ── Geolocation ── -->
<div id="t-geo" class="tab-panel">
  <div class="card">
    <div class="card-header"><span class="ch-icon">🗺</span> IP Geolocation — Client Location Info</div>
    <div class="panel">
      <div class="hint">Resolves the client's public IP to city/country/ISP/coordinates using ip-api.com (free, no key). Demonstrates DNS + HTTP at application layer.</div>
      <div class="row">
        <select id="geo-cli"><option value="">-- Select Client --</option></select>
        <button class="green" onclick="runGeoInfo()">Fetch Geo Info</button>
      </div>
      <div class="out" id="geo-raw-out" style="min-height:60px;max-height:180px">Raw geo output appears here...</div>
    </div>
  </div>
  <div id="geo-cards" class="grid3" style="margin-top:0"></div>
</div>

<!-- ── Live Performance Graphs ── -->
<div id="t-perf" class="tab-panel">
  <div class="card">
    <div class="card-header"><span class="ch-icon">📊</span> Live CPU & RAM Monitor</div>
    <div class="panel">
      <div class="row">
        <select id="perf-cli"><option value="">-- Select Client --</option></select>
        <button class="pri" onclick="pollPerf()">Start Polling (every 5s)</button>
        <button class="sec" onclick="stopPerf()">Stop</button>
        <button class="sec" onclick="sendCmd2('sysinfo')">Snapshot Now</button>
      </div>
      <div class="grid2" style="margin-top:10px">
        <div>
          <div style="font-size:10px;color:var(--text2);margin-bottom:6px;letter-spacing:.5px">CPU USAGE %</div>
          <div class="chart-wrap"><canvas id="cpu-chart"></canvas></div>
        </div>
        <div>
          <div style="font-size:10px;color:var(--text2);margin-bottom:6px;letter-spacing:.5px">RAM USAGE %</div>
          <div class="chart-wrap"><canvas id="ram-chart"></canvas></div>
        </div>
      </div>
    </div>
  </div>
  <div class="card">
    <div class="card-header"><span class="ch-icon">🌐</span> Bandwidth / Throughput Test</div>
    <div class="panel">
      <div class="hint">Measures TCP throughput between server and client. Tests Transport Layer (Layer 4) performance. Shows compression ratio of data.</div>
      <div class="row">
        <select id="bw-cli"><option value="">-- Select Client --</option></select>
        <button class="green" onclick="runBandwidth()">Run Bandwidth Test</button>
        <button class="sec" onclick="runNetStats()">Live Net Stats (2s sample)</button>
      </div>
      <div class="out" id="bw-out" style="min-height:80px">Bandwidth test results appear here...</div>
    </div>
  </div>
</div>

<!-- ── IDS Alerts ── -->
<div id="t-ids" class="tab-panel">
  <div class="card">
    <div class="card-header"><span class="ch-icon">🛡</span> IDS — Intrusion Detection System Alerts <span class="cbadge red" id="ids-count">0</span></div>
    <div class="panel" style="padding:8px 0">
      <div style="padding:0 16px 10px;font-size:10px;color:var(--text2)">
        Automatically scans all command responses for sensitive keywords (passwords, SSH keys, config files, credentials).
        HIGH = private keys / shadow file. MEDIUM = admin/config references.
      </div>
      <div id="ids-body" style="max-height:500px;overflow-y:auto">
        <div style="text-align:center;color:var(--text2);padding:24px;font-size:11px">No alerts yet. Run commands and sensitive data will be flagged automatically.</div>
      </div>
    </div>
  </div>
</div>

<!-- ── File Transfer ── -->
<div id="t-file" class="tab-panel">
  <div class="card">
    <div class="card-header"><span class="ch-icon">📁</span> Download File from Client</div>
    <div class="panel">
      <div class="row">
        <select id="file-cli"><option value="">-- Select Client --</option></select>
        <input type="text" id="file-name" placeholder="Filename on client machine (full path or relative)" />
        <button class="pri" onclick="downloadFile()">Download</button>
      </div>
      <div class="out" id="file-out" style="min-height:50px">File transfer output appears here...</div>
    </div>
  </div>
</div>

<!-- ── Connection Log ── -->
<div id="t-log" class="tab-panel">
  <div class="card">
    <div class="card-header"><span class="ch-icon">📋</span> Connection / Disconnection History</div>
    <div id="conn-log-body" style="max-height:500px;overflow-y:auto">
      <div style="text-align:center;color:var(--text2);padding:24px;font-size:11px">No events yet.</div>
    </div>
  </div>
</div>

<div class="rbar">Auto-refresh every 4s &nbsp;|&nbsp; <a href="#" onclick="loadAll()" style="color:var(--accent)">Refresh now</a></div>
</div>

<script>
// ── State ─────────────────────────────────────────────────────────────────────
let cmdCount=0, fileCount=0, scanCount=0, bcastCount=0;
const logEntries=[];
let rttChart=null, cpuChart=null, ramChart=null;
let perfInterval=null;
let perfHistory={};   // local cache: {cid: [{ts, cpu, ram}]}

// ── Clock ─────────────────────────────────────────────────────────────────────
function tick(){document.getElementById('clk').textContent=new Date().toLocaleTimeString();}
tick(); setInterval(tick,1000);

function showTab(id,btn){
  document.querySelectorAll('.tab-panel').forEach(p=>p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  if(btn) btn.classList.add('active');
}

// ── Client selects sync ───────────────────────────────────────────────────────
function updateSelects(data){
  const opts='<option value="">-- Select Client --</option>'+data.map(c=>`<option value="${c.id}">#${c.id} — ${c.ip}</option>`).join('');
  ['tgt','scan-cli','sweep-cli','arp-cli','net-cli','rtt-cli','rtt-graph-cli',
   'tr-cli','dns-cli','geo-cli','perf-cli','bw-cli','file-cli'].forEach(id=>{
    const el=document.getElementById(id);
    if(!el) return;
    const prev=el.value; el.innerHTML=opts; el.value=prev;
  });
}

// ── Load all clients + IDS ────────────────────────────────────────────────────
async function loadAll(){
  try{
    const [clients, connlog, idsData] = await Promise.all([
      fetch('/api/clients').then(r=>r.json()),
      fetch('/api/conn_log').then(r=>r.json()),
      fetch('/api/ids_alerts').then(r=>r.json()),
    ]);

    // Clients table
    const tbody=document.getElementById('cli-body');
    tbody.innerHTML=clients.length===0
      ?'<tr><td colspan="7" style="text-align:center;color:var(--text2);padding:24px;font-family:Share Tech Mono,monospace">Awaiting connections on port 8888...</td></tr>'
      :clients.map(c=>{
        const geo=c.geo||{};
        const geoStr=geo.city?`${geo.city}, ${geo.country}`:(c.ip.startsWith('127.')||c.ip.startsWith('192.')||c.ip.startsWith('10.')?'LAN (Private)':'Unknown');
        return `<tr>
          <td><span class="tag b">#${c.id}</span></td>
          <td class="ip">${c.ip}</td><td>${c.port}</td>
          <td><span class="tag g">● online</span></td>
          <td class="ts">${c.connected_at}</td>
          <td style="color:var(--accent2);font-size:11px">${geoStr}</td>
          <td style="display:flex;gap:5px;flex-wrap:wrap">
            <button class="sec" style="padding:3px 7px;font-size:10px" onclick="quickCmd(${c.id},'sysinfo')">Sysinfo</button>
            <button class="sec" style="padding:3px 7px;font-size:10px" onclick="quickCmd(${c.id},'netinfo')">NetInfo</button>
            <button class="sec" style="padding:3px 7px;font-size:10px" onclick="quickCmd(${c.id},'arptable')">ARP</button>
            <button class="green" style="padding:3px 7px;font-size:10px" onclick="quickCmd(${c.id},'geoinfo')">Geo</button>
            <button class="red" style="padding:3px 7px;font-size:10px" onclick="quickCmd(${c.id},'quit')">Kick</button>
          </td>
        </tr>`;}).join('');
    updateSelects(clients);
    document.getElementById('cli-count').textContent=clients.length;
    document.getElementById('s-clients').textContent=clients.length;
    document.getElementById('s-cmds').textContent=cmdCount;
    document.getElementById('s-scans').textContent=scanCount;
    document.getElementById('s-bcast').textContent=bcastCount;
    document.getElementById('s-files').textContent=fileCount;
    document.getElementById('s-ids').textContent=idsData.length;

    // IDS badge
    const idsBadge=document.getElementById('ids-badge');
    const idsCnt=document.getElementById('ids-count');
    idsBadge.textContent=`🛡 IDS: ${idsData.length} ALERTS`;
    idsCnt.textContent=idsData.length;
    if(idsData.length>0) idsBadge.classList.add('alert');
    else idsBadge.classList.remove('alert');

    // IDS panel
    const idsBody=document.getElementById('ids-body');
    idsBody.innerHTML=idsData.length===0
      ?'<div style="text-align:center;color:var(--text2);padding:24px;font-size:11px">No alerts yet.</div>'
      :idsData.map(a=>`
        <div class="ids-alert ${a.severity==='MEDIUM'?'medium':''}">
          <span class="ts">${a.ts}</span>
          <span class="tag ${a.severity==='HIGH'?'r':'y'}" style="margin:0 8px">${a.severity}</span>
          <span style="color:var(--accent)">Client #${a.client_id}</span>
          <span style="color:var(--text2);margin:0 8px">cmd: <span style="color:var(--text)">${a.command}</span></span>
          <div style="margin-top:5px">${a.alerts.map(al=>
            `<span class="ids-kw">${al.keyword}</span>
             <span style="color:var(--text2);font-size:10px">${(al.context[0]||'').substring(0,80)}</span>`
          ).join(' ')}</div>
        </div>`).join('');

    // Conn log
    const logEl=document.getElementById('conn-log-body');
    logEl.innerHTML=connlog.length===0
      ?'<div style="text-align:center;color:var(--text2);padding:24px;font-size:11px">No events yet.</div>'
      :connlog.map(e=>`<div class="log-entry">
          <span class="ts">${e.ts}</span>
          <span class="tag ${e.type==='connect'?'g':'r'}" style="margin:0 8px">${e.type.toUpperCase()}</span>
          <span class="ip">${e.ip}:${e.port}</span>
          <span style="color:var(--text2);margin-left:8px">Client #${e.client_id}</span>
        </div>`).join('');
  }catch(e){console.error(e);}
}

// ── API helper ────────────────────────────────────────────────────────────────
async function api(endpoint,body){
  const r=await fetch(endpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  return r.json();
}

// ── Quick cmd from row buttons ────────────────────────────────────────────────
async function quickCmd(id,cmd){
  showTab('t-cmd',document.querySelector('.tab'));
  document.getElementById('cmd-out').innerHTML='<span class="spinner"></span>Running '+cmd+'...';
  const d=await api('/api/send_command',{client_id:id,command:cmd});
  document.getElementById('cmd-out').textContent=d.output||d.error||'No output';
  cmdCount++; addLog(id,cmd,(d.output||'').slice(0,80));
  // Auto-store geo if geoinfo
  if(cmd==='geoinfo') loadAll();
}

async function sendCmd(fixedCmd){
  const id=parseInt(document.getElementById('tgt').value);
  const cmd=fixedCmd||document.getElementById('cmd-in').value.trim();
  if(!id){alert('Select a client.');return;}
  if(!cmd){alert('Enter a command.');return;}
  document.getElementById('cmd-out').innerHTML='<span class="spinner"></span>Running...';
  const d=await api('/api/send_command',{client_id:id,command:cmd});
  document.getElementById('cmd-out').textContent=d.output||d.error||'No output';
  cmdCount++; addLog(id,cmd,(d.output||'').slice(0,80));
  if(cmd==='geoinfo') loadAll();
}

async function sendCmd2(cmd){
  const id=parseInt(document.getElementById('perf-cli').value);
  if(!id){alert('Select a client.');return;}
  const d=await api('/api/send_command',{client_id:id,command:cmd});
  parsePerfFromSysinfo(id, d.output||'');
}

async function broadcast(){
  const cmd=document.getElementById('bcast-in').value.trim();
  if(!cmd){alert('Enter a command.');return;}
  document.getElementById('bcast-out').innerHTML='<span class="spinner"></span>Broadcasting...';
  const d=await api('/api/broadcast',{command:cmd});
  let text='';
  for(const[cid,result] of Object.entries(d.results||{})){
    text+=`[ Client ${cid} ]\n${result}\n${'─'.repeat(40)}\n`;
  }
  document.getElementById('bcast-out').textContent=text||'No clients.';
  bcastCount++; cmdCount+=Object.keys(d.results||{}).length;
}

// ── Network Tools ─────────────────────────────────────────────────────────────
async function runScan(){
  const id=parseInt(document.getElementById('scan-cli').value);
  const ip=document.getElementById('scan-ip').value.trim();
  const sp=document.getElementById('scan-start').value||'1';
  const ep=document.getElementById('scan-end').value||'1024';
  if(!id||!ip){alert('Select client and enter IP.');return;}
  document.getElementById('scan-out').innerHTML='<span class="spinner"></span>Scanning...';
  const d=await api('/api/send_command',{client_id:id,command:`portscan ${ip} ${sp} ${ep}`});
  document.getElementById('scan-out').textContent=d.output||d.error; scanCount++;
}

async function quickScan(){
  const id=parseInt(document.getElementById('scan-cli').value);
  const ip=document.getElementById('scan-ip').value.trim();
  if(!id||!ip){alert('Select client and enter IP.');return;}
  document.getElementById('scan-out').innerHTML='<span class="spinner"></span>Scanning common ports 1-1024...';
  const d=await api('/api/send_command',{client_id:id,command:`portscan ${ip} 1 1024`});
  document.getElementById('scan-out').textContent=d.output||d.error; scanCount++;
}

async function runSweep(){
  const id=parseInt(document.getElementById('sweep-cli').value);
  const subnet=document.getElementById('sweep-subnet').value.trim();
  if(!id||!subnet){alert('Select client and enter subnet.');return;}
  document.getElementById('sweep-out').innerHTML='<span class="spinner"></span>Sweeping subnet...';
  const d=await api('/api/send_command',{client_id:id,command:`pingsweep ${subnet}`});
  document.getElementById('sweep-out').textContent=d.output||d.error; scanCount++;
}

async function getArpTable(){
  const id=parseInt(document.getElementById('arp-cli').value);
  if(!id){alert('Select a client.');return;}
  document.getElementById('arp-out').innerHTML='<span class="spinner"></span>Reading ARP table...';
  const d=await api('/api/send_command',{client_id:id,command:'arptable'});
  document.getElementById('arp-out').textContent=d.output||d.error; cmdCount++;
}

async function getNetInfo(){
  const id=parseInt(document.getElementById('net-cli').value);
  if(!id){alert('Select a client.');return;}
  document.getElementById('net-out').innerHTML='<span class="spinner"></span>Fetching...';
  const d=await api('/api/send_command',{client_id:id,command:'netinfo'});
  document.getElementById('net-out').textContent=d.output||d.error; cmdCount++;
}

async function getNetStats(){
  const id=parseInt(document.getElementById('net-cli').value);
  if(!id){alert('Select a client.');return;}
  document.getElementById('net-out').innerHTML='<span class="spinner"></span>Sampling 2 seconds...';
  const d=await api('/api/send_command',{client_id:id,command:'netstats'});
  document.getElementById('net-out').textContent=d.output||d.error; cmdCount++;
}

// ── RTT Tools ─────────────────────────────────────────────────────────────────
async function runPing(){
  const id=parseInt(document.getElementById('rtt-cli').value);
  const ip=document.getElementById('rtt-ip').value.trim();
  const cnt=document.getElementById('rtt-count').value||'5';
  const port=document.getElementById('rtt-port').value||'80';
  if(!id||!ip){alert('Select client and enter target IP.');return;}
  document.getElementById('rtt-out').innerHTML='<span class="spinner"></span>Measuring RTT...';
  const d=await api('/api/send_command',{client_id:id,command:`ping ${ip} ${cnt} ${port}`});
  document.getElementById('rtt-out').textContent=d.output||d.error;
  cmdCount++; addLog(id,`ping ${ip}`, (d.output||'').slice(0,60));
  // Reload graph after new ping
  setTimeout(()=>loadRttGraph(),500);
}

async function quickPing(ip){
  const id=parseInt(document.getElementById('rtt-cli').value);
  if(!id){alert('Select a client first.');return;}
  document.getElementById('rtt-ip').value=ip;
  document.getElementById('rtt-out').innerHTML='<span class="spinner"></span>Pinging '+ip+'...';
  const d=await api('/api/send_command',{client_id:id,command:`ping ${ip} 5 80`});
  document.getElementById('rtt-out').textContent=d.output||d.error;
  cmdCount++;
  setTimeout(()=>loadRttGraph(),500);
}

async function loadRttGraph(){
  const id=parseInt(document.getElementById('rtt-graph-cli').value);
  if(!id) return;
  try{
    const data=await fetch(`/api/rtt_history/${id}`).then(r=>r.json());
    if(!data.length){
      document.getElementById('rtt-chart').getContext('2d').clearRect(0,0,9999,9999);
      return;
    }
    // Flatten all RTTs with labels
    const labels=[], avgData=[], minData=[], maxData=[];
    data.forEach(entry=>{
      const base=entry.target+' '+entry.ts;
      entry.rtts.forEach((rtt,i)=>{
        labels.push(i===0?base:`probe ${i+1}`);
        avgData.push(rtt);
      });
      minData.push(...entry.rtts.map(()=>entry.min));
      maxData.push(...entry.rtts.map(()=>entry.max));
    });
    const ctx=document.getElementById('rtt-chart').getContext('2d');
    if(rttChart) rttChart.destroy();
    rttChart=new Chart(ctx,{
      type:'line',
      data:{labels,datasets:[
        {label:'RTT (ms)',data:avgData,borderColor:'#00d4ff',backgroundColor:'rgba(0,212,255,0.08)',
         borderWidth:2,pointRadius:3,tension:0.3,fill:true},
        {label:'Min',data:minData,borderColor:'#00ff88',backgroundColor:'transparent',
         borderWidth:1,borderDash:[4,4],pointRadius:0},
        {label:'Max',data:maxData,borderColor:'#ff6b35',backgroundColor:'transparent',
         borderWidth:1,borderDash:[4,4],pointRadius:0},
      ]},
      options:{responsive:true,maintainAspectRatio:false,
        plugins:{legend:{labels:{color:'#6b8fa8',font:{size:10}}}},
        scales:{
          x:{ticks:{color:'#6b8fa8',font:{size:9},maxRotation:45},grid:{color:'#1a2d42'}},
          y:{ticks:{color:'#6b8fa8',font:{size:10}},grid:{color:'#1a2d42'},
             title:{display:true,text:'ms',color:'#6b8fa8',font:{size:10}}}
        }
      }
    });
  }catch(e){console.error(e);}
}

// ── Traceroute ────────────────────────────────────────────────────────────────
async function runTraceroute(){
  const id=parseInt(document.getElementById('tr-cli').value);
  const ip=document.getElementById('tr-ip').value.trim();
  if(!id||!ip){alert('Select client and enter target.');return;}
  document.getElementById('tr-out').innerHTML='<span class="spinner"></span>Tracing route (up to 60s)...';
  const d=await api('/api/send_command',{client_id:id,command:`traceroute ${ip}`});
  document.getElementById('tr-out').textContent=d.output||d.error; cmdCount++;
}

async function quickTrace(ip){
  const id=parseInt(document.getElementById('tr-cli').value);
  if(!id){alert('Select a client first.');return;}
  document.getElementById('tr-ip').value=ip;
  document.getElementById('tr-out').innerHTML='<span class="spinner"></span>Tracing to '+ip+'...';
  const d=await api('/api/send_command',{client_id:id,command:`traceroute ${ip}`});
  document.getElementById('tr-out').textContent=d.output||d.error; cmdCount++;
}

// ── DNS ───────────────────────────────────────────────────────────────────────
async function runDns(){
  const id=parseInt(document.getElementById('dns-cli').value);
  const dom=document.getElementById('dns-domain').value.trim();
  if(!id||!dom){alert('Select client and enter domain.');return;}
  document.getElementById('dns-out').innerHTML='<span class="spinner"></span>Querying DNS...';
  const d=await api('/api/send_command',{client_id:id,command:`dnslookup ${dom}`});
  document.getElementById('dns-out').textContent=d.output||d.error; cmdCount++;
}

async function quickDns(dom){
  const id=parseInt(document.getElementById('dns-cli').value);
  if(!id){alert('Select a client first.');return;}
  document.getElementById('dns-domain').value=dom;
  document.getElementById('dns-out').innerHTML='<span class="spinner"></span>Looking up '+dom+'...';
  const d=await api('/api/send_command',{client_id:id,command:`dnslookup ${dom}`});
  document.getElementById('dns-out').textContent=d.output||d.error; cmdCount++;
}

// ── Geolocation ───────────────────────────────────────────────────────────────
async function runGeoInfo(){
  const id=parseInt(document.getElementById('geo-cli').value);
  if(!id){alert('Select a client.');return;}
  document.getElementById('geo-raw-out').innerHTML='<span class="spinner"></span>Fetching geolocation...';
  const d=await api('/api/send_command',{client_id:id,command:'geoinfo'});
  document.getElementById('geo-raw-out').textContent=d.output||d.error;
  cmdCount++;
  // Load geo cards
  await loadAll();
  const geo=await fetch(`/api/geo_cache/${id}`).then(r=>r.json());
  renderGeoCard(id, geo);
}

function renderGeoCard(cid, geo){
  if(!geo||!geo.city) return;
  const container=document.getElementById('geo-cards');
  const card=document.createElement('div');
  card.className='geo-card';
  card.innerHTML=`
    <div style="font-size:11px;font-weight:700;color:var(--accent);margin-bottom:10px;letter-spacing:.5px">Client #${cid} — ${geo.city||'?'}, ${geo.country||'?'}</div>
    <div class="geo-row"><span class="geo-label">Country</span><span class="geo-val">${geo.country||'N/A'}</span></div>
    <div class="geo-row"><span class="geo-label">Region</span><span class="geo-val">${geo.regionName||'N/A'}</span></div>
    <div class="geo-row"><span class="geo-label">City</span><span class="geo-val">${geo.city||'N/A'}</span></div>
    <div class="geo-row"><span class="geo-label">ISP</span><span class="geo-val">${geo.isp||'N/A'}</span></div>
    <div class="geo-row"><span class="geo-label">Org</span><span class="geo-val">${geo.org||'N/A'}</span></div>
    <div class="geo-row"><span class="geo-label">Timezone</span><span class="geo-val">${geo.timezone||'N/A'}</span></div>
    <div class="geo-row"><span class="geo-label">Coordinates</span><span class="geo-val">${geo.lat||'?'}, ${geo.lon||'?'}</span></div>
  `;
  // Replace existing card for same cid or append
  const existing=container.querySelector(`[data-cid="${cid}"]`);
  if(existing) container.replaceChild(card, existing);
  else container.appendChild(card);
  card.setAttribute('data-cid', cid);
}

// ── Performance Graphs ────────────────────────────────────────────────────────
function parsePerfFromSysinfo(cid, output){
  const cpuMatch = output.match(/CPU Usage\s*:\s*([\d.]+)%/);
  const ramMatch = output.match(/RAM Used\s*:\s*([\d.]+)%/);
  if(cpuMatch || ramMatch){
    if(!perfHistory[cid]) perfHistory[cid]=[];
    perfHistory[cid].push({
      ts: new Date().toLocaleTimeString(),
      cpu: cpuMatch?parseFloat(cpuMatch[1]):null,
      ram: ramMatch?parseFloat(ramMatch[1]):null
    });
    if(perfHistory[cid].length>30) perfHistory[cid].shift();
    drawPerfCharts(cid);
  }
}

function drawPerfCharts(cid){
  const data = perfHistory[cid]||[];
  const labels = data.map(d=>d.ts);
  const cpuCtx = document.getElementById('cpu-chart').getContext('2d');
  const ramCtx = document.getElementById('ram-chart').getContext('2d');
  const chartOpts=(label,color)=>({
    type:'line',
    data:{labels,datasets:[{label,data:data.map(d=>label==='CPU %'?d.cpu:d.ram),
      borderColor:color,backgroundColor:color.replace(')',',0.08)').replace('rgb','rgba'),
      borderWidth:2,pointRadius:2,tension:0.4,fill:true}]},
    options:{responsive:true,maintainAspectRatio:false,
      plugins:{legend:{labels:{color:'#6b8fa8',font:{size:10}}}},
      scales:{
        x:{ticks:{color:'#6b8fa8',font:{size:9},maxRotation:45},grid:{color:'#1a2d42'}},
        y:{min:0,max:100,ticks:{color:'#6b8fa8',font:{size:10}},grid:{color:'#1a2d42'},
           title:{display:true,text:'%',color:'#6b8fa8'}}
      }
    }
  });
  if(cpuChart) cpuChart.destroy();
  cpuChart=new Chart(cpuCtx, chartOpts('CPU %','rgb(0,212,255)'));
  if(ramChart) ramChart.destroy();
  ramChart=new Chart(ramCtx, chartOpts('RAM %','rgb(0,255,136)'));
}

async function pollPerf(){
  if(perfInterval) clearInterval(perfInterval);
  const id=parseInt(document.getElementById('perf-cli').value);
  if(!id){alert('Select a client.');return;}
  const poll=async()=>{
    const d=await api('/api/send_command',{client_id:id,command:'sysinfo'});
    parsePerfFromSysinfo(id, d.output||'');
  };
  await poll();
  perfInterval=setInterval(poll,5000);
}

function stopPerf(){
  if(perfInterval){clearInterval(perfInterval);perfInterval=null;}
}

async function runBandwidth(){
  const id=parseInt(document.getElementById('bw-cli').value);
  if(!id){alert('Select a client.');return;}
  document.getElementById('bw-out').innerHTML='<span class="spinner"></span>Running bandwidth test...';
  const d=await api('/api/send_command',{client_id:id,command:'bandwidth'});
  document.getElementById('bw-out').textContent=d.output||d.error; cmdCount++;
}

async function runNetStats(){
  const id=parseInt(document.getElementById('bw-cli').value);
  if(!id){alert('Select a client.');return;}
  document.getElementById('bw-out').innerHTML='<span class="spinner"></span>Sampling network stats (2 seconds)...';
  const d=await api('/api/send_command',{client_id:id,command:'netstats'});
  document.getElementById('bw-out').textContent=d.output||d.error; cmdCount++;
}

// ── File Transfer ─────────────────────────────────────────────────────────────
async function downloadFile(){
  const id=parseInt(document.getElementById('file-cli').value);
  const fname=document.getElementById('file-name').value.trim();
  if(!id||!fname){alert('Select client and enter filename.');return;}
  document.getElementById('file-out').innerHTML='<span class="spinner"></span>Requesting file...';
  const d=await api('/api/download_file',{client_id:id,filename:fname});
  document.getElementById('file-out').textContent=d.message||d.error;
  if(d.success) fileCount++;
}

// ── Command log ───────────────────────────────────────────────────────────────
function addLog(clientId,cmd,resp){
  logEntries.unshift({ts:new Date().toLocaleTimeString(),clientId,cmd,resp});
  document.getElementById('cmd-log').innerHTML=logEntries.slice(0,60).map(e=>`
    <div class="log-entry">
      <span class="ts">${e.ts}</span>
      <span class="tag b" style="margin:0 7px">#${e.clientId}</span>
      <span style="color:var(--accent)">${e.cmd}</span>
      <span style="color:var(--text2);margin-left:8px">→ ${e.resp.replace(/\n/g,' ')}</span>
    </div>`).join('');
}

loadAll();
setInterval(loadAll,4000);
</script>
</body>
</html>
"""

# ── Flask API routes ───────────────────────────────────────────────────────────
@app.route("/")
def dashboard():
    return render_template_string(DASHBOARD_HTML)

@app.route("/api/clients")
def api_clients():
    with clients_lock:
        result = []
        for cid, info in clients.items():
            with geo_cache_lock:
                geo = geo_cache.get(cid, {})
            result.append({
                "id": cid, "ip": info["addr"][0], "port": info["addr"][1],
                "connected_at": info["connected_at"], "files": info["files"],
                "geo": {"city": geo.get("city",""), "country": geo.get("country","")}
            })
    return jsonify(result)

@app.route("/api/conn_log")
def api_conn_log():
    with conn_log_lock:
        return jsonify(list(conn_log))

@app.route("/api/ids_alerts")
def api_ids_alerts():
    with ids_alerts_lock:
        return jsonify(list(ids_alerts))

@app.route("/api/rtt_history/<int:cid>")
def api_rtt_history(cid):
    with rtt_history_lock:
        return jsonify(rtt_history.get(cid, []))

@app.route("/api/geo_cache/<int:cid>")
def api_geo_cache(cid):
    with geo_cache_lock:
        return jsonify(geo_cache.get(cid, {}))

@app.route("/api/send_command", methods=["POST"])
def api_send_command():
    data = request.json
    cid  = data.get("client_id")
    cmd  = data.get("command", "").strip()
    with clients_lock:
        if cid not in clients:
            return jsonify({"error": f"Client {cid} not connected"}), 404
        conn        = clients[cid]["conn"]
        client_lock = clients[cid]["lock"]
    try:
        with client_lock:
            send_msg(conn, cmd)
            response = recv_msg(conn)
        with clients_lock:
            if cid in clients:
                clients[cid]["output"] = response

        # Post-process: IDS scan, RTT extraction, geo extraction
        scan_for_ids(cid, cmd, response)
        if cmd.startswith("ping "):
            extract_and_store_rtt(cid, response)
        if cmd == "geoinfo":
            extract_and_store_geo(cid, response)

        return jsonify({"output": response})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/broadcast", methods=["POST"])
def api_broadcast():
    cmd = request.json.get("command", "").strip()
    if not cmd:
        return jsonify({"error": "No command provided"}), 400
    results = {}
    with clients_lock:
        snapshot = {cid: (info["conn"], info["lock"]) for cid, info in clients.items()}

    def send_to_one(cid, conn, lock):
        try:
            with lock:
                send_msg(conn, cmd)
                results[str(cid)] = recv_msg(conn)
            scan_for_ids(cid, cmd, results[str(cid)])
        except Exception as e:
            results[str(cid)] = f"[ERROR] {e}"

    threads = [threading.Thread(target=send_to_one, args=(cid, conn, lock), daemon=True)
               for cid, (conn, lock) in snapshot.items()]
    for t in threads: t.start()
    for t in threads: t.join(timeout=35)
    return jsonify({"results": results, "count": len(results)})

@app.route("/api/download_file", methods=["POST"])
def api_download_file():
    data     = request.json
    cid      = data.get("client_id")
    filename = data.get("filename", "").strip()
    with clients_lock:
        if cid not in clients:
            return jsonify({"error": f"Client {cid} not connected", "success": False}), 404
        conn        = clients[cid]["conn"]
        client_lock = clients[cid]["lock"]
    try:
        with client_lock:
            send_msg(conn, f"download {filename}")
            size_str = recv_msg(conn).strip()
            if size_str == "0":
                return jsonify({"error": f"File '{filename}' not found on client", "success": False}), 404
            filesize = int(size_str)
            send_msg(conn, "OK")
            raw = recv_bytes(conn)
        os.makedirs("received_files", exist_ok=True)
        save_path = os.path.join("received_files", f"client{cid}_{os.path.basename(filename)}")
        with open(save_path, "wb") as f:
            f.write(raw)
        with clients_lock:
            if cid in clients:
                clients[cid]["files"].append(filename)
        return jsonify({"success": True, "message": f"✓ Saved: '{save_path}'  ({filesize:,} bytes)"})
    except Exception as e:
        return jsonify({"error": str(e), "success": False}), 500

@app.route("/files/<path:filename>")
def serve_file(filename):
    return send_from_directory("received_files", filename)

# ── Socket server ─────────────────────────────────────────────────────────────
def handle_client(conn, addr, cid):
    conn.settimeout(5.0)
    while True:
        try:
            data = conn.recv(1, socket.MSG_PEEK)
            if not data:
                break
        except socket.timeout:
            continue
        except OSError:
            break

    print(f"[-] Client {cid} disconnected")
    with clients_lock:
        if cid in clients:
            del clients[cid]
    with conn_log_lock:
        conn_log.insert(0, {"ts": datetime.now().strftime("%H:%M:%S"), "type": "disconnect",
                            "ip": addr[0], "port": addr[1], "client_id": cid})
    try:
        conn.close()
    except Exception:
        pass

def socket_server():
    global client_id_ctr
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", 8888))
    s.listen(10)
    print("[*] Socket server listening on port 8888")
    while True:
        conn, addr = s.accept()
        with clients_lock:
            client_id_ctr += 1
            cid = client_id_ctr
            clients[cid] = {
                "conn": conn, "addr": addr, "output": "",
                "connected_at": datetime.now().strftime("%H:%M:%S"),
                "files": [], "lock": threading.Lock(),
            }
        with conn_log_lock:
            conn_log.insert(0, {"ts": datetime.now().strftime("%H:%M:%S"), "type": "connect",
                                "ip": addr[0], "port": addr[1], "client_id": cid})
        print(f"[+] Client {cid} connected  {addr[0]}:{addr[1]}")
        threading.Thread(target=handle_client, args=(conn, addr, cid), daemon=True).start()

def main():
    print("=" * 60)
    print("  CN Lab — Multi-Client Network Dashboard  [Enhanced]")
    print("  Features: Multi-client | Broadcast | Port Scanner")
    print("            Ping Sweep   | ARP Table | Traceroute")
    print("            DNS Lookup   | RTT Graph | Bandwidth Test")
    print("            Net Stats    | IDS Alerts | Geolocation")
    print("            Live CPU/RAM Graphs | File Transfer")
    print("  Socket    -> port 8888")
    print("  Dashboard -> http://localhost:5000")
    print("=" * 60)
    threading.Thread(target=socket_server, daemon=True).start()
    app.run(host="0.0.0.0", port=5000, debug=False, use_reloader=False)

if __name__ == "__main__":
    main()