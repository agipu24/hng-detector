from flask import Flask, jsonify, render_template_string
import psutil
import time

app = Flask(__name__)

_baseline = None
_blocker = None
_detector = None
_start_time = time.time()

HTML = """
<!DOCTYPE html>
<html>
<head>
<title>HNG Anomaly Detector - hng-dashboard.duckdns.org</title>
<meta http-equiv="refresh" content="3">
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Courier New', monospace; background: #0d1117; color: #c9d1d9; padding: 20px; }
  h1 { color: #58a6ff; margin-bottom: 20px; font-size: 1.5em; }
  h3 { color: #58a6ff; margin-bottom: 10px; }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 15px; margin-bottom: 15px; }
  .card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 15px; }
  .full { grid-column: 1 / -1; }
  .banned { color: #f85149; }
  .safe { color: #3fb950; }
  .warn { color: #d29922; }
  p { margin: 5px 0; }
  table { width: 100%; border-collapse: collapse; }
  th, td { padding: 8px 12px; text-align: left; border-bottom: 1px solid #30363d; }
  th { color: #58a6ff; }
  .stat { font-size: 1.8em; color: #3fb950; font-weight: bold; }
  .label { font-size: 0.8em; color: #8b949e; }
  .refresh { color: #8b949e; font-size: 0.75em; float: right; }
</style>
</head>
<body>
<h1>🛡️ HNG Anomaly Detection Dashboard <span class="refresh">Auto-refresh: 3s</span></h1>

<div class="grid">
  <div class="card">
    <h3>⚙️ System</h3>
    <p><span class="label">Uptime:</span> {{ uptime }}s</p>
    <p><span class="label">CPU:</span> {{ cpu }}%</p>
    <p><span class="label">Memory:</span> {{ mem }}%</p>
  </div>

  <div class="card">
    <h3>📊 Baseline</h3>
    <p><span class="label">Effective Mean:</span> <b>{{ mean }}</b> req/s</p>
    <p><span class="label">Std Dev:</span> {{ stddev }}</p>
    <p><span class="label">Samples:</span> {{ samples }}</p>
    <p><span class="label">Error Baseline:</span> {{ error_baseline }}</p>
  </div>

  <div class="card">
    <h3>🌐 Global Traffic</h3>
    <p class="stat">{{ global_rate }}</p>
    <p class="label">requests/second</p>
  </div>

  <div class="card">
    <h3>🚫 Banned IPs</h3>
    <p class="stat {% if banned_count > 0 %}banned{% else %}safe{% endif %}">
      {{ banned_count }}
    </p>
    <p class="label">currently blocked</p>
  </div>

  <div class="card full">
    <h3>🚫 Banned IP Details</h3>
    {% for b in banned %}
    <p class="banned">🔴 {{ b.ip }} — {{ b.condition }} (level {{ b.level }}) since {{ b.banned_at }}</p>
    {% endfor %}
    {% if not banned %}<p class="safe">✅ No IPs currently banned</p>{% endif %}
  </div>

  <div class="card full">
    <h3>📈 Top 10 Source IPs</h3>
    <table>
      <tr><th>IP Address</th><th>Rate (req/s)</th><th>Status</th></tr>
      {% for ip, rate in top_ips %}
      <tr>
        <td>{{ ip }}</td>
        <td>{{ "%.4f"|format(rate) }}</td>
        <td>{% if ip in banned_ips %}<span class="banned">BANNED</span>{% else %}<span class="safe">OK</span>{% endif %}</td>
      </tr>
      {% endfor %}
      {% if not top_ips %}<tr><td colspan="3">No traffic yet</td></tr>{% endif %}
    </table>
  </div>
</div>
</body>
</html>
"""


@app.route("/")
def index():
    stats = _baseline.get_stats()
    banned_list = _blocker.get_banned_list()
    banned_ips = {b["ip"] for b in banned_list}
    return render_template_string(HTML,
        uptime=stats["uptime_seconds"],
        cpu=round(psutil.cpu_percent(), 1),
        mem=round(psutil.virtual_memory().percent, 1),
        mean=f"{stats['effective_mean']:.2f}",
        stddev=f"{stats['effective_stddev']:.2f}",
        error_baseline=f"{stats['error_baseline']:.4f}",
        samples=stats["samples"],
        global_rate=f"{_detector.get_global_rate():.4f}",
        banned=banned_list,
        banned_count=len(banned_list),
        banned_ips=banned_ips,
        top_ips=_detector.get_top_ips()
    )


@app.route("/api/stats")
def api_stats():
    stats = _baseline.get_stats()
    return jsonify({
        "uptime": stats["uptime_seconds"],
        "cpu": psutil.cpu_percent(),
        "memory": psutil.virtual_memory().percent,
        "global_rate": _detector.get_global_rate(),
        "baseline": stats,
        "banned": _blocker.get_banned_list(),
        "top_ips": _detector.get_top_ips()
    })


def run_dashboard(config, baseline, blocker, detector=None):
    global _baseline, _blocker, _detector
    _baseline = baseline
    _blocker = blocker
    _detector = detector
    port = config["dashboard"]["port"]
    app.run(host="0.0.0.0", port=port, debug=False, use_reloader=False)
