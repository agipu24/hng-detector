# HNG Anomaly Detection Engine

A real-time HTTP traffic anomaly detection daemon built alongside Nextcloud.

## Live URLs
- **Metrics Dashboard:** https://hng-dashboard.duckdns.org
- **Nextcloud (IP only):** http://16.16.91.93

## Language Choice
Python — chosen for rapid development, strong stdlib support for threading and deques, and excellent ecosystem for HTTP/metrics tooling.

## How the Sliding Window Works
Each incoming request appends a Unix timestamp to a `collections.deque` — one per IP and one globally. On every new request, timestamps older than 60 seconds are evicted from the left of the deque using a while loop. The current rate is `len(deque) / window_seconds`. This gives an accurate per-second rate for any 60-second window without storing counters per-minute.

## How the Baseline Works
- A rolling 30-minute window of per-second request counts is maintained as a deque of `(timestamp, count)` tuples
- Every 60 seconds, mean and stddev are recalculated from all samples in the window
- Per-hour slots are maintained separately — if the current hour has enough data (≥10 samples), it is preferred over the global window
- Floor values: mean ≥ 1.0, stddev ≥ 0.1, error_baseline ≥ 0.01

## Architecture
Internet → Nginx (JSON logs) → Nextcloud
↓
[HNG-nginx-logs Docker volume]
↓
Detector Daemon (Python)
├── monitor.py   — tails log file line by line
├── baseline.py  — rolling 30-min mean/stddev
├── detector.py  — z-score + rate anomaly detection
├── blocker.py   — iptables DROP rules
├── unbanner.py  — backoff unban scheduler
├── notifier.py  — Slack alerts
└── dashboard.py — Flask web UI

## Prerequisites
- Linux VPS (2 vCPU, 2GB RAM minimum)
- Docker + Docker Compose v2
- Port 80, 443, 8080 open

## Setup From Scratch

```bash
# 1. Install Docker
sudo apt update && sudo apt install -y docker.io git python3 python3-pip iptables curl
sudo mkdir -p /usr/local/lib/docker/cli-plugins
sudo curl -SL https://github.com/docker/compose/releases/download/v2.24.0/docker-compose-linux-x86_64 \
  -o /usr/local/lib/docker/cli-plugins/docker-compose
sudo chmod +x /usr/local/lib/docker/cli-plugins/docker-compose

# 2. Clone repo
git clone https://github.com/agipu24/hng-detector.git
cd hng-detector

# 3. Get SSL cert for dashboard domain
sudo apt install certbot -y
sudo certbot certonly --standalone -d hng-dashboard.duckdns.org

# 4. Open ports
sudo ufw allow 80 && sudo ufw allow 443 && sudo ufw allow 22 && sudo ufw enable

# 5. Launch
docker compose up -d --build
```

## Successful Startup Looks Like
detector-1 | Starting HNG anomaly detector...
detector-1 | Monitoring log: /var/log/nginx/hng-access.log
detector-1 | Serving Flask app 'dashboard'
detector-1 | Running on http://0.0.0.0:8080
detector-1 | Baseline recalculated: mean=1.27 stddev=0.75 samples=11

## GitHub Repo
https://github.com/agipu24/hng-detector
