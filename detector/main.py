import threading
import logging
import os
import yaml

os.makedirs("/var/log/detector", exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)

with open("/app/config.yaml") as f:
    config = yaml.safe_load(f)

from monitor import LogMonitor
from baseline import BaselineManager
from detector import AnomalyDetector
from blocker import Blocker
from unbanner import Unbanner
from notifier import Notifier
from dashboard import run_dashboard

notifier = Notifier(config)
blocker = Blocker(config, notifier)
unbanner = Unbanner(config, blocker, notifier)
baseline = BaselineManager(config)
detector = AnomalyDetector(config, baseline, blocker, notifier)
monitor = LogMonitor(config, detector, baseline)

threads = [
    threading.Thread(target=monitor.run, daemon=True),
    threading.Thread(target=baseline.recalc_loop, daemon=True),
    threading.Thread(target=unbanner.run, daemon=True),
    threading.Thread(
        target=run_dashboard,
        args=(config, baseline, blocker, detector),
        daemon=True
    ),
]

logging.info("Starting HNG anomaly detector...")
for t in threads:
    t.start()
for t in threads:
    t.join()
