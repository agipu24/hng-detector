import time
import json
import logging
import os


class LogMonitor:
    def __init__(self, config, detector, baseline):
        self.log_path = config["nginx"]["log_path"]
        self.detector = detector
        self.baseline = baseline

    def parse_line(self, line):
        try:
            return json.loads(line.strip())
        except Exception:
            return None

    def run(self):
        logging.info(f"Monitoring log: {self.log_path}")
        while not os.path.exists(self.log_path):
            logging.warning("Log file not found, waiting...")
            time.sleep(2)

        with open(self.log_path, "r") as f:
            f.seek(0, 2)
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.1)
                    continue
                entry = self.parse_line(line)
                if entry:
                    self.baseline.record(entry)
                    self.detector.process(entry)
