import time
import threading
import logging
import math
import datetime
from collections import deque, defaultdict


class BaselineManager:
    def __init__(self, config):
        self.window_minutes = config["detection"]["baseline_window_minutes"]
        self.recalc_interval = config["detection"]["baseline_recalc_interval"]
        self.min_samples = config["detection"]["min_baseline_samples"]

        self.counts = deque()
        self.current_second_count = 0
        self.current_second = int(time.time())
        self.hourly_slots = defaultdict(list)

        self.effective_mean = 1.0
        self.effective_stddev = 0.5
        self.error_baseline = 0.1

        self.lock = threading.Lock()
        self.start_time = time.time()

        self._per_second_errors = deque()
        self.current_second_errors = 0

    def record(self, entry):
        now = int(time.time())
        status = int(entry.get("status", 200))

        with self.lock:
            if now != self.current_second:
                self.counts.append((self.current_second, self.current_second_count))
                self.hourly_slots[time.gmtime(self.current_second).tm_hour].append(
                    self.current_second_count
                )
                self._per_second_errors.append(
                    (self.current_second, self.current_second_errors)
                )
                self.current_second = now
                self.current_second_count = 0
                self.current_second_errors = 0

                cutoff = now - self.window_minutes * 60
                while self.counts and self.counts[0][0] < cutoff:
                    self.counts.popleft()
                while self._per_second_errors and self._per_second_errors[0][0] < cutoff:
                    self._per_second_errors.popleft()

            self.current_second_count += 1
            if status >= 400:
                self.current_second_errors += 1

    def recalculate(self):
        with self.lock:
            current_hour = time.gmtime().tm_hour
            hour_data = self.hourly_slots.get(current_hour, [])

            if len(hour_data) >= self.min_samples:
                data = hour_data
            else:
                data = [c for _, c in self.counts]

            if len(data) < self.min_samples:
                logging.info("Not enough baseline data yet, using defaults")
                return

            mean = sum(data) / len(data)
            variance = sum((x - mean) ** 2 for x in data) / len(data)
            stddev = math.sqrt(variance)

            self.effective_mean = max(mean, 1.0)
            self.effective_stddev = max(stddev, 0.1)

            errors = [c for _, c in self._per_second_errors]
            if errors:
                self.error_baseline = max(sum(errors) / len(errors), 0.01)

            self._write_audit()
            logging.info(
                f"Baseline recalculated: mean={self.effective_mean:.2f} "
                f"stddev={self.effective_stddev:.2f} samples={len(data)}"
            )

    def _write_audit(self):
        ts = datetime.datetime.utcnow().isoformat()
        line = (
            f"[{ts}] BASELINE_RECALC ip=global | "
            f"mean={self.effective_mean:.2f} | "
            f"stddev={self.effective_stddev:.2f} | "
            f"samples={len(self.counts)}\n"
        )
        try:
            with open("/var/log/detector/audit.log", "a") as f:
                f.write(line)
        except Exception as e:
            logging.error(f"Audit log error: {e}")

    def recalc_loop(self):
        while True:
            time.sleep(self.recalc_interval)
            self.recalculate()

    def get_stats(self):
        with self.lock:
            return {
                "effective_mean": self.effective_mean,
                "effective_stddev": self.effective_stddev,
                "error_baseline": self.error_baseline,
                "samples": len(self.counts),
                "uptime_seconds": int(time.time() - self.start_time)
            }
