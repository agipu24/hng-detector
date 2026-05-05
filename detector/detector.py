import time
import logging
from collections import deque, defaultdict


class AnomalyDetector:
    def __init__(self, config, baseline, blocker, notifier):
        self.config = config
        self.baseline = baseline
        self.blocker = blocker
        self.notifier = notifier

        self.window = config["detection"]["window_seconds"]
        self.zscore_threshold = config["detection"]["zscore_threshold"]
        self.rate_multiplier = config["detection"]["rate_multiplier_threshold"]
        self.error_multiplier = config["detection"]["error_rate_multiplier"]

        self.ip_windows = defaultdict(deque)
        self.ip_error_windows = defaultdict(deque)
        self.global_window = deque()

    def process(self, entry):
        now = time.time()
        ip = entry.get("source_ip", "unknown")
        status = int(entry.get("status", 200))

        cutoff = now - self.window

        self.global_window.append(now)
        while self.global_window and self.global_window[0] < cutoff:
            self.global_window.popleft()

        self.ip_windows[ip].append(now)
        while self.ip_windows[ip] and self.ip_windows[ip][0] < cutoff:
            self.ip_windows[ip].popleft()

        if status >= 400:
            self.ip_error_windows[ip].append(now)
        while self.ip_error_windows[ip] and self.ip_error_windows[ip][0] < cutoff:
            self.ip_error_windows[ip].popleft()

        if self.blocker.is_banned(ip):
            return

        mean = self.baseline.effective_mean
        stddev = self.baseline.effective_stddev

        ip_rate = len(self.ip_windows[ip]) / self.window
        ip_error_rate = len(self.ip_error_windows[ip]) / self.window

        threshold = self.zscore_threshold
        if ip_error_rate > self.baseline.error_baseline * self.error_multiplier:
            threshold = self.zscore_threshold * 0.6
            logging.info(f"Tightened threshold for {ip} due to high error rate")

        zscore = (ip_rate - mean) / max(stddev, 0.01)

        if zscore > threshold or ip_rate > mean * self.rate_multiplier:
            condition = (
                f"z-score={zscore:.2f}" if zscore > threshold
                else f"rate={ip_rate:.2f} > {mean * self.rate_multiplier:.2f}"
            )
            logging.warning(f"IP anomaly: {ip} | {condition}")
            self.blocker.ban(ip, condition, ip_rate, mean)
            return

        global_rate = len(self.global_window) / self.window
        global_zscore = (global_rate - mean) / max(stddev, 0.01)

        if global_zscore > self.zscore_threshold or global_rate > mean * self.rate_multiplier:
            condition = f"global z-score={global_zscore:.2f}"
            logging.warning(f"Global anomaly: {condition}")
            self.notifier.send_global_alert(condition, global_rate, mean)

    def get_top_ips(self, n=10):
        now = time.time()
        cutoff = now - self.window
        rates = {}
        for ip, dq in self.ip_windows.items():
            count = sum(1 for t in dq if t > cutoff)
            if count > 0:
                rates[ip] = count / self.window
        return sorted(rates.items(), key=lambda x: x[1], reverse=True)[:n]

    def get_global_rate(self):
        now = time.time()
        cutoff = now - self.window
        count = sum(1 for t in self.global_window if t > cutoff)
        return count / self.window
