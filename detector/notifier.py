import requests
import logging
import datetime


class Notifier:
    def __init__(self, config):
        self.webhook = config["slack"]["webhook_url"]

    def _send(self, text):
        try:
            requests.post(self.webhook, json={"text": text}, timeout=5)
        except Exception as e:
            logging.error(f"Slack error: {e}")

    def send_ban_alert(self, ip, condition, rate, baseline, duration):
        dur_str = f"{duration}s" if duration != -1 else "permanent"
        ts = datetime.datetime.utcnow().isoformat()
        self._send(
            f":rotating_light: *IP BANNED*\n"
            f"IP: `{ip}`\n"
            f"Condition: {condition}\n"
            f"Rate: {rate:.2f} req/s\n"
            f"Baseline: {baseline:.2f} req/s\n"
            f"Duration: {dur_str}\n"
            f"Time: {ts}"
        )

    def send_unban_alert(self, ip, condition):
        ts = datetime.datetime.utcnow().isoformat()
        self._send(
            f":white_check_mark: *IP UNBANNED*\n"
            f"IP: `{ip}`\n"
            f"Original condition: {condition}\n"
            f"Time: {ts}"
        )

    def send_global_alert(self, condition, rate, baseline):
        ts = datetime.datetime.utcnow().isoformat()
        self._send(
            f":warning: *GLOBAL TRAFFIC ANOMALY*\n"
            f"Condition: {condition}\n"
            f"Rate: {rate:.2f} req/s\n"
            f"Baseline: {baseline:.2f} req/s\n"
            f"Time: {ts}"
        )
