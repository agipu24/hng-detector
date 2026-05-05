import time
import logging


class Unbanner:
    def __init__(self, config, blocker, notifier):
        self.blocker = blocker
        self.notifier = notifier
        self.unban_schedule = config["blocking"]["unban_schedule"]
        self.pending = {}

    def schedule(self, ip, duration):
        if duration == -1:
            logging.info(f"{ip} is permanently banned")
            return
        self.pending[ip] = time.time() + duration

    def run(self):
        while True:
            now = time.time()
            to_unban = [ip for ip, t in self.pending.items() if now >= t]
            for ip in to_unban:
                del self.pending[ip]
                next_duration = self.blocker.get_next_duration(ip)
                self.blocker.unban(ip)
                if next_duration and next_duration != -1:
                    self.schedule(ip, next_duration)
                    logging.info(f"{ip} re-banned for {next_duration}s")
            time.sleep(5)
