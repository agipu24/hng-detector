import subprocess
import logging
import datetime
import threading


class Blocker:
    def __init__(self, config, notifier):
        self.notifier = notifier
        self.unban_schedule = config["blocking"]["unban_schedule"]
        self.banned = {}
        self.lock = threading.Lock()

    def is_banned(self, ip):
        with self.lock:
            return ip in self.banned

    def ban(self, ip, condition, rate, baseline):
        with self.lock:
            if ip in self.banned:
                return
            level = 0
            duration = self.unban_schedule[level]
            self.banned[ip] = {
                "banned_at": datetime.datetime.utcnow(),
                "level": level,
                "condition": condition,
                "rate": rate,
                "baseline": baseline
            }

        try:
            subprocess.run(
                ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
                check=True
            )
            logging.warning(
                f"BANNED {ip} | {condition} | "
                f"rate={rate:.2f} | baseline={baseline:.2f}"
            )
        except Exception as e:
            logging.error(f"iptables ban error: {e}")

        self._write_audit("BAN", ip, condition, rate, baseline, duration)
        self.notifier.send_ban_alert(ip, condition, rate, baseline, duration)

    def unban(self, ip):
        with self.lock:
            info = self.banned.pop(ip, None)
        if not info:
            return

        try:
            subprocess.run(
                ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
                check=True
            )
            logging.info(f"UNBANNED {ip}")
        except Exception as e:
            logging.error(f"iptables unban error: {e}")

        self._write_audit(
            "UNBAN", ip, info["condition"],
            info["rate"], info["baseline"], 0
        )
        self.notifier.send_unban_alert(ip, info["condition"])

    def get_next_duration(self, ip):
        with self.lock:
            if ip not in self.banned:
                return None
            info = self.banned[ip]
            level = info["level"] + 1
            if level >= len(self.unban_schedule):
                return -1
            self.banned[ip]["level"] = level
            return self.unban_schedule[level]

    def get_banned_list(self):
        with self.lock:
            return [
                {
                    "ip": ip,
                    "banned_at": info["banned_at"].isoformat(),
                    "condition": info["condition"],
                    "level": info["level"]
                }
                for ip, info in self.banned.items()
            ]

    def _write_audit(self, action, ip, condition, rate, baseline, duration):
        ts = datetime.datetime.utcnow().isoformat()
        line = (
            f"[{ts}] {action} ip={ip} | condition={condition} | "
            f"rate={rate:.2f} | baseline={baseline:.2f} | duration={duration}\n"
        )
        try:
            with open("/var/log/detector/audit.log", "a") as f:
                f.write(line)
        except Exception as e:
            logging.error(f"Audit log error: {e}")
