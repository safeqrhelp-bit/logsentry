import argparse
import re
from collections import Counter
from datetime import datetime, timedelta

# Detection settings: change them only here
FAIL_THRESHOLD = 5         # this many failures or more gets flagged
WINDOW_MINUTES = 2         # ...within this many minutes
SPRAY_USER_THRESHOLD = 4   # this many different usernames from one IP
SPRAY_WINDOW_MINUTES = 10
TOP_N = 5

# Named groups: har field ko naam se nikal sakte hain
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"user=(?P<user>\w+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)


def parse_log(path):
    entries = []
    total = 0
    skipped = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            total += 1
            match = LOG_PATTERN.match(line.strip())
            if not match:
                skipped += 1
                continue
            entry = match.groupdict()
            try:
                entry["time"] = datetime.strptime(
                    entry["timestamp"], "%Y-%m-%d %H:%M:%S"
                )
            except ValueError:  # right shape, impossible date (e.g. month 13)
                skipped += 1
                continue
            entries.append(entry)
    return entries, total, skipped


def failed_in_order(entries):
    failed = [e for e in entries if e["status"] == "FAILED"]
    return sorted(failed, key=lambda e: e["time"])


def count_failures(entries, field):
    """Total failures per 'ip' or per 'user' (no time window)."""
    return Counter(e[field] for e in entries if e["status"] == "FAILED")


def detect_bruteforce(entries, field="ip", limit=FAIL_THRESHOLD,
                      minutes=WINDOW_MINUTES):
    """Return IPs (or users) with >= limit failures inside the window."""
    window = timedelta(minutes=minutes)
    recent = {}
    alerts = set()
    for e in failed_in_order(entries):
        times = recent.setdefault(e[field], [])
        times.append(e["time"])
        while e["time"] - times[0] > window:
            times.pop(0)
        if len(times) >= limit:
            alerts.add(e[field])
    return alerts


def detect_spraying(entries, limit=SPRAY_USER_THRESHOLD,
                    minutes=SPRAY_WINDOW_MINUTES):
    """Return IPs that failed against >= limit different users in the window."""
    window = timedelta(minutes=minutes)
    recent = {}
    alerts = set()
    for e in failed_in_order(entries):
        attempts = recent.setdefault(e["ip"], [])
        attempts.append((e["time"], e["user"]))
        while e["time"] - attempts[0][0] > window:
            attempts.pop(0)
        if len({user for _, user in attempts}) >= limit:
            alerts.add(e["ip"])
    return alerts


def main():
    parser = argparse.ArgumentParser(description="Parse a sample login log.")
    parser.add_argument("logfile", nargs="?", default="sample_auth.log")
    args = parser.parse_args()

    try:
        entries, total, skipped = parse_log(args.logfile)
    except FileNotFoundError:
        print(f"File not found: {args.logfile}")
        raise SystemExit(1)

    for e in entries:
        print(f"{e['timestamp']} | {e['user']:<8} | {e['ip']:<14} | {e['status']}")

    success = sum(1 for e in entries if e["status"] == "SUCCESS")
    failed = sum(1 for e in entries if e["status"] == "FAILED")

    print("\n--- Summary ---")
    print(f"Total lines       : {total}")
    print(f"Successful logins : {success}")
    print(f"Failed logins     : {failed}")
    print(f"Malformed skipped : {skipped}")

    for field, label in (("ip", "IP"), ("user", "user")):
        print(f"\n--- Top {TOP_N} failed logins by {label} ---")
        for name, count in count_failures(entries, field).most_common(TOP_N):
            print(f"{name:<14} {count}")

    print("\n--- Alerts ---")
    for ip in sorted(detect_bruteforce(entries, "ip")):
        print(f"ALERT: possible brute force from IP {ip}")
    for user in sorted(detect_bruteforce(entries, "user")):
        print(f"ALERT: possible brute force against user {user}")
    for ip in sorted(detect_spraying(entries)):
        print(f"ALERT: possible password spraying from IP {ip}")


if __name__ == "__main__":
    main()
