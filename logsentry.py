import argparse
import re
from datetime import datetime, timedelta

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
            if match:
                entries.append(match.groupdict())
            else:
                skipped += 1
    return entries, total, skipped


def detect_bruteforce(entries, limit=5, minutes=5):
    failures = {}
    alerts = set()
    for e in entries:  # log must be in time order
        if e["status"] != "FAILED":
            continue
        now = datetime.strptime(e["timestamp"], "%Y-%m-%d %H:%M:%S")
        times = failures.setdefault(e["ip"], [])
        times.append(now)
        while now - times[0] > timedelta(minutes=minutes):
            times.pop(0)
        if len(times) >= limit:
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

    for ip in detect_bruteforce(entries):
        print(f"ALERT: possible brute force from {ip}")


if __name__ == "__main__":
    main()
