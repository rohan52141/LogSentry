import argparse
import re
from collections import Counter

pattern = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"username=(?P<username>\S+)\s+"
    r"ip=(?P<ip>\S+)\s+"
    r"status=(?P<status>SUCCESS|FAILED)$"
)

def parse_logs(log_file):
    records = []
    skipped = 0

    with open(log_file, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if not line:
                continue  # Skip blank lines
            match = pattern.match(line)
            if match:
                records.append(match.groupdict())
            else:
                skipped += 1

    return records, skipped

def main():
    parser = argparse.ArgumentParser(description="LogSentry – Authentication Log Parser")
    parser.add_argument(
        "logfile",
        nargs="?",
        default="sample_auth.log",
        help="Path to the authentication log file (default: sample_auth.log)",
    )
    args = parser.parse_args()

    records, skipped = parse_logs(args.logfile)

    print("=== LogSentry Summary ===")
    print(f"Log file            : {args.logfile}")
    print(f"Total valid records : {len(records)}")
    print(f"Skipped invalid lines: {skipped}")

    status_counts = Counter(r["status"] for r in records)
    print(f"SUCCESS logins      : {status_counts['SUCCESS']}")
    print(f"FAILED logins       : {status_counts['FAILED']}")

    print("\n--- Failed Logins by Username ---")
    failed_users = Counter(r["username"] for r in records if r["status"] == "FAILED")
    for user, count in failed_users.most_common():
        print(f"  {user}: {count}")

    print("\n--- Failed Logins by IP ---")
    failed_ips = Counter(r["ip"] for r in records if r["status"] == "FAILED")
    for ip, count in failed_ips.most_common():
        print(f"  {ip}: {count}")

if __name__ == "__main__":
    main()