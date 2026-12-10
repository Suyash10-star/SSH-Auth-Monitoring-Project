#!/usr/bin/env python3
"""Defensive SSH auth-log analyzer. Dry-run is the default."""
from __future__ import annotations
import argparse
import csv
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime
from ipaddress import ip_address
from pathlib import Path

FAILED_RE = re.compile(
    r"(?P<ts>\w{3}\s+\d{1,2}\s[\d:]+).*?Failed password for "
    r"(?:(?:invalid user)\s+)?(?P<user>\S+)\s+from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
INVALID_RE = re.compile(
    r"(?P<ts>\w{3}\s+\d{1,2}\s[\d:]+).*?Invalid user "
    r"(?P<user>\S+)\s+from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
ACCEPTED_RE = re.compile(
    r"(?P<ts>\w{3}\s+\d{1,2}\s[\d:]+).*?Accepted (?:password|publickey) for "
    r"(?P<user>\S+)\s+from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

def valid_ip(value: str) -> bool:
    try:
        return ip_address(value).version == 4
    except ValueError:
        return False

def parse_log(path: Path):
    failures, invalids, accepted = [], [], []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            for pattern, bucket in ((FAILED_RE, failures), (INVALID_RE, invalids), (ACCEPTED_RE, accepted)):
                match = pattern.search(line)
                if match and valid_ip(match.group("ip")):
                    bucket.append(match.groupdict())
                    break
    return failures, invalids, accepted

def main():
    parser = argparse.ArgumentParser(description="Analyze SSH authentication logs and create an incident report.")
    parser.add_argument("--log", default="sample_auth.log", help="Path to auth log (default: sample_auth.log)")
    parser.add_argument("--config", default="config.json", help="Path to JSON config")
    parser.add_argument("--threshold", type=int, help="Override block threshold")
    parser.add_argument("--apply", action="store_true", help="Apply UFW blocks (Linux lab only; requires root)")
    args = parser.parse_args()

    log_path, config_path = Path(args.log), Path(args.config)
    if not log_path.is_file():
        sys.exit(f"ERROR: log file not found: {log_path}")
    if not config_path.is_file():
        sys.exit(f"ERROR: config file not found: {config_path}")

    config = json.loads(config_path.read_text(encoding="utf-8"))
    threshold = args.threshold or int(config.get("block_threshold", 5))
    watch_threshold = int(config.get("watch_threshold", 3))
    allowlist = set(config.get("allowlist", []))
    output_dir = Path(config.get("output_dir", "reports"))
    output_dir.mkdir(parents=True, exist_ok=True)

    failures, invalids, accepted = parse_log(log_path)
    counts = Counter(item["ip"] for item in failures)
    invalid_counts = Counter(item["ip"] for item in invalids)
    users = defaultdict(set)
    for item in failures + invalids:
        users[item["ip"]].add(item["user"])

    rows = []
    for ip, count in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0])):
        if ip in allowlist:
            action = "ALLOWLISTED"
        elif count >= threshold:
            action = "BLOCKED"
        elif count >= watch_threshold:
            action = "WATCHLIST"
        else:
            action = "LOW"
        rows.append({
            "source_ip": ip, "failed_attempts": count,
            "invalid_user_events": invalid_counts[ip],
            "targeted_usernames": ", ".join(sorted(users[ip])),
            "action": action
        })

    blocked = [row["source_ip"] for row in rows if row["action"] == "BLOCKED"]
    csv_path = output_dir / "incident_summary.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()) if rows else
                                ["source_ip", "failed_attempts", "invalid_user_events", "targeted_usernames", "action"])
        writer.writeheader()
        writer.writerows(rows)

    summary = {
        "log_file": str(log_path), "failed_attempts": len(failures),
        "invalid_user_events": len(invalids), "accepted_logins": len(accepted),
        "unique_failure_sources": len(counts), "blocked_ips": blocked,
        "allowlisted_logins": sum(1 for item in accepted if item["ip"] in allowlist),
        "policy": {"block_threshold": threshold, "watch_threshold": watch_threshold},
        "sources": rows
    }
    (output_dir / "incident_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    action_lines = [
        "SSH AUTHENTICATION MONITOR - RESPONSE ACTIONS",
        f"Mode: {'APPLY' if args.apply else 'DRY-RUN'}",
        f"Failed attempts: {len(failures)} | Invalid-user events: {len(invalids)} | Accepted logins: {len(accepted)}",
        ""
    ]
    for ip in blocked:
        action_lines.append(f"Suggested: sudo ufw insert 1 deny from {ip} to any port 22 proto tcp")
    if not blocked:
        action_lines.append("No source reached the blocking threshold.")
    (output_dir / "response_actions.log").write_text("\n".join(action_lines) + "\n", encoding="utf-8")

    print("\n=== SSH AUTHENTICATION MONITOR ===")
    print(f"Failed attempts       : {len(failures)}")
    print(f"Invalid-user events   : {len(invalids)}")
    print(f"Accepted logins       : {len(accepted)}")
    print(f"Unique source IPs     : {len(counts)}")
    print(f"Blocked / dry-run IPs : {len(blocked)}")
    print(f"Reports saved in      : {output_dir.resolve()}")

    if args.apply:
        if sys.platform != "linux":
            sys.exit("--apply is supported only on Linux. Reports were generated; no firewall change made.")
        if hasattr(__import__("os"), "geteuid") and __import__("os").geteuid() != 0:
            sys.exit("--apply requires root. Re-run with sudo only in an authorized lab.")
        for ip in blocked:
            if ip in allowlist:
                continue
            result = subprocess.run(
                ["ufw", "insert", "1", "deny", "from", ip, "to", "any", "port", "22", "proto", "tcp"],
                capture_output=True, text=True
            )
            print(f"UFW {ip}: {'OK' if result.returncode == 0 else result.stderr.strip()}")
    else:
        print("Safety: dry-run only; no firewall rules were changed.")

if __name__ == "__main__":
    main()
