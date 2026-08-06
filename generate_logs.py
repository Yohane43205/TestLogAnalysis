#!/usr/bin/env python3
"""
Mock Log Generator for Linux auth.log

Generates synthetic Linux authentication log files containing realistic scenario data:
- Normal user authentication events
- Fast SSH brute-force attacks (breaching sliding window thresholds)
- Distributed/slow brute-force attempts (below window threshold)
- IPv4 and IPv6 attack traffic
- Malformed/corrupted log entries (for robustness testing)
"""

import argparse
from datetime import datetime, timedelta
import random
from pathlib import Path

# Sample data for synthetic generation
USERNAMES = ["root", "admin", "user", "postgres", "ubuntu", "test", "oracle", "git", "deploy"]
BENIGN_IPS = ["192.168.1.15", "192.168.1.20", "10.0.0.4", "172.16.0.12"]
ATTACK_IPS = {
    "brute_force_fast": "192.168.1.100",     # 10 failed attempts within 30 seconds (SHOULD TRIGGER ALERT)
    "brute_force_ipv6": "2001:db8::8a2e",     # 7 failed attempts within 45 seconds (SHOULD TRIGGER ALERT)
    "slow_spray": "10.0.0.55",                # 4 attempts spaced 5 minutes apart (SHOULD NOT TRIGGER ALERT for 5/2min policy)
}


def generate_syslog_timestamp(dt: datetime) -> str:
    """Formats datetime into standard Linux syslog format (e.g., 'Jan 15 10:20:30')."""
    # Note: %d gives zero-padded day; syslog often uses space for single digit days (e.g. 'Jan  5')
    month = dt.strftime("%b")
    day = f"{dt.day:2d}"  # Space-padded day
    time_str = dt.strftime("%H:%M:%S")
    return f"{month} {day} {time_str}"


def build_failed_password_line(dt: datetime, ip: str, username: str, invalid_user: bool = False) -> str:
    """Constructs a standard Linux auth.log SSH failed password log line."""
    timestamp = generate_syslog_timestamp(dt)
    pid = random.randint(10000, 50000)
    port = random.randint(30000, 65000)
    user_prefix = "invalid user " if invalid_user else ""
    return f"{timestamp} sec-server sshd[{pid}]: Failed password for {user_prefix}{username} from {ip} port {port} ssh2"


def build_accepted_password_line(dt: datetime, ip: str, username: str) -> str:
    """Constructs a successful login line."""
    timestamp = generate_syslog_timestamp(dt)
    pid = random.randint(10000, 50000)
    port = random.randint(30000, 65000)
    return f"{timestamp} sec-server sshd[{pid}]: Accepted password for {username} from {ip} port {port} ssh2"


def build_unrelated_syslog_line(dt: datetime) -> str:
    """Constructs unrelated system log lines."""
    timestamp = generate_syslog_timestamp(dt)
    lines = [
        f"{timestamp} sec-server systemd[1]: Started Session 42 of user root.",
        f"{timestamp} sec-server CRON[1234]: (root) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)",
        f"{timestamp} sec-server sshd[9999]: Received disconnect from 192.168.1.15 port 54321:11: disconnected by user",
    ]
    return random.choice(lines)


def generate_mock_log(output_file: str) -> None:
    """Generates synthetic auth.log with embedded attack scenarios."""
    log_lines = []
    base_time = datetime.now() - timedelta(minutes=30)

    current_time = base_time

    # 1. Normal background noise (first 10 minutes)
    for _ in range(15):
        current_time += timedelta(seconds=random.randint(10, 40))
        if random.random() < 0.7:
            ip = random.choice(BENIGN_IPS)
            user = random.choice(USERNAMES)
            log_lines.append(build_accepted_password_line(current_time, ip, user))
        else:
            log_lines.append(build_unrelated_syslog_line(current_time))

    # 2. ACCIDENTAL FAILURE (single failure, benign IP)
    current_time += timedelta(seconds=15)
    log_lines.append(build_failed_password_line(current_time, "192.168.1.15", "alice"))

    # 3. ATTACK SCENARIO 1: Fast IPv4 Brute Force (10 attempts in 30 seconds from 192.168.1.100)
    attacker_ip_1 = ATTACK_IPS["brute_force_fast"]
    attack_start_time = current_time + timedelta(minutes=5)
    for i in range(10):
        t = attack_start_time + timedelta(seconds=i * 3)  # Every 3 seconds
        user = USERNAMES[i % len(USERNAMES)]
        invalid = (i % 2 == 0)
        log_lines.append(build_failed_password_line(t, attacker_ip_1, user, invalid_user=invalid))

    # 4. Interspersed unrelated events
    current_time = attack_start_time + timedelta(seconds=40)
    log_lines.append(build_unrelated_syslog_line(current_time))

    # 5. ATTACK SCENARIO 2: Fast IPv6 Brute Force (7 attempts in 40 seconds from 2001:db8::8a2e)
    attacker_ip_2 = ATTACK_IPS["brute_force_ipv6"]
    v6_attack_time = current_time + timedelta(minutes=2)
    for i in range(7):
        t = v6_attack_time + timedelta(seconds=i * 5)  # Every 5 seconds
        user = random.choice(["root", "admin", "postgres"])
        log_lines.append(build_failed_password_line(t, attacker_ip_2, user))

    # 6. ATTACK SCENARIO 3: Slow Password Spraying (4 attempts spaced 5 minutes apart from 10.0.0.55)
    slow_ip = ATTACK_IPS["slow_spray"]
    slow_start_time = current_time + timedelta(minutes=1)
    for i in range(4):
        t = slow_start_time + timedelta(minutes=i * 5)
        log_lines.append(build_failed_password_line(t, slow_ip, "root"))

    # 7. CORRUPTED / MALFORMED LOG LINES (Edge cases for exception handling)
    corrupted_time = current_time + timedelta(minutes=15)
    log_lines.append(f"{generate_syslog_timestamp(corrupted_time)} sec-server sshd[999]: Failed password for INVALID_FORMAT_LINE_WITHOUT_IP")
    log_lines.append("CORRUPTED_LINE_WITHOUT_TIMESTAMP Failed password for root from 1.2.3.4 port 100 ssh2")

    # Sort log lines chronologically by parsing leading syslog timestamp
    # Note: For our generated dataset, lines are mostly ordered; let's write them cleanly
    path = Path(output_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for line in log_lines:
            f.write(line + "\n")

    print(f"[+] Mock authentication log file successfully generated: {path.resolve()}")
    print("    Scenarios included:")
    print(f"    - Fast IPv4 Brute Force : {ATTACK_IPS['brute_force_fast']} (10 attempts in 30s) -> EXPECT ALERT")
    print(f"    - Fast IPv6 Brute Force : {ATTACK_IPS['brute_force_ipv6']} (7 attempts in 35s)  -> EXPECT ALERT")
    print(f"    - Slow Spraying Attack  : {ATTACK_IPS['slow_spray']} (4 attempts over 20m) -> NO ALERT (Below threshold)")
    print("    - Benign Traffic        : Accidental failures & successful logins")
    print("    - Malformed Lines       : Testing parser resilience\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic auth.log test data.")
    parser.add_argument(
        "-o", "--output",
        type=str,
        default="test_auth.log",
        help="Target output filename for mock log file",
    )
    args = parser.parse_args()
    generate_mock_log(args.output)


if __name__ == "__main__":
    main()
