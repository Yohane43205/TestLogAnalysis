#!/usr/bin/env python3
"""
Log Analyzer & Threat Alert System (Mini-SIEM) CLI

Command Line Interface for running log analysis and brute-force detection on Linux auth.log files.
"""

import argparse
from datetime import datetime
import json
import logging
import sys
from pathlib import Path

from log_analyzer import LogAnalyzer


def setup_logging(verbose: bool = False) -> None:
    """Configures application logging level and format."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def print_banner() -> None:
    """Prints ASCII banner for the CLI."""
    banner = r"""
  ___  ___ _ __ (_)___ ___(_) ___ _ __ ___  
 / _ \/ __| '_ \| / __/ __| |/ _ \ '_ ` _ \ 
| (_) \__ \ |_) | \__ \__ \ |  __/ | | | | |
 \___/|___/ .__/|_|___/___/_|\___|_| |_| |_|
          |_|  Log Analyzer & Threat Alert System
"""
    print(banner)


def format_alert_box(alert) -> str:
    """Formats an alert into a clean, human-readable terminal box."""
    lines = [
        "┌─────────────────────────────────────────────────────────────┐",
        f"│ [ALERT] BRUTE-FORCE THREAT DETECTED FOR IP: {alert.ip_address:<15} │",
        "├─────────────────────────────────────────────────────────────┤",
        f"│  Failed Attempts : {alert.failure_count:<39} │",
        f"│  Threshold Breached: >= {alert.threshold} failures in {alert.window_seconds}s window{' '*18} │",
        f"│  First Attempt   : {alert.first_seen.strftime('%Y-%m-%d %H:%M:%S'):<39} │",
        f"│  Last Attempt    : {alert.last_seen.strftime('%Y-%m-%d %H:%M:%S'):<39} │",
        f"│  Targeted Users  : {', '.join(alert.targeted_usernames):<39} │",
        "└─────────────────────────────────────────────────────────────┘",
    ]
    return "\n".join(lines)


def main() -> None:
    """Main CLI execution flow."""
    parser = argparse.ArgumentParser(
        description="Mini-SIEM Log Analyzer: Detects SSH brute-force attacks in Linux auth.log files.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )

    parser.add_argument(
        "-l", "--log-file",
        required=True,
        type=str,
        help="Path to the Linux authentication log file (e.g. /var/log/auth.log or test_auth.log)",
    )
    parser.add_argument(
        "-t", "--threshold",
        type=int,
        default=5,
        help="Number of failed password attempts within window to trigger an alert",
    )
    parser.add_argument(
        "-w", "--window-seconds",
        type=int,
        default=120,
        help="Sliding time window duration in seconds",
    )
    parser.add_argument(
        "-c", "--cooldown-seconds",
        type=int,
        default=60,
        help="Cooldown period between alerts for the same IP address in seconds",
    )
    parser.add_argument(
        "-o", "--output-json",
        type=str,
        default=None,
        help="Optional filepath to export report in JSON format",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable debug logging output",
    )

    args = parser.parse_args()
    setup_logging(args.verbose)
    print_banner()

    log_path = Path(args.log_file)
    print(f"[*] Target Log File    : {log_path.resolve()}")
    print(f"[*] Security Policy    : Flag IP if >= {args.threshold} failures within {args.window_seconds} seconds")
    print(f"[*] Cooldown Period    : {args.cooldown_seconds} seconds\n")

    try:
        analyzer = LogAnalyzer(
            threshold=args.threshold,
            window_seconds=args.window_seconds,
            cooldown_seconds=args.cooldown_seconds,
        )

        summary = analyzer.analyze_file(log_path)

        # Print detailed alerts
        if summary.alerts:
            print(f"  DETECTED {len(summary.alerts)} SECURITY INCIDENT(S):\n")
            for alert in summary.alerts:
                print(format_alert_box(alert))
                print()
        else:
            print(" [OK] No brute-force attack patterns detected matching policy parameters.\n")

        # Print Analysis Summary Table
        print("=" * 60)
        print("                  ANALYSIS SUMMARY REPORT                  ")
        print("=" * 60)
        print(f" Total Log Lines Processed   : {summary.total_lines}")
        print(f" Parsed SSH Failure Events   : {summary.parsed_failed_attempts}")
        print(f" Corrupted / Malformed Lines : {summary.corrupted_lines}")
        print(f" Unmatched / Ignored Lines   : {summary.ignored_lines}")
        print(f" Unique Attacker IPs Flagged : {summary.unique_attacker_ips}")
        print(f" Total Alerts Triggered      : {summary.alerts_triggered}")
        print("=" * 60)

        if args.output_json:
            analyzer.export_json_report(summary, args.output_json)
            print(f"\n[+] Security report exported to {Path(args.output_json).resolve()}")

    except FileNotFoundError as err:
        print(f"\n[ERROR] File Error: {err}", file=sys.stderr)
        sys.exit(1)
    except PermissionError as err:
        print(f"\n[ERROR] Permission Denied: Unable to read '{log_path}'. Run with proper privileges.", file=sys.stderr)
        sys.exit(1)
    except Exception as err:
        print(f"\n[ERROR] Execution failed: {err}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
