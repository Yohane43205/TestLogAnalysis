# Log Analyzer & Threat Alert System (Mini-SIEM)

[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-passing-brightgreen.svg)](tests/)

A high-performance, object-oriented Python SIEM tool that parses Linux authentication logs (`auth.log`) in batch or stream mode to detect SSH brute-force attacks in real time using a **sliding time-window event correlation algorithm**.

Designed with production-grade software engineering patterns, robust exception handling, and standard library components, this project serves as a clear demonstration of intermediate-to-advanced Python proficiency and core cybersecurity concepts.

---

## Key Features

- **Object-Oriented Design**: Cleanly separates log parsing (`LogParser`), threat detection (`BruteForceDetector`), and orchestration (`LogAnalyzer`).
- **Regex Log Parsing**: Extracts timestamp, source IP (IPv4 and IPv6), targeted username, and line numbers from standard Linux `auth.log` failed password events.
- **Sliding Time-Window Detection**: Flags IP addresses *only* when they exceed $X$ failed attempts within a specific $W$-second sliding time window, avoiding false positives from total lifetime counters.
- **Alert Cooldown & Deduplication**: Prevents alert flooding during high-volume DDoS/brute-force attacks.
- **Production Error Handling**: Resilient to corrupted log lines, missing files, permission errors, and unparseable timestamps.
- **Mock Log Generator**: Included utility (`generate_logs.py`) to easily test attack vectors (fast brute force, slow password spraying, IPv6 attacks, and malformed logs).
- **JSON Security Reporting**: Export security incident reports and metrics directly to JSON for SIEM integration.

---

## Repository Structure

```text
TestLogAnalysis/
├── log_analyzer/              # Core SIEM package
│   ├── __init__.py
│   ├── parser.py              # LogParser & LogEntry dataclass (regex extraction)
│   ├── detector.py            # BruteForceDetector & Alert (sliding window logic)
│   └── analyzer.py            # LogAnalyzer & AnalysisSummary (orchestration & export)
├── tests/                     # Test suite
│   ├── test_parser.py         # Parser unit tests
│   ├── test_detector.py       # Sliding window algorithm unit tests
│   └── test_analyzer.py       # End-to-end integration tests
├── main.py                    # CLI application entry point
├── generate_logs.py           # Mock Linux auth.log synthetic data generator
├── requirements.txt           # Testing dependencies (pytest)
└── README.md                  # Documentation and technical analysis
```

---

## Technical Interview Guide: Big-O Algorithm Analysis

During technical interviews, recruiters and engineering managers often ask candidates to explain the performance tradeoffs of their threat detection algorithms. Here is the detailed algorithmic analysis for this codebase:

### 1. Naive vs. Sliding Window Approach

| Approach | Algorithm Mechanism | Time Complexity (per log) | Total Time ($N$ logs) | Space Complexity |
| :--- | :--- | :--- | :--- | :--- |
| **Naive Approach** | Iterate back through all historical logs for an IP on every new event to check timestamps within window. | $O(K)$ where $K$ is total events for that IP | $O(N \cdot K)$ (Worst-case Quadratic $O(N^2)$) | $O(N)$ stores all historical logs |
| **Sliding Window (Implemented)** | Maintain a FIFO Queue (`collections.deque`) per IP. Push new timestamp; pop expired timestamps from the left (`popleft()`). | **$O(1)$ Amortized** | **$O(N)$ Linear Time** | **$O(U \cdot K_{max})$ Bounded Memory** |

### 2. Time Complexity Breakdown: $O(N)$ Total

- **Regex Parsing**: Matching a fixed-length string against compiled regex patterns is $O(L)$ where $L$ is line length. Since max line length in syslog is bounded (typically $< 500$ chars), line parsing is $O(1)$.
- **Hash Table Lookup**: Retrieving the IP queue from Python `dict` operates in average $O(1)$ time.
- **Deque Enqueue & Eviction**:
  - `deque.append()` operates in $O(1)$ time.
  - `deque.popleft()` operates in $O(1)$ time.
  - **Amortized Analysis**: Each log entry is pushed onto the queue **exactly once** and popped from the queue **at most once** over the lifetime of the program. Therefore, for $N$ total log entries, the total queue operations are bounded by $2N$.
- **Overall Time Complexity**: $\mathcal{O}(N)$ linear time where $N$ is the number of lines in the log file.

### 3. Space Complexity Breakdown: $O(U \cdot K_{max})$

- $U$ = Number of unique active IP addresses currently attempting logins.
- $K_{max}$ = Maximum number of unexpired failed attempts stored within the sliding window $W$ (bounded by threshold $T$).
- Expired entries are automatically evicted from memory, preventing memory leaks during long-running continuous monitoring operations.

---

## Quick Start Guide

### Prerequisites
- Python 3.8 or higher. No external libraries required for core functionality (uses standard library).

### Installation
Clone the repository and install testing dependencies:

```bash
git clone https://github.com/your-username/LogAnalyzer.git
cd LogAnalyzer
pip install -r requirements.txt
```

---

## Usage

### 1. Generate Synthetic Test Logs
Create a test authentication log containing realistic attack vectors (fast brute force, slow spray, IPv6 attacks, and malformed lines):

```bash
python3 generate_logs.py --output test_auth.log
```

### 2. Run the Threat Detector CLI
Analyze `test_auth.log` with a policy flagging IPs with **>= 5 failed attempts within 120 seconds**:

```bash
python3 main.py --log-file test_auth.log --threshold 5 --window-seconds 120 --output-json report.json
```

#### CLI Options
```text
  -l, --log-file PATH        Path to Linux auth.log file [Required]
  -t, --threshold INT        Failed attempt count threshold (default: 5)
  -w, --window-seconds INT   Sliding time window in seconds (default: 120)
  -c, --cooldown-seconds INT Cooldown period between duplicate alerts (default: 60)
  -o, --output-json PATH     Export security summary report to JSON
  -v, --verbose              Enable debug logging output
```

### 3. Run Automated Unit & Integration Tests
Run `pytest` to execute all unit tests covering parsing edge cases, sliding window boundary conditions, and end-to-end analysis:

```bash
pytest -v
```

---

## Sample Output

### Terminal CLI Output

```text
  ___  ___ _ __ (_)___ ___(_) ___ _ __ ___  
 / _ \/ __| '_ \| / __/ __| |/ _ \ '_ ` _ \ 
| (_) \__ \ |_) | \__ \__ \ |  __/ | | | | |
 \___/|___/ .__/|_|___/___/_|\___|_| |_| |_|
          |_|  Log Analyzer & Threat Alert System

[*] Target Log File    : /path/to/test_auth.log
[*] Security Policy    : Flag IP if >= 5 failures within 120 seconds
[*] Cooldown Period    : 60 seconds

  DETECTED 2 SECURITY INCIDENT(S):

┌─────────────────────────────────────────────────────────────┐
│ [ALERT] BRUTE-FORCE THREAT DETECTED FOR IP: 192.168.1.100   │
├─────────────────────────────────────────────────────────────┤
│  Failed Attempts : 5                                       │
│  Threshold Breached: >= 5 failures in 120s window          │
│  First Attempt   : 2026-08-06 15:40:00                     │
│  Last Attempt    : 2026-08-06 15:40:12                     │
│  Targeted Users  : admin, postgres, root, user             │
└─────────────────────────────────────────────────────────────┘

============================================================
                  ANALYSIS SUMMARY REPORT                  
============================================================
 Total Log Lines Processed   : 35
 Parsed SSH Failure Events   : 22
 Corrupted / Malformed Lines : 2
 Unmatched / Ignored Lines   : 11
 Unique Attacker IPs Flagged : 2
 Total Alerts Triggered      : 2
============================================================

[+] Security report exported to /path/to/report.json
```

---

## License

This project is open-source under the [MIT License](LICENSE).
