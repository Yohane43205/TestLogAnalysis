"""
Unit Tests for LogParser
"""

from datetime import datetime
import pytest
from log_analyzer.parser import LogParser, LogEntry


def test_parse_valid_failed_password_line():
    parser = LogParser(reference_year=2026)
    line = "Jan 15 10:20:30 my-server sshd[12345]: Failed password for root from 192.168.1.100 port 45678 ssh2"
    
    entry = parser.parse_line(line, line_number=1)
    
    assert entry is not None
    assert isinstance(entry, LogEntry)
    assert entry.ip_address == "192.168.1.100"
    assert entry.username == "root"
    assert entry.line_number == 1
    assert entry.timestamp == datetime(2026, 1, 15, 10, 20, 30)


def test_parse_invalid_user_failed_password():
    parser = LogParser(reference_year=2026)
    line = "Feb  5 14:05:12 server sshd[9999]: Failed password for invalid user admin from 10.0.0.5 port 54321 ssh2"
    
    entry = parser.parse_line(line, line_number=42)
    
    assert entry is not None
    assert entry.ip_address == "10.0.0.5"
    assert entry.username == "admin"
    assert entry.timestamp == datetime(2026, 2, 5, 14, 5, 12)


def test_parse_ipv6_address():
    parser = LogParser(reference_year=2026)
    line = "Mar 10 08:00:00 server sshd[1111]: Failed password for user1 from 2001:db8::1 port 12345 ssh2"
    
    entry = parser.parse_line(line)
    
    assert entry is not None
    assert entry.ip_address == "2001:db8::1"
    assert entry.username == "user1"


def test_parse_unmatched_lines_returns_none():
    parser = LogParser()
    
    # Accepted login line (not a failed password attempt)
    line_accepted = "Jan 15 10:20:30 server sshd[12345]: Accepted password for root from 192.168.1.100 port 45678 ssh2"
    assert parser.parse_line(line_accepted) is None
    
    # Unrelated log line
    line_cron = "Jan 15 10:20:30 server CRON[123]: (root) CMD (date)"
    assert parser.parse_line(line_cron) is None
    
    # Empty line
    assert parser.parse_line("   ") is None


def test_parse_corrupted_log_lines():
    parser = LogParser()
    
    # Corrupted line missing IP
    line_corrupted = "Jan 15 10:20:30 server sshd[123]: Failed password for root from"
    assert parser.parse_line(line_corrupted) is None

    # Corrupted line missing timestamp
    line_no_ts = "Failed password for root from 1.2.3.4 port 100 ssh2"
    assert parser.parse_line(line_no_ts) is None
