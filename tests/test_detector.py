"""
Unit Tests for BruteForceDetector (Sliding Time-Window Algorithm)
"""

from datetime import datetime, timedelta
import pytest
from log_analyzer.detector import BruteForceDetector, Alert
from log_analyzer.parser import LogEntry


def create_log_entry(ip: str, username: str, dt: datetime) -> LogEntry:
    return LogEntry(
        timestamp=dt,
        ip_address=ip,
        username=username,
        line_number=1,
        raw_line="mock raw line",
    )


def test_detector_triggers_alert_when_threshold_exceeded_in_window():
    # Policy: 5 failures within 120 seconds
    detector = BruteForceDetector(threshold=5, window_seconds=120, cooldown_seconds=0)
    base_time = datetime(2026, 1, 15, 12, 0, 0)
    ip = "192.168.1.100"

    alerts = []
    # Send 4 attempts (10s apart) -> No alert
    for i in range(4):
        entry = create_log_entry(ip, "admin", base_time + timedelta(seconds=i * 10))
        alert = detector.process_entry(entry)
        assert alert is None

    # 5th attempt at 40s -> ALERT!
    entry_5 = create_log_entry(ip, "admin", base_time + timedelta(seconds=40))
    alert_5 = detector.process_entry(entry_5)

    assert alert_5 is not None
    assert isinstance(alert_5, Alert)
    assert alert_5.ip_address == ip
    assert alert_5.failure_count == 5
    assert alert_5.threshold == 5
    assert alert_5.window_seconds == 120
    assert len(detector.alerts) == 1


def test_detector_does_not_trigger_when_failures_spread_outside_window():
    # Policy: 5 failures within 120 seconds
    detector = BruteForceDetector(threshold=5, window_seconds=120, cooldown_seconds=0)
    base_time = datetime(2026, 1, 15, 12, 0, 0)
    ip = "10.0.0.50"

    # Send 5 attempts spaced 40 seconds apart (total span: 160 seconds > 120s window)
    # At t=160s, the first entry at t=0s is evicted, leaving only 4 entries in the sliding window!
    for i in range(5):
        entry = create_log_entry(ip, "user", base_time + timedelta(seconds=i * 40))
        alert = detector.process_entry(entry)
        assert alert is None

    assert len(detector.alerts) == 0


def test_detector_cooldown_prevents_alert_flooding():
    # Threshold 3 failures in 60s, Cooldown 60s
    detector = BruteForceDetector(threshold=3, window_seconds=60, cooldown_seconds=60)
    base_time = datetime(2026, 1, 15, 12, 0, 0)
    ip = "172.16.0.99"

    # 3 attempts -> 1st Alert
    detector.process_entry(create_log_entry(ip, "user", base_time))
    detector.process_entry(create_log_entry(ip, "user", base_time + timedelta(seconds=2)))
    alert_1 = detector.process_entry(create_log_entry(ip, "user", base_time + timedelta(seconds=4)))
    assert alert_1 is not None

    # 4th attempt at t=6s (within cooldown period) -> Should NOT return new alert
    alert_2 = detector.process_entry(create_log_entry(ip, "user", base_time + timedelta(seconds=6)))
    assert alert_2 is None

    # Total alerts recorded should be 1
    assert len(detector.alerts) == 1


def test_detector_invalid_parameters():
    with pytest.raises(ValueError):
        BruteForceDetector(threshold=0)

    with pytest.raises(ValueError):
        BruteForceDetector(window_seconds=-10)
