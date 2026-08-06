"""
Integration Tests for LogAnalyzer
"""

import json
from pathlib import Path
import pytest

from log_analyzer.analyzer import LogAnalyzer, AnalysisSummary
from generate_logs import generate_mock_log


def test_analyzer_end_to_end_with_mock_log(tmp_path: Path):
    log_file = tmp_path / "test_auth.log"
    json_report = tmp_path / "report.json"

    # Generate mock log data containing attack scenarios
    generate_mock_log(str(log_file))

    # Run analysis: 5 failures within 120s
    analyzer = LogAnalyzer(threshold=5, window_seconds=120, cooldown_seconds=60, reference_year=2026)
    summary = analyzer.analyze_file(log_file)

    assert isinstance(summary, AnalysisSummary)
    assert summary.total_lines > 0
    assert summary.parsed_failed_attempts > 0
    assert summary.corrupted_lines >= 2  # Our mock log generator includes 2 corrupted lines
    assert summary.alerts_triggered >= 2  # Fast IPv4 and Fast IPv6 brute force

    # Flagged IPs must include 192.168.1.100 and 2001:db8::8a2e
    flagged_ips = {alert.ip_address for alert in summary.alerts}
    assert "192.168.1.100" in flagged_ips
    assert "2001:db8::8a2e" in flagged_ips
    assert "10.0.0.55" not in flagged_ips  # Slow spray should not be flagged!

    # Test export JSON
    analyzer.export_json_report(summary, json_report)
    assert json_report.exists()

    with json_report.open("r", encoding="utf-8") as f:
        data = json.load(f)
        assert "statistics" in data
        assert "alerts" in data
        assert len(data["alerts"]) == summary.alerts_triggered


def test_analyzer_file_not_found():
    analyzer = LogAnalyzer()
    with pytest.raises(FileNotFoundError):
        analyzer.analyze_file("non_existent_file_xyz.log")
