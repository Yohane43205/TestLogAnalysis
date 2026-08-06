"""
Core Log Analyzer Orchestrator Module

Integrates LogParser and BruteForceDetector into an isolated high-level interface.
Handles file I/O, error handling, stats collection, and report generation.
"""

from dataclasses import dataclass, field
import json
import logging
from pathlib import Path
from typing import Dict, List, Optional, Union

from .detector import Alert, BruteForceDetector
from .parser import LogEntry, LogParser

logger = logging.getLogger(__name__)


@dataclass
class AnalysisSummary:
    """Summary statistics for a log analysis run."""
    total_lines: int = 0
    parsed_failed_attempts: int = 0
    corrupted_lines: int = 0
    ignored_lines: int = 0
    unique_attacker_ips: int = 0
    alerts_triggered: int = 0
    alerts: List[Alert] = field(default_factory=list)

    def to_dict(self) -> dict:
        """Serializes summary data to a JSON-compatible dictionary."""
        return {
            "statistics": {
                "total_lines_processed": self.total_lines,
                "parsed_failed_attempts": self.parsed_failed_attempts,
                "corrupted_lines": self.corrupted_lines,
                "ignored_lines": self.ignored_lines,
                "unique_attacker_ips": self.unique_attacker_ips,
                "alerts_triggered": self.alerts_triggered,
            },
            "alerts": [alert.to_dict() for alert in self.alerts],
        }


class LogAnalyzer:
    """
    Main Log Analyzer SIEM orchestrator.
    Decouples log ingestion and exception handling from parsing and detection algorithms.
    """

    def __init__(
        self,
        threshold: int = 5,
        window_seconds: int = 120,
        cooldown_seconds: int = 60,
        reference_year: Optional[int] = None,
    ):
        """
        Initialize LogAnalyzer.
        
        Args:
            threshold: Number of failed attempts required within window to flag an IP.
            window_seconds: Sliding time window size in seconds.
            cooldown_seconds: Cooldown between repeated alerts for the same IP.
            reference_year: Year to assign to syslog timestamps.
        """
        self.parser = LogParser(reference_year=reference_year)
        self.detector = BruteForceDetector(
            threshold=threshold,
            window_seconds=window_seconds,
            cooldown_seconds=cooldown_seconds,
        )

    def analyze_file(self, filepath: Union[str, Path]) -> AnalysisSummary:
        """
        Parses and analyzes a log file on disk. Handles file errors gracefully.
        
        Args:
            filepath: Path to the Linux auth log file.
            
        Returns:
            AnalysisSummary object containing stats and generated alerts.
            
        Raises:
            FileNotFoundError: If the specified log file does not exist.
            PermissionError: If read permissions are missing.
        """
        path = Path(filepath)
        if not path.is_file():
            raise FileNotFoundError(f"Log file not found: {path.resolve()}")

        summary = AnalysisSummary()
        self.detector.reset()

        logger.info("Starting log analysis on file: %s", path.resolve())

        try:
            with path.open("r", encoding="utf-8", errors="replace") as f:
                for line_number, line in enumerate(f, start=1):
                    summary.total_lines += 1
                    
                    try:
                        entry = self.parser.parse_line(line, line_number=line_number)
                        if entry is None:
                            # Line didn't match failed password format or was empty/corrupted
                            if line.strip() and "Failed password" in line:
                                summary.corrupted_lines += 1
                            else:
                                summary.ignored_lines += 1
                            continue

                        summary.parsed_failed_attempts += 1
                        alert = self.detector.process_entry(entry)
                        if alert:
                            # New alert triggered
                            pass

                    except Exception as err:
                        logger.error("Unexpected error processing line %d: %s", line_number, err)
                        summary.corrupted_lines += 1

        except PermissionError:
            logger.error("Permission denied when accessing log file: %s", path.resolve())
            raise
        except Exception as err:
            logger.error("Error reading log file %s: %s", path.resolve(), err)
            raise

        summary.alerts = list(self.detector.alerts)
        summary.alerts_triggered = len(summary.alerts)
        summary.unique_attacker_ips = len({alert.ip_address for alert in summary.alerts})

        logger.info(
            "Analysis complete. Processed %d lines, found %d failed attempts, triggered %d alerts.",
            summary.total_lines, summary.parsed_failed_attempts, summary.alerts_triggered
        )
        return summary

    def export_json_report(self, summary: AnalysisSummary, output_path: Union[str, Path]) -> None:
        """
        Exports the analysis summary and alerts to a formatted JSON file.
        
        Args:
            summary: AnalysisSummary object.
            output_path: Target path for the JSON report.
        """
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as f:
            json.dump(summary.to_dict(), f, indent=2)
        logger.info("JSON security report exported to: %s", path.resolve())
