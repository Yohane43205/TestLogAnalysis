"""
Log Analyzer & Threat Alert System (Mini-SIEM)
A Python library for parsing Linux auth logs and detecting brute-force login attempts.
"""

from .parser import LogEntry, LogParser
from .detector import Alert, BruteForceDetector
from .analyzer import LogAnalyzer

__all__ = [
    "LogEntry",
    "LogParser",
    "Alert",
    "BruteForceDetector",
    "LogAnalyzer",
]
