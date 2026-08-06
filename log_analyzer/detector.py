"""
Threat Detector Module

Implements the sliding time-window detection algorithm for identifying
brute-force authentication attacks based on windowed event correlation.
"""

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Set
import logging

from .parser import LogEntry

logger = logging.getLogger(__name__)


@dataclass
class Alert:
    """Represents a flagged security threat (brute-force attack detected)."""
    ip_address: str
    failure_count: int
    threshold: int
    window_seconds: int
    first_seen: datetime
    last_seen: datetime
    targeted_usernames: Set[str] = field(default_factory=set)

    def to_dict(self) -> dict:
        """Serializes alert details into a dictionary for JSON output."""
        return {
            "ip_address": self.ip_address,
            "failure_count": self.failure_count,
            "threshold": self.threshold,
            "window_seconds": self.window_seconds,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "duration_seconds": (self.last_seen - self.first_seen).total_seconds(),
            "targeted_usernames": sorted(list(self.targeted_usernames)),
        }


class BruteForceDetector:
    """
    Sliding Time-Window Threat Detector.
    
    Algorithm & Complexity:
    - Maintains a queue (collections.deque) of timestamps per IP address.
    - For each new log entry:
        1. Append entry to the IP's deque.
        2. Evict (popleft) all entries older than (current_timestamp - window_seconds).
        3. If deque length >= threshold, trigger a security alert.
        
    Time Complexity:
    - Amortized O(1) per log entry. Each log entry is pushed once and popped at most once.
    - O(N) total processing time for N log entries across the entire log file.
    
    Space Complexity:
    - O(U * K), where U is the number of unique active IP addresses within the window
      and K is the max entries held per window (K <= threshold).
    """

    def __init__(self, threshold: int = 5, window_seconds: int = 120, cooldown_seconds: int = 60):
        """
        Initialize detector parameters.
        
        Args:
            threshold: Number of failed attempts required to trigger an alert.
            window_seconds: Time window duration in seconds.
            cooldown_seconds: Minimum time interval between duplicate alerts for the same IP.
        """
        if threshold <= 0:
            raise ValueError("Threshold must be a positive integer.")
        if window_seconds <= 0:
            raise ValueError("Window seconds must be a positive integer.")

        self.threshold = threshold
        self.window_seconds = timedelta(seconds=window_seconds)
        self.cooldown_seconds = timedelta(seconds=cooldown_seconds)

        # State tracking: IP address -> deque of active LogEntry objects
        self._ip_windows: Dict[str, deque[LogEntry]] = {}
        # Cooldown tracking: IP address -> timestamp of last generated alert
        self._last_alert_time: Dict[str, datetime] = {}
        # Generated alerts list
        self.alerts: List[Alert] = []

    def process_entry(self, entry: LogEntry) -> Optional[Alert]:
        """
        Processes a single LogEntry through the sliding time-window algorithm.
        
        Args:
            entry: LogEntry object extracted by LogParser.
            
        Returns:
            Alert object if a brute-force attack threshold is crossed (and not in cooldown), else None.
        """
        ip = entry.ip_address
        current_time = entry.timestamp

        if ip not in self._ip_windows:
            self._ip_windows[ip] = deque()

        window = self._ip_windows[ip]
        window.append(entry)

        # Step 2: Evict expired events outside the sliding window
        cutoff_time = current_time - self.window_seconds
        while window and window[0].timestamp < cutoff_time:
            window.popleft()

        # Step 3: Check if threshold is breached
        if len(window) >= self.threshold:
            # Check cooldown to prevent alert flooding
            last_alert = self._last_alert_time.get(ip)
            if last_alert is None or (current_time - last_alert) >= self.cooldown_seconds:
                first_seen = window[0].timestamp
                targeted_users = {e.username for e in window}

                alert = Alert(
                    ip_address=ip,
                    failure_count=len(window),
                    threshold=self.threshold,
                    window_seconds=int(self.window_seconds.total_seconds()),
                    first_seen=first_seen,
                    last_seen=current_time,
                    targeted_usernames=targeted_users,
                )

                self._last_alert_time[ip] = current_time
                self.alerts.append(alert)
                logger.info(
                    "THREAT DETECTED: IP %s exceeded %d failures in %ds (%d events)",
                    ip, self.threshold, int(self.window_seconds.total_seconds()), len(window)
                )
                return alert

        return None

    def reset(self) -> None:
        """Resets detector state."""
        self._ip_windows.clear()
        self._last_alert_time.clear()
        self.alerts.clear()
