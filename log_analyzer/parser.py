"""
Log Parser Module

Handles regex extraction and datetime normalization for Linux authentication logs.
Isolates parsing rules from downstream threat analysis logic.
"""

from dataclasses import dataclass
from datetime import datetime
import logging
import re
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class LogEntry:
    """Represents a structured failed authentication event extracted from a log line."""
    timestamp: datetime
    ip_address: str
    username: str
    line_number: int
    raw_line: str


class LogParser:
    """
    Parses Linux 'auth.log' files to extract SSH failed password events.
    Uses regex pattern matching and normalizes timestamps into datetime objects.
    """

    # Regex matching standard Linux auth.log failed password attempts for valid or invalid users
    # Example: "Jan 15 10:20:30 server sshd[12345]: Failed password for invalid user admin from 192.168.1.100 port 45678 ssh2"
    # Example: "Jan 15 10:20:30 server sshd[12345]: Failed password for root from 2001:db8::1 port 45678 ssh2"
    FAILED_PASSWORD_PATTERN = re.compile(
        r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"  # Jan 15 10:20:30 or Jan  5 10:20:30
        r"\S+\s+"                                                       # Hostname
        r"sshd\[\d+\]:\s+"                                              # Daemon and PID
        r"Failed password for (?:invalid user )?(?P<user>\S+)\s+"      # User info
        r"from (?P<ip>[a-fA-F0-9:.]+)\s+"                              # Source IPv4/IPv6
        r"port \d+\s+ssh2"                                              # Port and protocol
    )

    def __init__(self, reference_year: Optional[int] = None):
        """
        Initialize LogParser.
        
        Args:
            reference_year: Optional year to assign to syslog timestamps (defaults to current year).
        """
        self.reference_year = reference_year or datetime.now().year

    def parse_timestamp(self, timestamp_str: str) -> datetime:
        """
        Converts a syslog timestamp string (e.g. 'Jan 15 10:20:30' or 'Jan  5 10:20:30')
        into a timezone-naive datetime object with an inferred year.
        
        Args:
            timestamp_str: Syslog format timestamp string.
            
        Returns:
            datetime object.
            
        Raises:
            ValueError: If timestamp string cannot be parsed.
        """
        # Collapse multiple spaces (e.g. 'Jan  5' -> 'Jan 5')
        normalized_str = " ".join(timestamp_str.split())
        full_str = f"{self.reference_year} {normalized_str}"
        return datetime.strptime(full_str, "%Y %b %d %H:%M:%S")

    def parse_line(self, line: str, line_number: int = 0) -> Optional[LogEntry]:
        """
        Parses a single log line. Returns a LogEntry if it matches a failed password event,
        or None if the line does not match or is corrupted/malformed.
        
        Args:
            line: Raw log line string.
            line_number: Line number in the source file (for reporting/debugging).
            
        Returns:
            LogEntry dataclass instance if line is a valid failed password event, else None.
        """
        line_clean = line.strip()
        if not line_clean:
            return None

        match = self.FAILED_PASSWORD_PATTERN.search(line_clean)
        if not match:
            return None

        try:
            timestamp_raw = match.group("timestamp")
            dt = self.parse_timestamp(timestamp_raw)
            username = match.group("user")
            ip_address = match.group("ip")

            return LogEntry(
                timestamp=dt,
                ip_address=ip_address,
                username=username,
                line_number=line_number,
                raw_line=line_clean,
            )
        except Exception as err:
            logger.warning(
                "Error parsing matched log line #%d: %s. Line content: '%s'",
                line_number, err, line_clean
            )
            return None
