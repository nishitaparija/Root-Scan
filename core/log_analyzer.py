"""
Log Analyzer
Scans system logs for malware indicators using regex pattern matching.
Linux:   /var/log/syslog, auth.log, kern.log, secure, messages, audit/audit.log
Windows: System, Security, Application event logs (via wevtutil)
"""

import os
import re
import glob
import platform
import logging
import subprocess
from datetime import datetime

from detectors.signatures import LOG_MALWARE_PATTERNS, LOG_PATTERN_SEVERITY

logger = logging.getLogger(__name__)

MAX_LINES_PER_FILE = 50_000   # Cap to avoid memory issues on huge logs


class LogAnalyzer:

    def __init__(self):
        self.os = platform.system()
        self.findings = []

    def run(self) -> list[dict]:
        logger.info("[LOG] Starting log analysis...")

        if self.os == "Linux":
            self._scan_linux_logs()
        elif self.os == "Windows":
            self._scan_windows_event_logs()

        logger.info(f"[LOG] Complete. {len(self.findings)} finding(s).")
        return self.findings

    # ═══════════════════════════════ LINUX ════════════════════════════════════

    def _scan_linux_logs(self) -> None:
        log_paths = []

        # Static paths
        candidates = [
            "/var/log/syslog",
            "/var/log/auth.log",
            "/var/log/kern.log",
            "/var/log/messages",
            "/var/log/secure",
            "/var/log/audit/audit.log",
            "/var/log/daemon.log",
            "/var/log/user.log",
        ]
        for path in candidates:
            if os.path.isfile(path):
                log_paths.append(path)

        # Rotated logs (syslog.1, auth.log.1, etc.)
        for pattern in ["/var/log/syslog.*", "/var/log/auth.log.*"]:
            log_paths.extend(glob.glob(pattern))

        if not log_paths:
            self.findings.append({
                "category": "Log Analysis",
                "severity": "WARNING",
                "description": "No readable log files found.",
                "detail": "Run as root to access /var/log files.",
            })
            return

        for path in log_paths:
            self._scan_file(path)

    def _scan_file(self, path: str) -> None:
        try:
            with open(path, "r", errors="replace") as f:
                lines = []
                for i, line in enumerate(f):
                    if i >= MAX_LINES_PER_FILE:
                        break
                    lines.append((i + 1, line))

            hits_in_file = 0
            for lineno, line in lines:
                for pattern_name, pattern in LOG_MALWARE_PATTERNS.items():
                    if pattern.search(line):
                        severity = LOG_PATTERN_SEVERITY.get(pattern_name, "MEDIUM")
                        self.findings.append({
                            "category": "Log Analysis",
                            "severity": severity,
                            "description": f"{pattern_name}",
                            "detail": (
                                f"File: {path} | Line {lineno}: "
                                f"{line.strip()[:200]}"
                            ),
                        })
                        hits_in_file += 1

            if hits_in_file:
                logger.info(f"[LOG] {path}: {hits_in_file} hit(s)")
            else:
                logger.info(f"[LOG] {path}: clean")

        except PermissionError:
            logger.warning(f"[LOG] Permission denied: {path}")
        except Exception as e:
            logger.warning(f"[LOG] Error reading {path}: {e}")

    # ═══════════════════════════════ WINDOWS ══════════════════════════════════

    def _scan_windows_event_logs(self) -> None:
        """
        Export Windows event logs to temp text files using wevtutil,
        then scan them with the same pattern engine.
        """
        event_logs = ["System", "Security", "Application"]

        for log_name in event_logs:
            try:
                result = subprocess.run(
                    [
                        "wevtutil", "qe", log_name,
                        "/f:text", "/c:5000",   # Last 5000 events
                        "/rd:true",              # Most recent first
                    ],
                    capture_output=True, text=True, timeout=60
                )

                if result.returncode != 0:
                    logger.warning(f"[LOG] wevtutil failed for {log_name}: {result.stderr[:200]}")
                    continue

                lines = result.stdout.splitlines()
                hits = 0
                for lineno, line in enumerate(lines[:MAX_LINES_PER_FILE], 1):
                    for pattern_name, pattern in LOG_MALWARE_PATTERNS.items():
                        if pattern.search(line):
                            severity = LOG_PATTERN_SEVERITY.get(pattern_name, "MEDIUM")
                            self.findings.append({
                                "category": "Log Analysis",
                                "severity": severity,
                                "description": f"{pattern_name}",
                                "detail": (
                                    f"EventLog: {log_name} | Line {lineno}: "
                                    f"{line.strip()[:200]}"
                                ),
                            })
                            hits += 1

                logger.info(f"[LOG] Windows EventLog '{log_name}': {hits} hit(s)")

            except FileNotFoundError:
                logger.warning("[LOG] wevtutil not found — Windows only.")
            except subprocess.TimeoutExpired:
                logger.warning(f"[LOG] wevtutil timed out for {log_name}.")
            except Exception as e:
                logger.warning(f"[LOG] Windows log scan error ({log_name}): {e}")
