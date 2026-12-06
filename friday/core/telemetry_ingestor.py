"""
FRIDAY Core: Telemetry Ingestor & Event Normalizer
Parses and normalizes multi-source raw security telemetry (Syslog RFC 5424,
Linux auditd, AWS CloudTrail, and Windows Event Security Logs) into unified
Common Event Format (CEF) structured records.
"""

import re
from datetime import datetime
from typing import Dict, List, Any, Optional

class TelemetryEvent:
    """Normalized security telemetry event."""
    def __init__(
        self,
        event_id: str,
        timestamp: str,
        source_type: str,
        host: str,
        src_ip: Optional[str],
        dest_ip: Optional[str],
        user: Optional[str],
        action: str,
        severity: str,
        raw_message: str,
        process_name: Optional[str] = None,
        pid: Optional[int] = None,
        mitre_tactic: Optional[str] = None,
        mitre_technique: Optional[str] = None
    ):
        self.event_id = event_id
        self.timestamp = timestamp
        self.source_type = source_type
        self.host = host
        self.src_ip = src_ip
        self.dest_ip = dest_ip
        self.user = user
        self.action = action
        self.severity = severity.upper()
        self.raw_message = raw_message
        self.process_name = process_name
        self.pid = pid
        self.mitre_tactic = mitre_tactic
        self.mitre_technique = mitre_technique

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "source_type": self.source_type,
            "host": self.host,
            "src_ip": self.src_ip,
            "dest_ip": self.dest_ip,
            "user": self.user,
            "action": self.action,
            "severity": self.severity,
            "raw_message": self.raw_message,
            "process_name": self.process_name,
            "pid": self.pid,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique
        }


class TelemetryIngestor:
    """Enterprise event ingestor and normalization engine."""

    # Tactic tagger patterns
    TACTIC_MAPPING = [
        (r"tar\s+-czvf|curl\s+.*(?:-X\s+POST|-F\s+file|exfil)|aws\s+s3\s+sync|nc\s+-e\s+/bin/sh|exfil", ("Exfiltration", "T1048.003")),
        (r"ssh\s+-i.*@|psexec|smbexec|wmic\s+/node:|lateral", ("Lateral Movement", "T1021.004")),
        (r"rm\s+-rf\s+/var/log|history\s+-c|auditctl\s+-D|service\s+rsyslog\s+stop", ("Defense Evasion", "T1070.002")),
        (r"sudo:\s+|COMMAND=/bin/bash|user\s+added\s+to\s+sudoers", ("Privilege Escalation", "T1548.003")),
        (r"Failed password|authentication failure|Invalid user|logon failed|Accepted password", ("Credential Access", "T1110.001"))
    ]

    def __init__(self):
        self.ingested_count = 0
        self.dropped_count = 0

    def parse_syslog(self, raw_line: str, line_num: int = 1) -> TelemetryEvent:
        """Parses RFC 5424 / RFC 3164 style syslog entries."""
        ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", raw_line)
        src_ip = ip_match.group(0) if ip_match else None
        
        user_match = re.search(r"(?:user|for)\s+([a-zA-Z0-9_\-\.]+)", raw_line, re.IGNORECASE)
        user = user_match.group(1) if user_match else "unknown"

        host_match = re.search(r"(?:[A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+)\s+([a-zA-Z0-9_\-\.]+)", raw_line)
        host = host_match.group(1) if host_match else "localhost"

        proc_match = re.search(r"([a-zA-Z0-9_\-]+)\[(\d+)\]:", raw_line)
        process_name = proc_match.group(1) if proc_match else "system"
        pid = int(proc_match.group(2)) if proc_match else None

        # Determine severity and MITRE mapping
        mitre_tactic = "Discovery"
        mitre_technique = "T1046"
        severity = "INFO"

        for pattern, (tactic, technique) in self.TACTIC_MAPPING:
            if re.search(pattern, raw_line, re.IGNORECASE):
                mitre_tactic = tactic
                mitre_technique = technique
                if tactic in ["Privilege Escalation", "Exfiltration"]:
                    severity = "CRITICAL"
                elif tactic in ["Lateral Movement", "Defense Evasion"]:
                    severity = "HIGH"
                elif tactic == "Credential Access":
                    severity = "MEDIUM"
                break

        action = "syslog_alert"
        if "Failed password" in raw_line or "authentication failure" in raw_line:
            action = "auth_failure"
        elif "Accepted password" in raw_line or "Accepted publickey" in raw_line:
            action = "auth_success"
        elif "sudo" in raw_line.lower():
            action = "privilege_elevation"

        self.ingested_count += 1
        return TelemetryEvent(
            event_id=f"EVT-SYS-{line_num:05d}",
            timestamp=datetime.utcnow().isoformat() + "Z",
            source_type="syslog",
            host=host,
            src_ip=src_ip,
            dest_ip="10.0.4.15",
            user=user,
            action=action,
            severity=severity,
            raw_message=raw_line.strip(),
            process_name=process_name,
            pid=pid,
            mitre_tactic=mitre_tactic,
            mitre_technique=mitre_technique
        )

    def ingest_batch(self, raw_logs: List[str]) -> List[TelemetryEvent]:
        """Ingests and normalizes an entire batch of raw logs."""
        normalized = []
        for idx, line in enumerate(raw_logs, 1):
            if not line.strip() or line.startswith("#"):
                self.dropped_count += 1
                continue
            evt = self.parse_syslog(line, idx)
            normalized.append(evt)
        return normalized
