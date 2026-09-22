from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, List

class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    SKIPPED = "SKIPPED"

@dataclass
class AuditRule:
    rule_id: str                      # e.g., "CIS-1.1.1"
    title: str                        # e.g., "Disable SSH Root Login"
    category: str                     # e.g., "SSH Hardening"
    severity: Severity                # e.g., Severity.CRITICAL
    cis_level: int                    # 1 or 2
    nist_control: str                 # e.g., "AC-3, AC-6"
    iso27001_ref: str                 # e.g., "A.9.2.6"
    description: str
    rationale: str
    remediation_cmd: str
    status: Status = Status.SKIPPED
    actual_value: Optional[str] = None
    expected_value: Optional[str] = None
    remediated: bool = False
