import os
import stat
from core.models import AuditRule, Severity, Status
from typing import List, Dict

class FilesystemAuditor:
    def __init__(self, mock_perms: Dict[str, int] = None):
        self.mock_perms = mock_perms or {}

    def _get_permissions(self, filepath: str) -> int:
        if filepath in self.mock_perms:
            return self.mock_perms[filepath]
        if os.path.exists(filepath):
            try:
                mode = os.stat(filepath).st_mode
                return stat.S_IMODE(mode)
            except Exception:
                return -1
        return -1

    def audit(self) -> List[AuditRule]:
        rules = []

        # 1. /etc/shadow permissions (must be 0640 or 0600)
        r1 = AuditRule(
            rule_id="CIS-6.1.2",
            title="Ensure permissions on /etc/shadow are configured (0600 or 0640)",
            category="Filesystem Integrity",
            severity=Severity.CRITICAL,
            cis_level=1,
            nist_control="AC-3, IA-5",
            iso27001_ref="A.9.4.3 (Password Management System)",
            description="The /etc/shadow file contains hashed user credentials and must be readable only by privileged services.",
            rationale="Unrestricted read access permits offline password cracking with Hashcat or John the Ripper.",
            remediation_cmd="chmod 640 /etc/shadow && chown root:shadow /etc/shadow"
        )
        perm1 = self._get_permissions("/etc/shadow")
        if perm1 == -1:
            r1.status = Status.WARNING
            r1.actual_value = "File not found or inaccessible"
            r1.expected_value = "0640 or 0600"
        else:
            oct_str = oct(perm1)
            r1.actual_value = f"Octal {oct_str}"
            r1.expected_value = "0640 or 0600"
            r1.status = Status.PASS if perm1 in [0o600, 0o640, 0o000] else Status.FAIL
        rules.append(r1)

        # 2. /etc/passwd permissions (must be 0644)
        r2 = AuditRule(
            rule_id="CIS-6.1.1",
            title="Ensure permissions on /etc/passwd are 0644 or more restrictive",
            category="Filesystem Integrity",
            severity=Severity.HIGH,
            cis_level=1,
            nist_control="AC-3, SI-7",
            iso27001_ref="A.12.1.2 (Change Management)",
            description="The /etc/passwd file contains system account definitions and must not be writable by non-root users.",
            rationale="Write access allows attackers to add rogue root accounts with UID 0 directly into the system.",
            remediation_cmd="chmod 644 /etc/passwd && chown root:root /etc/passwd"
        )
        perm2 = self._get_permissions("/etc/passwd")
        if perm2 == -1:
            r2.status = Status.WARNING
            r2.actual_value = "File not found or inaccessible"
            r2.expected_value = "0644"
        else:
            oct_str = oct(perm2)
            r2.actual_value = f"Octal {oct_str}"
            r2.expected_value = "0644"
            # Writable by group or other is FAIL
            r2.status = Status.FAIL if (perm2 & 0o022) != 0 else Status.PASS
        rules.append(r2)

        # 3. /etc/gshadow permissions (must be 0640 or 0600)
        r3 = AuditRule(
            rule_id="CIS-6.1.3",
            title="Ensure permissions on /etc/gshadow are 0640 or more restrictive",
            category="Filesystem Integrity",
            severity=Severity.HIGH,
            cis_level=1,
            nist_control="AC-3",
            iso27001_ref="A.9.2.6 (Privilege Management)",
            description="The /etc/gshadow file contains group passwords and administrative credentials.",
            rationale="World-readable gshadow files leak group authentication hashes.",
            remediation_cmd="chmod 640 /etc/gshadow && chown root:shadow /etc/gshadow"
        )
        perm3 = self._get_permissions("/etc/gshadow")
        if perm3 == -1:
            r3.status = Status.WARNING
            r3.actual_value = "File not found"
            r3.expected_value = "0640 or 0600"
        else:
            oct_str = oct(perm3)
            r3.actual_value = f"Octal {oct_str}"
            r3.expected_value = "0640"
            r3.status = Status.PASS if perm3 in [0o600, 0o640, 0o000] else Status.FAIL
        rules.append(r3)

        return rules
