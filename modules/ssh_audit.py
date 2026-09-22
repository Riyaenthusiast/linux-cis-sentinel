import os
import re
from core.models import AuditRule, Severity, Status
from typing import List

class SSHAuditor:
    def __init__(self, config_path: str = "/etc/ssh/sshd_config", mock_content: str = None):
        self.config_path = config_path
        self.mock_content = mock_content

    def _read_config(self) -> str:
        if self.mock_content is not None:
            return self.mock_content
        if os.path.exists(self.config_path):
            try:
                with open(self.config_path, "r", encoding="utf-8", errors="ignore") as f:
                    return f.read()
            except Exception:
                return ""
        return ""

    def audit(self) -> List[AuditRule]:
        content = self._read_config()
        rules = []

        # Rule 1: Disable SSH Root Login
        r1 = AuditRule(
            rule_id="CIS-5.2.1",
            title="Ensure SSH Root Login is Disabled",
            category="SSH Hardening",
            severity=Severity.CRITICAL,
            cis_level=1,
            nist_control="AC-3, AC-6",
            iso27001_ref="A.9.2.6 (Privileged Access Rights)",
            description="Disallowing root login over SSH prevents automated brute-force attacks against the highest-privileged account.",
            rationale="Direct root login bypasses user attribution and audit trails in system logs.",
            remediation_cmd="Set 'PermitRootLogin no' in /etc/ssh/sshd_config and restart sshd service."
        )
        if not content:
            r1.status = Status.WARNING
            r1.actual_value = "Config file missing or unreadable"
            r1.expected_value = "PermitRootLogin no"
        else:
            match = re.search(r"^\s*PermitRootLogin\s+(\S+)", content, re.MULTILINE | re.IGNORECASE)
            val = match.group(1).lower() if match else "prohibit-password"
            r1.actual_value = f"PermitRootLogin {val}"
            r1.expected_value = "PermitRootLogin no"
            r1.status = Status.PASS if val == "no" else Status.FAIL
        rules.append(r1)

        # Rule 2: Enforce SSH Key Authentication / Disable Password Auth
        r2 = AuditRule(
            rule_id="CIS-5.2.2",
            title="Ensure SSH Password Authentication is Disabled",
            category="SSH Hardening",
            severity=Severity.HIGH,
            cis_level=1,
            nist_control="IA-2, IA-5",
            iso27001_ref="A.9.4.2 (Secure Log-on Procedures)",
            description="Enforcing public key authentication mitigates dictionary attacks and password stuffing threats.",
            rationale="Password-based authentication is susceptible to credential stuffing and brute-force attacks.",
            remediation_cmd="Set 'PasswordAuthentication no' in /etc/ssh/sshd_config and restart sshd."
        )
        if not content:
            r2.status = Status.WARNING
            r2.actual_value = "Config missing"
            r2.expected_value = "PasswordAuthentication no"
        else:
            match = re.search(r"^\s*PasswordAuthentication\s+(\S+)", content, re.MULTILINE | re.IGNORECASE)
            val = match.group(1).lower() if match else "yes"
            r2.actual_value = f"PasswordAuthentication {val}"
            r2.expected_value = "PasswordAuthentication no"
            r2.status = Status.PASS if val == "no" else Status.FAIL
        rules.append(r2)

        # Rule 3: Disable SSH X11 Forwarding
        r3 = AuditRule(
            rule_id="CIS-5.2.3",
            title="Ensure SSH X11 Forwarding is Disabled",
            category="SSH Hardening",
            severity=Severity.MEDIUM,
            cis_level=1,
            nist_control="SC-7",
            iso27001_ref="A.13.1.2 (Securing Network Services)",
            description="Disabling X11 forwarding prevents graphical channel exploitation and privilege escalation.",
            rationale="X11 forwarding creates client-side attack surface on remote sessions.",
            remediation_cmd="Set 'X11Forwarding no' in /etc/ssh/sshd_config."
        )
        if not content:
            r3.status = Status.WARNING
            r3.actual_value = "Config missing"
            r3.expected_value = "X11Forwarding no"
        else:
            match = re.search(r"^\s*X11Forwarding\s+(\S+)", content, re.MULTILINE | re.IGNORECASE)
            val = match.group(1).lower() if match else "yes"
            r3.actual_value = f"X11Forwarding {val}"
            r3.expected_value = "X11Forwarding no"
            r3.status = Status.PASS if val == "no" else Status.FAIL
        rules.append(r3)

        # Rule 4: SSH MaxAuthTries limit
        r4 = AuditRule(
            rule_id="CIS-5.2.4",
            title="Ensure SSH MaxAuthTries is Set to 4 or Less",
            category="SSH Hardening",
            severity=Severity.MEDIUM,
            cis_level=1,
            nist_control="AC-7",
            iso27001_ref="A.9.4.2 (Secure Log-on Procedures)",
            description="Limits authentication attempts per connection to thwart online brute-force tools.",
            rationale="Restricting auth attempts reduces attacker efficacy during credential attacks.",
            remediation_cmd="Set 'MaxAuthTries 4' in /etc/ssh/sshd_config."
        )
        if not content:
            r4.status = Status.WARNING
            r4.actual_value = "Config missing"
            r4.expected_value = "MaxAuthTries <= 4"
        else:
            match = re.search(r"^\s*MaxAuthTries\s+(\d+)", content, re.MULTILINE | re.IGNORECASE)
            tries = int(match.group(1)) if match else 6
            r4.actual_value = f"MaxAuthTries {tries}"
            r4.expected_value = "MaxAuthTries 4"
            r4.status = Status.PASS if tries <= 4 else Status.FAIL
        rules.append(r4)

        return rules
