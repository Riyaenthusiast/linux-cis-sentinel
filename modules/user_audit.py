import os
from core.models import AuditRule, Severity, Status
from typing import List

class UserAuditor:
    def __init__(self, passwd_path: str = "/etc/passwd", shadow_path: str = "/etc/shadow", mock_passwd: str = None, mock_shadow: str = None):
        self.passwd_path = passwd_path
        self.shadow_path = shadow_path
        self.mock_passwd = mock_passwd
        self.mock_shadow = mock_shadow

    def _read_file(self, path: str, mock: str = None) -> str:
        if mock is not None:
            return mock
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    return f.read()
            except Exception:
                return ""
        return ""

    def audit(self) -> List[AuditRule]:
        rules = []

        # 1. Ensure root is the only UID 0 account
        r1 = AuditRule(
            rule_id="CIS-5.4.1",
            title="Ensure root is the Only UID 0 Account",
            category="User & Account Security",
            severity=Severity.CRITICAL,
            cis_level=1,
            nist_control="AC-2, AC-6",
            iso27001_ref="A.9.2.1 (User Registration)",
            description="Any account with UID 0 possesses superuser administrative privileges on Linux.",
            rationale="Adversaries and backdoors often create secondary accounts with UID 0 to maintain persistent root access.",
            remediation_cmd="Remove or reassign UID on any non-root account found with UID 0 in /etc/passwd."
        )
        passwd_content = self._read_file(self.passwd_path, self.mock_passwd)
        if not passwd_content:
            r1.status = Status.WARNING
            r1.actual_value = "File inaccessible"
            r1.expected_value = "Only root has UID 0"
        else:
            uid0_users = []
            for line in passwd_content.strip().split("\n"):
                parts = line.split(":")
                if len(parts) >= 3:
                    username, _, uid = parts[0], parts[1], parts[2]
                    if uid == "0":
                        uid0_users.append(username)
            
            if uid0_users == ["root"]:
                r1.actual_value = "Only 'root' has UID 0"
                r1.expected_value = "Only root has UID 0"
                r1.status = Status.PASS
            else:
                r1.actual_value = f"Accounts with UID 0: {', '.join(uid0_users)}"
                r1.expected_value = "Only root has UID 0"
                r1.status = Status.FAIL
        rules.append(r1)

        # 2. Ensure no users have empty password fields
        r2 = AuditRule(
            rule_id="CIS-5.4.2",
            title="Ensure No Accounts Have Empty Password Hashes",
            category="User & Account Security",
            severity=Severity.CRITICAL,
            cis_level=1,
            nist_control="IA-2, IA-5",
            iso27001_ref="A.9.4.3 (Password Management)",
            description="Accounts without passwords allow anyone to log in unauthenticated.",
            rationale="Empty password fields create immediate unauthorized access vulnerabilities.",
            remediation_cmd="Lock account with 'passwd -l <username>' or assign a strong password."
        )
        shadow_content = self._read_file(self.shadow_path, self.mock_shadow)
        if not shadow_content:
            r2.status = Status.WARNING
            r2.actual_value = "Shadow file inaccessible"
            r2.expected_value = "Zero empty password hashes"
        else:
            empty_pass_users = []
            for line in shadow_content.strip().split("\n"):
                parts = line.split(":")
                if len(parts) >= 2:
                    username, pwd_hash = parts[0], parts[1]
                    if pwd_hash.strip() == "" or pwd_hash == "::":
                        empty_pass_users.append(username)
            
            if len(empty_pass_users) == 0:
                r2.actual_value = "0 accounts with empty passwords"
                r2.expected_value = "0 accounts with empty passwords"
                r2.status = Status.PASS
            else:
                r2.actual_value = f"Accounts with empty passwords: {', '.join(empty_pass_users)}"
                r2.expected_value = "0 accounts with empty passwords"
                r2.status = Status.FAIL
        rules.append(r2)

        return rules
