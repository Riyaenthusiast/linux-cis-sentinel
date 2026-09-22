import os
import shutil
import time
import subprocess
from typing import List, Tuple
from core.models import AuditRule, Status

class RemediationEngine:
    def __init__(self, backup_dir: str = "/var/backups/cis_hardening"):
        self.timestamp = time.strftime("%Y%m%d_%H%M%S")
        self.backup_path = f"{backup_dir}_{self.timestamp}"

    def create_backup(self, files_to_backup: List[str]) -> str:
        """Creates a timestamped backup of system configuration files."""
        os.makedirs(self.backup_path, exist_ok=True)
        backed_up = []
        for file in files_to_backup:
            if os.path.exists(file):
                dest = os.path.join(self.backup_path, os.path.basename(file))
                try:
                    shutil.copy2(file, dest)
                    backed_up.append(file)
                except Exception as e:
                    print(f"[-] Backup warning for {file}: {e}")
        return self.backup_path

    def apply_remediation(self, rules: List[AuditRule], dry_run: bool = False) -> List[AuditRule]:
        """Safely remediates failed configuration rules."""
        files_to_backup = [
            "/etc/ssh/sshd_config",
            "/etc/passwd",
            "/etc/shadow",
            "/etc/gshadow",
            "/etc/sysctl.d/99-cis.conf"
        ]
        
        if not dry_run:
            backup_loc = self.create_backup(files_to_backup)
            print(f"[+] Security backup created at: {backup_loc}")

        for rule in rules:
            if rule.status == Status.FAIL:
                print(f"[*] Applying Remediation for [{rule.rule_id}] {rule.title}...")
                
                if dry_run:
                    print(f"    [DRY-RUN] Would execute: {rule.remediation_cmd}")
                    rule.remediated = True
                    continue

                try:
                    # Specific safe automated Python/OS remediation routines
                    if rule.rule_id == "CIS-6.1.2" and os.path.exists("/etc/shadow"):
                        os.chmod("/etc/shadow", 0o640)
                        rule.remediated = True
                        rule.status = Status.PASS
                    elif rule.rule_id == "CIS-6.1.1" and os.path.exists("/etc/passwd"):
                        os.chmod("/etc/passwd", 0o644)
                        rule.remediated = True
                        rule.status = Status.PASS
                    elif rule.rule_id == "CIS-6.1.3" and os.path.exists("/etc/gshadow"):
                        os.chmod("/etc/gshadow", 0o640)
                        rule.remediated = True
                        rule.status = Status.PASS
                    elif rule.rule_id.startswith("CIS-3."): # Kernel sysctl rules
                        # Append to /etc/sysctl.d/99-cis.conf safely
                        os.makedirs("/etc/sysctl.d", exist_ok=True)
                        with open("/etc/sysctl.d/99-cis.conf", "a") as f:
                            if "ip_forward" in rule.remediation_cmd:
                                f.write("net.ipv4.ip_forward = 0\n")
                            if "tcp_syncookies" in rule.remediation_cmd:
                                f.write("net.ipv4.tcp_syncookies = 1\n")
                            if "accept_redirects" in rule.remediation_cmd:
                                f.write("net.ipv4.conf.all.accept_redirects = 0\n")
                        subprocess.run(["sysctl", "-p", "/etc/sysctl.d/99-cis.conf"], capture_output=True, check=False)
                        rule.remediated = True
                        rule.status = Status.PASS
                    else:
                        print(f"    [!] Manual approval recommended: {rule.remediation_cmd}")
                except Exception as e:
                    print(f"    [-] Failed to remediate {rule.rule_id}: {e}")

        return rules
