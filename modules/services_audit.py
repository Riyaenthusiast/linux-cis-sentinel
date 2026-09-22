import subprocess
import shutil
from core.models import AuditRule, Severity, Status
from typing import List, Dict

class ServicesAuditor:
    def __init__(self, mock_services: Dict[str, bool] = None):
        self.mock_services = mock_services or {}

    def _is_service_installed_or_active(self, service_name: str) -> bool:
        if service_name in self.mock_services:
            return self.mock_services[service_name]
        
        # Check if binary is present
        if shutil.which(service_name) is not None:
            return True
            
        try:
            res = subprocess.run(["systemctl", "is-active", service_name], capture_output=True, text=True, check=False)
            if res.stdout.strip() == "active":
                return True
        except Exception:
            pass
        return False

    def audit(self) -> List[AuditRule]:
        rules = []

        # 1. Telnet server must not be installed or active
        r1 = AuditRule(
            rule_id="CIS-2.1.1",
            title="Ensure Telnet Client/Server is Not Installed",
            category="Insecure Services Removal",
            severity=Severity.HIGH,
            cis_level=1,
            nist_control="IA-2, SC-8 (Transmission Confidentiality)",
            iso27001_ref="A.13.2.1 (Information Transfer Policies)",
            description="Telnet transmits all authentication credentials and session data in cleartext plaintext.",
            rationale="Plaintext communications can be intercepted by network sniffers to harvest administrator credentials.",
            remediation_cmd="apt-get purge telnet telnetd -y"
        )
        telnet_active = self._is_service_installed_or_active("telnetd") or self._is_service_installed_or_active("telnet")
        r1.actual_value = "Installed/Active" if telnet_active else "Not Installed"
        r1.expected_value = "Not Installed"
        r1.status = Status.FAIL if telnet_active else Status.PASS
        rules.append(r1)

        # 2. RSH / Rlogin server must not be installed
        r2 = AuditRule(
            rule_id="CIS-2.1.2",
            title="Ensure RSH Server is Not Installed",
            category="Insecure Services Removal",
            severity=Severity.HIGH,
            cis_level=1,
            nist_control="AC-3, IA-2",
            iso27001_ref="A.9.4.2 (Secure Log-on)",
            description="The rsh protocol uses unencrypted legacy authentication mechanisms.",
            rationale="RSH trust relationships (.rhosts) are notoriously vulnerable to IP spoofing and unauthorized access.",
            remediation_cmd="apt-get purge rsh-server rsh-redone-server -y"
        )
        rsh_active = self._is_service_installed_or_active("rsh-server") or self._is_service_installed_or_active("rsh")
        r2.actual_value = "Installed/Active" if rsh_active else "Not Installed"
        r2.expected_value = "Not Installed"
        r2.status = Status.FAIL if rsh_active else Status.PASS
        rules.append(r2)

        # 3. Host-based Firewall (UFW / iptables) must be active
        r3 = AuditRule(
            rule_id="CIS-3.5.1",
            title="Ensure Host-Based Firewall (UFW) is Active and Enabled",
            category="Network Boundary Protection",
            severity=Severity.CRITICAL,
            cis_level=1,
            nist_control="SC-7 (Boundary Protection)",
            iso27001_ref="A.13.1.1 (Network Controls)",
            description="A host-based firewall filters unauthorized incoming network connections.",
            rationale="Restricting listening ports minimizes the exploit surface if an internal daemon is compromised.",
            remediation_cmd="ufw default deny incoming && ufw default allow outgoing && ufw enable"
        )
        ufw_active = self._is_service_installed_or_active("ufw")
        r3.actual_value = "Active" if ufw_active else "Inactive / Disabled"
        r3.expected_value = "Active"
        r3.status = Status.PASS if ufw_active else Status.FAIL
        rules.append(r3)

        return rules
