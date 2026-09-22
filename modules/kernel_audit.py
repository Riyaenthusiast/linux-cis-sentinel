import subprocess
import os
from core.models import AuditRule, Severity, Status
from typing import List, Dict

class KernelAuditor:
    def __init__(self, mock_params: Dict[str, str] = None):
        self.mock_params = mock_params or {}

    def _get_sysctl(self, param: str) -> str:
        if param in self.mock_params:
            return self.mock_params[param]
        try:
            res = subprocess.run(["sysctl", "-n", param], capture_output=True, text=True, check=False)
            if res.returncode == 0:
                return res.stdout.strip()
        except Exception:
            pass
        return ""

    def audit(self) -> List[AuditRule]:
        rules = []

        # 1. IP Forwarding (net.ipv4.ip_forward = 0)
        r1 = AuditRule(
            rule_id="CIS-3.1.1",
            title="Ensure IP Forwarding is Disabled",
            category="Kernel & Network Hardening",
            severity=Severity.HIGH,
            cis_level=1,
            nist_control="CM-7, SC-7",
            iso27001_ref="A.13.1.1 (Network Controls)",
            description="Unless the Linux host is explicitly acting as a network router, IP forwarding should be disabled.",
            rationale="An attacker who compromises a host with IP forwarding enabled can route malicious traffic across internal subnets.",
            remediation_cmd="sysctl -w net.ipv4.ip_forward=0 && echo 'net.ipv4.ip_forward=0' >> /etc/sysctl.d/99-cis.conf"
        )
        val1 = self._get_sysctl("net.ipv4.ip_forward")
        if not val1:
            r1.status = Status.WARNING
            r1.actual_value = "Kernel parameter unavailable"
            r1.expected_value = "0"
        else:
            r1.actual_value = f"net.ipv4.ip_forward = {val1}"
            r1.expected_value = "0"
            r1.status = Status.PASS if val1 == "0" else Status.FAIL
        rules.append(r1)

        # 2. TCP SYN Cookie Protection (net.ipv4.tcp_syncookies = 1)
        r2 = AuditRule(
            rule_id="CIS-3.2.8",
            title="Ensure TCP SYN Cookies are Enabled",
            category="Kernel & Network Hardening",
            severity=Severity.HIGH,
            cis_level=1,
            nist_control="SC-5 (Denial of Service Protection)",
            iso27001_ref="A.12.1.3 (Capacity Management)",
            description="SYN Cookies protect the host against TCP SYN flood Denial-of-Service (DoS) attacks.",
            rationale="Prevents exhaustion of the kernel's half-open TCP connection table during volumetric attacks.",
            remediation_cmd="sysctl -w net.ipv4.tcp_syncookies=1 && echo 'net.ipv4.tcp_syncookies=1' >> /etc/sysctl.d/99-cis.conf"
        )
        val2 = self._get_sysctl("net.ipv4.tcp_syncookies")
        if not val2:
            r2.status = Status.WARNING
            r2.actual_value = "Kernel parameter unavailable"
            r2.expected_value = "1"
        else:
            r2.actual_value = f"net.ipv4.tcp_syncookies = {val2}"
            r2.expected_value = "1"
            r2.status = Status.PASS if val2 == "1" else Status.FAIL
        rules.append(r2)

        # 3. Disable ICMP Redirect Acceptance (net.ipv4.conf.all.accept_redirects = 0)
        r3 = AuditRule(
            rule_id="CIS-3.2.2",
            title="Ensure ICMP Redirects are Not Accepted",
            category="Kernel & Network Hardening",
            severity=Severity.MEDIUM,
            cis_level=1,
            nist_control="SC-7",
            iso27001_ref="A.13.1.1 (Network Security)",
            description="ICMP redirects allow gateways to inform hosts of alternate routing paths.",
            rationale="Accepting redirects can be exploited by an adversary on the local network for Man-in-the-Middle (MitM) attacks.",
            remediation_cmd="sysctl -w net.ipv4.conf.all.accept_redirects=0 && echo 'net.ipv4.conf.all.accept_redirects=0' >> /etc/sysctl.d/99-cis.conf"
        )
        val3 = self._get_sysctl("net.ipv4.conf.all.accept_redirects")
        if not val3:
            r3.status = Status.WARNING
            r3.actual_value = "Kernel parameter unavailable"
            r3.expected_value = "0"
        else:
            r3.actual_value = f"net.ipv4.conf.all.accept_redirects = {val3}"
            r3.expected_value = "0"
            r3.status = Status.PASS if val3 == "0" else Status.FAIL
        rules.append(r3)

        return rules
