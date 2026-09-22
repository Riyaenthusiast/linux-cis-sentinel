import pytest
from modules.ssh_audit import SSHAuditor
from modules.filesystem_audit import FilesystemAuditor
from modules.kernel_audit import KernelAuditor
from modules.user_audit import UserAuditor
from reporting.reporter import ComplianceReporter
from core.models import Status

def test_ssh_audit_secure():
    auditor = SSHAuditor(mock_content="PermitRootLogin no\nPasswordAuthentication no\nX11Forwarding no\nMaxAuthTries 3")
    rules = auditor.audit()
    assert all(r.status == Status.PASS for r in rules)

def test_ssh_audit_vulnerable():
    auditor = SSHAuditor(mock_content="PermitRootLogin yes\nPasswordAuthentication yes\nX11Forwarding yes\nMaxAuthTries 6")
    rules = auditor.audit()
    assert all(r.status == Status.FAIL for r in rules)

def test_filesystem_audit():
    # Test secure permissions (0600 on /etc/shadow, 0644 on /etc/passwd)
    auditor = FilesystemAuditor(mock_perms={"/etc/shadow": 0o640, "/etc/passwd": 0o644, "/etc/gshadow": 0o640})
    rules = auditor.audit()
    assert all(r.status == Status.PASS for r in rules)

def test_user_audit_backdoor_detection():
    # Backdoor user with UID 0
    passwd = "root:x:0:0::/root:/bin/bash\nhacker:x:0:0::/root:/bin/bash"
    shadow = "root:$6$hash:19000:0:99999:7:::\nhacker::19000:0:99999:7:::"
    auditor = UserAuditor(mock_passwd=passwd, mock_shadow=shadow)
    rules = auditor.audit()
    assert any(r.status == Status.FAIL and "UID 0" in r.title for r in rules)
    assert any(r.status == Status.FAIL and "Empty Password" in r.title for r in rules)

def test_compliance_scoring():
    auditor = SSHAuditor(mock_content="PermitRootLogin no\nPasswordAuthentication no\nX11Forwarding no\nMaxAuthTries 3")
    rules = auditor.audit()
    reporter = ComplianceReporter(rules)
    metrics = reporter.calculate_score()
    assert metrics["score_percentage"] == 100.0
    assert metrics["security_posture"] == "HARDENED / LOW RISK"
