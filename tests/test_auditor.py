import pytest
from modules.ssh_audit import SSHAuditor
from modules.filesystem_audit import FilesystemAuditor
from modules.kernel_audit import KernelAuditor
from modules.user_audit import UserAuditor
from reporting.reporter import ComplianceReporter
from remediation.runbook_generator import generate_bash_runbook
from core.drift import save_baseline, detect_drift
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


def test_idempotent_bash_runbook_generation(tmp_path):
    auditor = SSHAuditor(mock_content="PermitRootLogin yes\nPasswordAuthentication yes")
    rules = auditor.audit()
    runbook_file = tmp_path / "remediate_cis.sh"
    generate_bash_runbook(rules, str(runbook_file))
    content = runbook_file.read_text(encoding="utf-8")
    assert content.startswith("#!/usr/bin/env bash")
    assert "set -euo pipefail" in content
    assert "ensure_sshd_option" in content
    assert "sshd -t" in content


def test_configuration_drift_detection(tmp_path):
    secure_rules = SSHAuditor(
        mock_content="PermitRootLogin no\nPasswordAuthentication no\nX11Forwarding no\nMaxAuthTries 3"
    ).audit()
    baseline_path = tmp_path / "cis_baseline.json"
    save_baseline(secure_rules, 100.0, str(baseline_path))

    drifted_rules = SSHAuditor(
        mock_content="PermitRootLogin yes\nPasswordAuthentication no\nX11Forwarding no\nMaxAuthTries 3"
    ).audit()
    drift = detect_drift(drifted_rules, 75.0, str(baseline_path))
    assert drift["drifted_count"] == 1
    assert drift["drifted_items"][0]["rule_id"] == "CIS-5.2.1"
    assert drift["score_delta"] == -25.0
