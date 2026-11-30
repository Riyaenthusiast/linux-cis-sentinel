#!/usr/bin/env python3
"""
🛡️ Linux CIS Benchmark Hardening & Compliance Auditor
Enterprise security audit and automated remediation engine for Linux hosts.
"""
import argparse
import sys
import os

from modules.ssh_audit import SSHAuditor
from modules.filesystem_audit import FilesystemAuditor
from modules.kernel_audit import KernelAuditor
from modules.services_audit import ServicesAuditor
from modules.user_audit import UserAuditor
from reporting.reporter import ComplianceReporter
from remediation.fixer import RemediationEngine
from remediation.runbook_generator import generate_bash_runbook
from core.drift import save_baseline, detect_drift

if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

def run_audit(mock_mode: bool = False):
    print("🚀 Initializing Linux CIS Benchmark Audit Engine...")
    
    if mock_mode:
        print("[*] Running in SIMULATION / MOCK MODE (Simulating unhardened Linux server)...")
        # Simulating realistic unhardened Linux state
        ssh_auditor = SSHAuditor(mock_content="PermitRootLogin yes\nPasswordAuthentication yes\nX11Forwarding yes\nMaxAuthTries 6")
        fs_auditor = FilesystemAuditor(mock_perms={"/etc/shadow": 0o666, "/etc/passwd": 0o666, "/etc/gshadow": 0o666})
        kernel_auditor = KernelAuditor(mock_params={"net.ipv4.ip_forward": "1", "net.ipv4.tcp_syncookies": "0", "net.ipv4.conf.all.accept_redirects": "1"})
        services_auditor = ServicesAuditor(mock_services={"telnet": True, "rsh": False, "ufw": False})
        user_auditor = UserAuditor(
            mock_passwd="root:x:0:0:root:/root:/bin/bash\nbackdoor:x:0:0::/root:/bin/bash\nuser:x:1000:1000::/home/user:/bin/bash",
            mock_shadow="root:$6$hash:19000:0:99999:7:::\nuser::19000:0:99999:7:::"
        )
    else:
        ssh_auditor = SSHAuditor()
        fs_auditor = FilesystemAuditor()
        kernel_auditor = KernelAuditor()
        services_auditor = ServicesAuditor()
        user_auditor = UserAuditor()

    all_rules = []
    all_rules.extend(ssh_auditor.audit())
    all_rules.extend(fs_auditor.audit())
    all_rules.extend(kernel_auditor.audit())
    all_rules.extend(services_auditor.audit())
    all_rules.extend(user_auditor.audit())

    return all_rules

def main():
    parser = argparse.ArgumentParser(description="🛡️ Linux CIS Hardening & Compliance Auditor")
    parser.add_argument("--audit", action="store_true", help="Execute complete CIS benchmark security audit")
    parser.add_argument("--mock", action="store_true", help="Run in simulation mode with mock unhardened server state")
    parser.add_argument("--report", action="store_true", help="Generate standalone HTML/JSON compliance audit report")
    parser.add_argument("--runbook", action="store_true", help="Generate idempotent Bash remediation runbook (remediate_cis.sh)")
    parser.add_argument("--save-baseline", action="store_true", help="Save current audit state as baseline (cis_baseline.json)")
    parser.add_argument("--drift", action="store_true", help="Detect configuration drift against baseline")
    parser.add_argument("--fix", action="store_true", help="Apply safe automated remediation patches to failed rules")
    parser.add_argument("--dry-run", action="store_true", help="Simulate remediation without modifying system files")
    
    args = parser.parse_args()

    # Default to audit if no flags passed
    if not any([args.audit, args.report, args.runbook, args.save_baseline, args.drift, args.fix, args.mock]):
        args.audit = True

    rules = run_audit(mock_mode=args.mock or (sys.platform == "win32"))
    reporter = ComplianceReporter(rules)
    reporter.print_terminal_summary()
    metrics = reporter.calculate_score()

    if args.report:
        reporter.generate_html_report("cis_compliance_report.html")

    if args.runbook:
        generate_bash_runbook(rules, "remediate_cis.sh")

    if args.save_baseline:
        path = save_baseline(rules, metrics["score_percentage"], "cis_baseline.json")
        print(f"[+] Compliance baseline saved to: {path}")

    if args.drift:
        drift = detect_drift(rules, metrics["score_percentage"], "cis_baseline.json")
        print("\n" + "=" * 80)
        print(f"🔎 CONFIGURATION DRIFT ANALYSIS (Baseline: {drift['baseline_source']})")
        print("=" * 80)
        print(f"Baseline Score: {drift['baseline_score']}% | Current Score: {drift['current_score']}% | Delta: {drift['score_delta']:+.1f}%")
        print(f"Regressions Detected: {drift['drifted_count']}")
        for item in drift["drifted_items"]:
            print(f"  [DRIFT] {item['rule_id']} ({item['nist_control']}): {item['title']} | Baseline={item['baseline_value']} -> Current={item['current_value']}")
        print("=" * 80 + "\n")

    if args.fix:
        print("\n" + "=" * 80)
        print("🛠️  EXECUTING CIS AUTOMATED REMEDIATION ENGINE")
        print("=" * 80)
        remediator = RemediationEngine()
        remediated_rules = remediator.apply_remediation(rules, dry_run=args.dry_run)
        
        print("\n[+] Post-Remediation Verification Audit:")
        post_reporter = ComplianceReporter(remediated_rules)
        post_reporter.print_terminal_summary()

if __name__ == "__main__":
    main()
