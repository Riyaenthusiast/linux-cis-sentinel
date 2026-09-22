import json
import os
import sys
from typing import List, Dict
from core.models import AuditRule, Status, Severity

if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

class ComplianceReporter:
    def __init__(self, rules: List[AuditRule]):
        self.rules = rules

    def calculate_score(self) -> Dict:
        total = len(self.rules)
        passed = sum(1 for r in self.rules if r.status == Status.PASS)
        failed = sum(1 for r in self.rules if r.status == Status.FAIL)
        warnings = sum(1 for r in self.rules if r.status == Status.WARNING)
        
        # Weighted scoring: Critical = 4x, High = 3x, Medium = 2x, Low = 1x
        weights = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1, Severity.INFO: 0.5}
        total_weight = sum(weights.get(r.severity, 1) for r in self.rules)
        earned_weight = sum(weights.get(r.severity, 1) for r in self.rules if r.status == Status.PASS)
        
        score_pct = round((earned_weight / total_weight * 100), 1) if total_weight > 0 else 100.0

        if score_pct >= 85.0:
            posture = "HARDENED / LOW RISK"
            color = "#10B981" # Green
        elif score_pct >= 60.0:
            posture = "MODERATE RISK"
            color = "#F59E0B" # Amber
        else:
            posture = "CRITICAL NON-COMPLIANCE"
            color = "#EF4444" # Red

        return {
            "total_rules": total,
            "passed": passed,
            "failed": failed,
            "warnings": warnings,
            "score_percentage": score_pct,
            "security_posture": posture,
            "status_color": color
        }

    def print_terminal_summary(self):
        metrics = self.calculate_score()
        print("\n" + "=" * 80)
        print("🛡️  LINUX CIS BENCHMARK & HARDENING AUDIT REPORT")
        print("=" * 80)
        print(f"Overall Compliance Score : {metrics['score_percentage']}% / 100.0%")
        print(f"Security Posture Level   : {metrics['security_posture']}")
        print(f"Audit Rules Evaluated    : {metrics['total_rules']} (✅ {metrics['passed']} Passed | ❌ {metrics['failed']} Failed | ⚠️ {metrics['warnings']} Warnings)")
        print("-" * 80)
        
        print(f"{'RULE ID':<12} | {'SEVERITY':<10} | {'STATUS':<8} | {'TITLE'}")
        print("-" * 80)
        for r in self.rules:
            icon = "✅" if r.status == Status.PASS else ("❌" if r.status == Status.FAIL else "⚠️")
            print(f"{r.rule_id:<12} | {r.severity.value:<10} | {icon} {r.status.value:<5} | {r.title}")
            if r.status == Status.FAIL:
                print(f"   └─ Expected: {r.expected_value} | Found: {r.actual_value}")
                print(f"   └─ Remediation: {r.remediation_cmd}")
        print("=" * 80 + "\n")

    def generate_html_report(self, output_path: str = "cis_compliance_report.html") -> str:
        metrics = self.calculate_score()
        
        rows_html = ""
        for r in self.rules:
            status_badge = (
                "<span style='background:#10B981;color:#fff;padding:3px 8px;border-radius:4px;font-weight:bold;'>PASS</span>"
                if r.status == Status.PASS else
                "<span style='background:#EF4444;color:#fff;padding:3px 8px;border-radius:4px;font-weight:bold;'>FAIL</span>"
            )
            severity_badge = f"<span style='font-weight:bold;'>{r.severity.value}</span>"
            
            rows_html += f"""
            <tr>
                <td><code>{r.rule_id}</code></td>
                <td>{r.title}<br/><small style='color:#6B7280;'>NIST: {r.nist_control} | ISO 27001: {r.iso27001_ref}</small></td>
                <td>{r.category}</td>
                <td>{severity_badge}</td>
                <td>{status_badge}</td>
                <td><code>{r.actual_value or 'N/A'}</code></td>
                <td><code style='font-size:0.85em;color:#2563EB;'>{r.remediation_cmd}</code></td>
            </tr>
            """

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>CIS Linux Benchmark Security Audit</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background: #0F172A; color: #E2E8F0; margin: 0; padding: 24px; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        .header {{ background: #1E293B; border-radius: 12px; padding: 24px; margin-bottom: 24px; border: 1px solid #334155; display: flex; justify-content: space-between; align-items: center; }}
        .score-box {{ text-align: right; }}
        .score-number {{ font-size: 48px; font-weight: 800; color: {metrics['status_color']}; }}
        table {{ width: 100%; border-collapse: collapse; background: #1E293B; border-radius: 12px; overflow: hidden; border: 1px solid #334155; }}
        th, td {{ padding: 14px 16px; text-align: left; border-bottom: 1px solid #334155; }}
        th {{ background: #0F172A; color: #94A3B8; font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; }}
        tr:hover {{ background: #2D3748; }}
        code {{ background: #0F172A; padding: 2px 6px; border-radius: 4px; font-family: monospace; color: #38BDF8; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div>
                <h1 style="margin:0 0 8px 0;">🛡️ Linux CIS Hardening & Compliance Report</h1>
                <p style="margin:0;color:#94A3B8;">Target: Linux Server Host • Standards: CIS Benchmark v2.0, NIST SP 800-53, ISO 27001</p>
            </div>
            <div class="score-box">
                <div class="score-number">{metrics['score_percentage']}%</div>
                <div style="font-weight:bold;color:{metrics['status_color']};">{metrics['security_posture']}</div>
            </div>
        </div>

        <table>
            <thead>
                <tr>
                    <th>Rule ID</th>
                    <th>Audit Title & Mapping</th>
                    <th>Domain</th>
                    <th>Severity</th>
                    <th>Verdict</th>
                    <th>Observed State</th>
                    <th>Remediation Blueprint</th>
                </tr>
            </thead>
            <tbody>
                {rows_html}
            </tbody>
        </table>
    </div>
</body>
</html>"""
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)
        print(f"[+] HTML Compliance Audit Report exported to: {output_path}")
        return output_path
