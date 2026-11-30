"""
Idempotent Bash Remediation Runbook Generator.

Generates a standalone, repeatable Bash script (remediate_cis.sh) that
safely backs up configuration files and enforces failed CIS/NIST controls
without duplicating lines or breaking idempotency on repeated runs.
"""

from typing import List
from core.models import AuditRule, Status


_BASH_SNIPPETS = {
    "CIS-5.2.1": """# [CIS-5.2.1 | NIST AC-3, AC-6] Disable SSH Root Login
ensure_sshd_option "PermitRootLogin" "no"
""",
    "CIS-5.2.2": """# [CIS-5.2.2 | NIST IA-2, IA-5] Disable SSH Password Authentication
ensure_sshd_option "PasswordAuthentication" "no"
""",
    "CIS-5.2.3": """# [CIS-5.2.3 | NIST CM-7] Disable SSH X11 Forwarding
ensure_sshd_option "X11Forwarding" "no"
""",
    "CIS-5.2.4": """# [CIS-5.2.4 | NIST AC-7] Limit SSH MaxAuthTries to 4
ensure_sshd_option "MaxAuthTries" "4"
""",
    "CIS-6.1.2": """# [CIS-6.1.2 | NIST AC-3, IA-5] Harden /etc/shadow permissions
if [[ -f /etc/shadow ]]; then
  current_perm=$(stat -c "%a" /etc/shadow)
  if [[ "$current_perm" != "640" && "$current_perm" != "600" ]]; then
    chmod 0640 /etc/shadow
    chown root:shadow /etc/shadow || true
  fi
fi
""",
    "CIS-6.1.1": """# [CIS-6.1.1 | NIST AC-3, SI-7] Harden /etc/passwd permissions
if [[ -f /etc/passwd ]] && [[ "$(stat -c "%a" /etc/passwd)" != "644" ]]; then
  chmod 0644 /etc/passwd
  chown root:root /etc/passwd || true
fi
""",
    "CIS-6.1.3": """# [CIS-6.1.3 | NIST AC-3, IA-5] Harden /etc/gshadow permissions
if [[ -f /etc/gshadow ]] && [[ "$(stat -c "%a" /etc/gshadow)" != "640" ]]; then
  chmod 0640 /etc/gshadow
  chown root:shadow /etc/gshadow || true
fi
""",
    "CIS-3.1.1": """# [CIS-3.1.1 | NIST CM-7, SC-7] Disable IPv4 Forwarding
ensure_sysctl_param "net.ipv4.ip_forward" "0"
""",
    "CIS-3.2.8": """# [CIS-3.2.8 | NIST SC-5] Enable TCP SYN Cookies
ensure_sysctl_param "net.ipv4.tcp_syncookies" "1"
""",
    "CIS-3.2.2": """# [CIS-3.2.2 | NIST SC-7] Disable ICMP Redirects
ensure_sysctl_param "net.ipv4.conf.all.accept_redirects" "0"
""",
    "CIS-2.1.1": """# [CIS-2.1.1 | NIST CM-7, SC-8] Remove Insecure Telnet Service
if command -v apt-get >/dev/null 2>&1 && dpkg -l telnetd >/dev/null 2>&1; then
  apt-get purge -y telnet telnetd
fi
""",
    "CIS-3.5.1": """# [CIS-3.5.1 | NIST SC-7] Enable Host Firewall (UFW)
if command -v ufw >/dev/null 2>&1; then
  ufw --force default deny incoming
  ufw --force default allow outgoing
  ufw --force enable
fi
""",
    "CIS-5.4.1": """# [CIS-5.4.1 | NIST AC-2, AC-6] Audit Non-Root UID 0 Accounts (Manual Review Guard)
awk -F: '($3 == 0 && $1 != "root") { print "[ACTION REQUIRED] Non-root UID 0 account detected: " $1 }' /etc/passwd
""",
    "CIS-5.4.2": """# [CIS-5.4.2 | NIST IA-5] Lock Accounts With Empty Password Hashes
if [[ -f /etc/shadow ]]; then
  awk -F: '($2 == "" ) { print $1 }' /etc/shadow | while read -r acct; do
    passwd -l "$acct"
  done
fi
""",
}


def generate_bash_runbook(rules: List[AuditRule], output_path: str = "remediate_cis.sh") -> str:
    """Generate an idempotent Bash script remediating all failed rules."""
    failed_rules = [r for r in rules if r.status == Status.FAIL]

    header = """#!/usr/bin/env bash
# ==============================================================================
# Linux-CIS-Sentinel | Idempotent CIS & NIST SP 800-53 Remediation Runbook
# Safe to execute multiple times: creates backups and updates settings in-place.
# ==============================================================================
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "[ERROR] Please run as root (sudo bash remediate_cis.sh)." >&2
  exit 1
fi

BACKUP_DIR="/var/backups/cis_hardening_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$BACKUP_DIR"
for f in /etc/ssh/sshd_config /etc/passwd /etc/shadow /etc/gshadow /etc/sysctl.d/99-cis.conf; do
  [[ -f "$f" ]] && cp -p "$f" "$BACKUP_DIR/"
done
echo "[+] Backups saved to $BACKUP_DIR"

ensure_sshd_option() {
  local key="$1"
  local val="$2"
  local cfg="/etc/ssh/sshd_config"
  [[ -f "$cfg" ]] || return 0
  if grep -qE "^[#[:space:]]*${key}[[:space:]]+" "$cfg"; then
    sed -i -E "s|^[#[:space:]]*${key}[[:space:]]+.*|${key} ${val}|g" "$cfg"
  else
    printf "\\n%s %s\\n" "$key" "$val" >> "$cfg"
  fi
}

ensure_sysctl_param() {
  local key="$1"
  local val="$2"
  local cfg="/etc/sysctl.d/99-cis.conf"
  mkdir -p /etc/sysctl.d
  touch "$cfg"
  if grep -qE "^${key}[[:space:]]*=" "$cfg"; then
    sed -i -E "s|^${key}[[:space:]]*=.*|${key} = ${val}|g" "$cfg"
  else
    printf "%s = %s\\n" "$key" "$val" >> "$cfg"
  fi
  sysctl -w "${key}=${val}" >/dev/null 2>&1 || true
}

"""
    blocks = []
    for r in failed_rules:
        snippet = _BASH_SNIPPETS.get(r.rule_id)
        if snippet:
            blocks.append(snippet)
        else:
            blocks.append(f"# [{r.rule_id}] {r.title}\n# {r.remediation_cmd}\n")

    footer = """
# Validate SSH syntax before restarting sshd
if command -v sshd >/dev/null 2>&1 && sshd -t; then
  systemctl reload sshd 2>/dev/null || service ssh reload 2>/dev/null || true
fi

echo "[+] Idempotent CIS remediation runbook completed."
"""
    script_content = header + "\n".join(blocks) + footer
    with open(output_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(script_content)
    print(f"[+] Idempotent Bash remediation runbook generated: {output_path}")
    return output_path
