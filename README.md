# 🛡️ Linux-CIS-Sentinel: Automated OS Hardening & Compliance Engine

> **Center for Internet Security (CIS) Benchmark Auditor**: Production-grade automated Linux security audit and one-click remediation engine mapping system configurations against the **CIS Ubuntu/Debian Benchmark**, **NIST SP 800-53**, and **ISO 27001** controls.

[![Linux Security](https://img.shields.io/badge/Linux-Kernel_%26_OS_Hardening-FCC624?style=for-the-badge&logo=linux&logoColor=black)](https://www.cisecurity.org/cis-benchmarks)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![NIST SP 800-53](https://img.shields.io/badge/Standard-NIST_SP_800--53-0078D4?style=for-the-badge)](https://csrc.nist.gov/)
[![ISO 27001](https://img.shields.io/badge/Compliance-ISO_27001_Annex_A-10B981?style=for-the-badge)](https://www.iso.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](https://opensource.org/licenses/MIT)

---

## 📌 Architecture & Modular Audit Engine

```
                                [ Linux Host Target ]
                                          │
                                          ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│                      MODULAR CIS BENCHMARK AUDIT ENGINE                          │
├──────────────────────────────────────────────────────────────────────────────────┤
│  1️⃣ SSH Hardening        ──> PermitRootLogin, PasswordAuth, X11Forwarding, MaxTries│
│  2️⃣ Filesystem Integrity ──> /etc/shadow (0640), /etc/passwd (0644), gshadow     │
│  3️⃣ Kernel Telemetry     ──> SYN Cookies, IP Forwarding, ICMP Redirects         │
│  4️⃣ Insecure Services    ──> Telnet, RSH Removal, Host Firewall (UFW) Status    │
│  5️⃣ Account & User Audits──> UID 0 Backdoor Detection, Empty Password Hashes     │
└─────────────────────────────────────────┬────────────────────────────────────────┘
                                          │
                    ┌─────────────────────┴─────────────────────┐
                    ▼                                           ▼
┌───────────────────────────────────────┐   ┌───────────────────────────────────────┐
│     📊 COMPLIANCE SCORING ENGINE      │   │     🛠️ AUTOMATED REMEDIATION ENGINE   │
├───────────────────────────────────────┤   ├───────────────────────────────────────┤
│ • Weighted Security Score (0 - 100%)  │   │ • Timestamped Config Backups (/var/)  │
│ • NIST SP 800-53 & ISO 27001 Mapping  │   │ • Safe Permission & Sysctl Hardening  │
│ • Exportable HTML / Terminal Reports  │   │ • Dry-Run Simulation Mode             │
└───────────────────────────────────────┘   └───────────────────────────────────────┘
```

---

## 🛠️ Security Audit Domains & Regulatory Mapping

| Category | CIS Rule | Inspection Metric | NIST SP 800-53 | ISO 27001 Ref |
| :--- | :--- | :--- | :--- | :--- |
| **SSH Hardening** | `CIS-5.2.1` | Root login disabled (`PermitRootLogin no`) | `AC-3, AC-6` | `A.9.2.6` (Privilege Management) |
| **SSH Hardening** | `CIS-5.2.2` | Key-only authentication (`PasswordAuthentication no`) | `IA-2, IA-5` | `A.9.4.2` (Secure Log-on) |
| **Filesystem** | `CIS-6.1.2` | Permission on `/etc/shadow` is `0600` or `0640` | `AC-3, IA-5` | `A.9.4.3` (Password Protection) |
| **Filesystem** | `CIS-6.1.1` | Permission on `/etc/passwd` is `0644` (Non-writable) | `AC-3, SI-7` | `A.12.1.2` (Change Control) |
| **Kernel Hardening**| `CIS-3.1.1` | IP Forwarding disabled (`net.ipv4.ip_forward = 0`) | `CM-7, SC-7` | `A.13.1.1` (Network Controls) |
| **Kernel Hardening**| `CIS-3.2.8` | TCP SYN Cookies enabled (Anti-DoS protection) | `SC-5` | `A.12.1.3` (Capacity Management) |
| **Insecure Services**| `CIS-2.1.1`| Cleartext Telnet daemon removed | `IA-2, SC-8` | `A.13.2.1` (Information Transfer) |
| **Account Security**| `CIS-5.4.1`| Root is the sole account with UID 0 (Backdoor check)| `AC-2, AC-6` | `A.9.2.1` (User Access) |

---

## ⚡ Quick Start & Execution Modes

### 1. Installation
```bash
git clone https://github.com/Riyaenthusiast/linux-cis-sentinel.git
cd linux-cis-sentinel

# Create and activate virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1    # Windows PowerShell
# source venv/bin/activate      # Linux / macOS

pip install -r requirements.txt
```

### 2. Run Audit in Simulation / Mock Mode
> *Allows running full simulation audits on any local machine (Windows/Mac/Linux) without requiring root permissions:*
```bash
python main.py --mock --report
```

### 3. Run Production Audit & HTML Export (on Linux Server)
```bash
# Full Host Audit
sudo python3 main.py --audit --report

# Safe One-Click Automated Remediation
sudo python3 main.py --fix
```

---

## 📂 Project Structure

```
linux-cis-sentinel/
├── core/
│   ├── __init__.py
│   └── models.py              # AuditRule, Severity, Status schemas
├── modules/
│   ├── __init__.py
│   ├── ssh_audit.py           # SSH configuration inspector
│   ├── filesystem_audit.py    # Critical permission & ownership auditor
│   ├── kernel_audit.py        # Sysctl & network parameters verifier
│   ├── services_audit.py      # Cleartext protocol & firewall checker
│   └── user_audit.py          # UID 0 backdoor & shadow hash scanner
├── remediation/
│   ├── __init__.py
│   └── fixer.py               # Timestamped backup & auto-hardening engine
├── reporting/
│   ├── __init__.py
│   └── reporter.py            # Weighted compliance scoring & HTML report generator
├── tests/
│   └── test_auditor.py        # Comprehensive test suite
├── main.py                    # CLI entrypoint with flag options
├── requirements.txt           # Python dependencies
└── README.md                  # Enterprise documentation
```

---

## 📄 License
This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
