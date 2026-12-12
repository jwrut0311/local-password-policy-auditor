# Local Password Policy Auditor

Audits local Windows user accounts against a 120-day password age policy (NIST SP 800-53 IA-5 / AC-2) using PowerShell 7 and Python 3.

## How It Works
1. Export local accounts from PowerShell 7 to `raw_users.csv`.
2. Evaluate active accounts and password age in Python via `audit_passwords.py`.
3. Output non-compliant findings to `poam_password_findings.csv` (ignored by Git).
