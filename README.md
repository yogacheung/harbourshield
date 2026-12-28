# Vulnerability & Data Breach Defense Playbook (2026 Public Edition)

**Language / 語言：** **English** | [繁體中文](README.zh-Hant.md)

**Maintained by:** HarbourShield Cyber Advisory (港盾網絡安全顧問) — Z-ONE HK COMPANY LIMITED  
**Contact:** `cybersecurity@z-one.com.hk`  
**License:** MIT (Free to use, adapt, and share)  

> A practical, open-source guide and lightweight starter program to help engineering teams, SMEs, and IT managers prevent the most common **vulnerabilities and data breaches in 2026**.

---

## 1. 2026 Threat & Data Breach Research Snapshot

Before choosing tools, understand what actually causes breaches today:

| Metric | 2026 Finding | Source |
| :--- | :--- | :--- |
| **Global Average Breach Cost** | **\$4.99M** (+12% YoY); U.S. peak at **\$11.5M** | IBM Cost of a Data Breach 2026 |
| **#1 Initial Access Vector** | **Vulnerability exploitation (31%)**, surpassing stolen credentials | Verizon DBIR 2026 |
| **Patching Gap** | Only **26%** of CISA Known Exploited Vulnerabilities (KEVs) fully remediated; median fix time worsened to **43 days** | Verizon DBIR 2026 |
| **AI-Enabled & Shadow AI Breaches** | **25%** of malicious breaches are AI-enabled (\$6.0M avg); **43%** of incidents involve ungoverned Shadow AI (\$5.39M avg) | IBM 2026 |
| **Human & Third-Party Risk** | Human element in **62%** of breaches; third-party/supply-chain involvement in **48%** | Verizon DBIR 2026 |
| **Encryption & Detection Lag** | **53%** of breached orgs lacked encryption in transit/at rest; **247 days** avg to identify & contain | IBM 2026 |
| **Hong Kong Landscape** | **15,877** incidents in 2025 (+27% YoY); **63%** phishing & **16%** botnets in H1 2026; **~30%** of HK firms lack dedicated security staff | HKCERT 2025–2026 |

### Top Root Causes (OWASP Top 10 2025/2026 & CISA KEV)
1. **Unpatched Edge Devices & Exposed Services:** VPNs, firewalls, IIS/.NET servers, and remote-management tools are weaponized within hours of CVE disclosure.
2. **Broken Access Control (A01) & Security Misconfiguration (A02):** Public cloud storage buckets, overly permissive IAM roles, missing MFA, and SSRF.
3. **Software Supply Chain Failures (A03):** Compromised npm/PyPI packages, leaked CI/CD secrets, and unverified third-party vendors.
4. **Cryptographic Failures (A04):** Unencrypted databases, hardcoded API keys in Git repos, and weak TLS configurations.
5. **Phishing & Shadow AI Data Leaks:** Employees tricked by AI-crafted phishing/vishing or pasting customer PII, source code, and contracts into public AI chatbots.

---

## 2. Five-Pillar Easy Defense Strategy (The 80/20 Baseline)

Most data breaches exploit preventable gaps. Implementing these five habits eliminates the majority of everyday breach risk:

### Pillar 1: Risk-Based Patching (Stop Chasing Every CVE)
- **Prioritize CISA KEV first:** Patch internet-facing devices (firewalls, VPNs, web servers, SSO) listed in the [CISA KEV Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) within **72 hours** (critical) to **14 days** (high).
- **Retire End-of-Life (EOL) hardware & OS:** Unsupported routers and Windows Server 2012/2012 R2 receive no security patches and are prime botnet/ransomware entry points.
- **Automate dependency updates:** Enable Dependabot or Renovate on all code repositories.

### Pillar 2: Phishing-Resistant Identity & Access
- **Enforce MFA everywhere:** Prefer **FIDO2 / Passkeys** for admins, cloud consoles, email, VPN, and finance approvals.
- **Eliminate shared admin accounts:** Apply least privilege and remove unused accounts within 24 hours of staff offboarding.
- **Protect email domains:** Configure **SPF, DKIM, and DMARC (`p=quarantine` or `p=reject`)** to block domain spoofing.

### Pillar 3: Protect Data at Rest, in Transit, and in Backups
- **Encrypt sensitive data:** Enforce TLS 1.2/1.3 in transit and AES-256 encryption on databases, laptops (FileVault/BitLocker), and cloud storage.
- **Stop secret leaks in code:** Never commit `.env` files, API tokens, or private keys to Git. Use pre-commit secret scanners.
- **3-2-1-1-0 Backup Rule:** 3 copies, 2 media types, 1 offsite, **1 immutable/offline copy**, and **0 unverified restores** (test recovery quarterly).

### Pillar 4: Lock Down Cloud & Software Supply Chain
- **Block public storage by default:** Enable AWS S3 Block Public Access / equivalent on Azure & GCP.
- **Generate an SBOM:** Track third-party libraries and container images in CI/CD so you know instantly if a new CVE affects you.
- **Vet critical vendors:** Require MFA, encryption, and a 48–72 hour breach-notification clause in vendor contracts.

### Pillar 5: Practical AI & Shadow AI Guardrails
- **Publish a 1-page AI Acceptable Use Policy:** List approved enterprise AI tools (with zero-data-retention enabled) and prohibit pasting customer PII, passwords, or source code into consumer AI tools.
- **Human-in-the-loop for AI agents:** Never grant autonomous AI tools unrestricted write/delete/payment permissions.

---

## 3. Free & Open-Source Security Programs Stack

You do not need a six-figure budget to build a strong baseline. Start with these vetted, free/open-source tools:

| Category | Recommended Free / Open-Source Tools | What It Prevents |
| :--- | :--- | :--- |
| **Secret & Code Scanning** | `gitleaks`, `trufflehog`, `Semgrep` (OSS) | Hardcoded API keys, SQLi, XSS, insecure code patterns |
| **Dependency & Container SCA** | `Trivy`, `OSV-Scanner`, GitHub Dependabot | Vulnerable open-source packages & Docker images |
| **Web & API Testing** | `OWASP ZAP`, `Nuclei` (authorized targets only) | Common OWASP Top 10 flaws & exposed admin panels |
| **Cloud Posture Audit** | `Prowler`, `ScoutSuite` | Public S3 buckets, open security groups, weak IAM |
| **Endpoint & Log Monitoring** | `Wazuh` (SIEM/XDR), `OSQuery` | Intrusion detection, file integrity monitoring, log retention |
| **Password & MFA Hygiene** | `Bitwarden` / `KeePassXC`, Hardware Security Keys | Credential reuse, password theft, phishing |
| **Quick Baseline Check (Included)** | `scripts/quick_security_audit.py` (this repo) | Fast read-only check of HTTP headers, TLS, DNS SPF/DMARC, and local secret/config hygiene |

---

## 4. Included Starter Program: `quick_security_audit.py`

This repository includes a **zero-dependency Python 3 script** (`scripts/quick_security_audit.py`) that performs safe, non-intrusive, read-only baseline checks:

1. **Web & TLS Check (`--url https://yourdomain.com`):**
   - Verifies TLS certificate validity and days until expiration.
   - Checks essential HTTP security headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`) and flags server version leakage.
2. **Email Anti-Spoofing Check (`--domain yourdomain.com`):**
   - Inspects DNS TXT records for `SPF` and `_dmarc` policies (using local `dig`/`nslookup`).
3. **Local Repository Hygiene Scan (`--path /path/to/repo`):**
   - Scans source files for common accidental secret patterns (AWS keys, private keys, generic API tokens, database URIs) and committed `.env` files.

### Quick Usage
```bash
# Check a website's TLS & HTTP security headers (authorized domains only)
python3 scripts/quick_security_audit.py --url https://example.com

# Check email anti-spoofing (SPF / DMARC)
python3 scripts/quick_security_audit.py --domain example.com

# Scan a local project folder for accidental secrets or .env files
python3 scripts/quick_security_audit.py --path ./my-project

# Run all checks and export a JSON report
python3 scripts/quick_security_audit.py --url https://example.com --domain example.com --path . --json report.json
```

### Additional Open-Source Diagnostic Tools Included (`scripts/`)

| Script | Purpose | Key Read-Only Checks |
| :--- | :--- | :--- |
| `scripts/advanced_web_tls_auditor.py` | WAF-Safe Web & TLS Auditor | TLS 1.2/1.3 & cipher strength, cert expiry, HTTP→HTTPS redirect, HSTS `max-age`, deep CSP weakness audit, cookie flags (`Secure`/`HttpOnly`/`SameSite`), `security.txt`, polite request pacing (optional `--active-probes` for CORS/TRACE) |
| `scripts/dns_email_surface_auditor.py` | Email & Domain Anti-Spoofing Auditor | Deep SPF parser + RFC 7208 10-lookup counter, DMARC policy/reporting tags, DKIM selector probing, MX provider fingerprinting, CAA, MTA-STS, TLS-RPT, DNSSEC |

```bash
# Deep Web & TLS audit (WAF-safe passive mode by default)
python3 scripts/advanced_web_tls_auditor.py --url https://example.com --markdown web_audit.md

# Deep Email & DNS anti-spoofing audit
python3 scripts/dns_email_surface_auditor.py --domain example.com --markdown dns_audit.md
```

> **Enterprise & Retainer Capabilities:** Full unified diagnostic orchestration, IaC/CI-CD/CycloneDX SBOM auditing, OpenAPI OWASP API Top 10 contract auditing, PTES/OWASP WSTG manual penetration testing, and 24/7 Daily/Weekly/Monthly Server & WordPress Integrity Monitoring are delivered as part of HarbourShield Cyber Advisory's commercial client engagements.

> **Authorization Notice:** Only run network/domain checks against systems you own or have explicit written permission to assess.

---

## 5. 30-Day Quick-Start Checklist for Small Teams

- **Week 1 (Identity & Perimeter):** Turn on MFA for all email/cloud/GitHub accounts; configure SPF/DKIM/DMARC; run `quick_security_audit.py` on your public domain and main repo.
- **Week 2 (Patching & Secrets):** Patch internet-facing servers and firewalls; rotate any exposed keys; enable Dependabot + `gitleaks` in CI.
- **Week 3 (Backups & Encryption):** Verify laptop disk encryption, database encryption, and test restoring one offline/immutable backup.
- **Week 4 (AI & Incident Readiness):** Share a 1-page AI Acceptable Use Policy with staff; write down a 1-page Incident Contact Sheet (who to call, how to revoke sessions, and regulatory reporting clocks such as HK Cap. 653 48-hour / PDPO / GDPR 72-hour).

---

## Need a Tailored Enterprise or Regulatory Program?

This public toolkit covers foundational 80/20 hygiene. If your organization requires **manual penetration testing, Cap. 653 / HKMA / SFC / PDPO compliance readiness, AI/LLM red teaming, cloud architecture hardening, or a customized incident response plan**, contact **HarbourShield Cyber Advisory (港盾網絡安全顧問)**:

- **Email:** `cybersecurity@z-one.com.hk`
- **Languages:** Cantonese (廣東話) · English · Mandarin (普通話)
