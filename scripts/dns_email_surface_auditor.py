#!/usr/bin/env python3
"""
HarbourShield Cyber Advisory — Advanced Email & Domain Surface Auditor
Zero-dependency, read-only DNS/email anti-spoofing and transport security diagnostic tool.

Checks performed (authorized domains only):
  1. SPF deep inspection: syntax, multiple SPF record detection, qualifier analysis
     (-all / ~all / ?all / +all), and RFC 7208 10-DNS-lookup limit counter.
  2. DMARC deep inspection: policy (p=), subdomain policy (sp=), percentage (pct=),
     reporting URIs (rua=/ruf=), and alignment modes (adkim=/aspf=).
  3. DKIM selector probing across common enterprise selectors (plus --dkim-selectors).
  4. MX records & mail provider fingerprinting (M365, Google Workspace, Proofpoint, Mimecast).
  5. CAA records (Certificate Authority Authorization).
  6. MTA-STS (_mta-sts.<domain>) & TLS-RPT (_smtp._tls.<domain>) transport security.
  7. BIMI (default._bimi.<domain>) and DNSSEC (DS record) presence.

Usage:
  python3 dns_email_surface_auditor.py --domain example.com --json dns_audit.json

Authorization Notice:
  Only assess domains you own or have written authorization to inspect.
"""

import argparse
import datetime
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SEVERITY_PENALTIES = {"critical": 25, "high": 15, "medium": 7, "low": 3, "info": 0}
DEFAULT_DKIM_SELECTORS = [
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "s1",
    "s2",
    "dkim",
    "mail",
    "mandrill",
    "sendgrid",
    "amazonses",
]


def _make_finding(
    fid: str,
    title: str,
    severity: str,
    asset: str,
    evidence: str,
    remediation: str,
    reference: str = "RFC 7208 / RFC 7489 / HKCERT Anti-Phishing",
) -> Dict[str, Any]:
    return {
        "id": fid,
        "title": title,
        "domain": "Email & DNS",
        "severity": severity,
        "asset": asset,
        "evidence": evidence,
        "remediation": remediation,
        "reference": reference,
    }


def _score_findings(findings: List[Dict[str, Any]]) -> Tuple[int, str]:
    score = 100
    has_crit = False
    has_high = False
    for f in findings:
        sev = f["severity"]
        score -= SEVERITY_PENALTIES.get(sev, 0)
        if sev == "critical":
            has_crit = True
        elif sev == "high":
            has_high = True
    score = max(0, score)
    if has_crit or score < 50:
        rating = "CRITICAL"
    elif has_high or score < 70:
        rating = "HIGH"
    elif score < 88:
        rating = "MODERATE"
    else:
        rating = "LOW"
    return score, rating


def _dns_query(name: str, rtype: str, timeout: int = 8, nameserver: Optional[str] = None) -> List[str]:
    dig_path = shutil.which("dig")
    if dig_path:
        try:
            cmd = [dig_path]
            if nameserver:
                cmd.append(f"@{nameserver.lstrip('@')}")
            cmd.extend(["+time=4", "+tries=1", "+short", rtype, name])
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            results = []
            for raw_line in proc.stdout.splitlines():
                line = raw_line.strip()
                if not line or line.startswith(";"):
                    continue
                if rtype == "TXT":
                    # Join split TXT quoted chunks on the same line
                    chunks = re.findall(r'"([^"]*)"', line)
                    results.append("".join(chunks) if chunks else line.strip('"'))
                else:
                    results.append(line)
            return results
        except Exception:
            return []

    nslookup_path = shutil.which("nslookup")
    if nslookup_path:
        try:
            proc = subprocess.run(
                [nslookup_path, f"-type={rtype}", name],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if rtype == "TXT":
                return re.findall(r'"([^"]+)"', proc.stdout)
            return [line.strip() for line in proc.stdout.splitlines() if name.lower() in line.lower()]
        except Exception:
            return []
    return []


def _count_spf_lookups(
    spf_record: str,
    visited: Optional[set] = None,
    depth: int = 0,
    budget: Optional[List[int]] = None,
    nameserver: Optional[str] = None,
) -> int:
    if visited is None:
        visited = set()
    if budget is None:
        budget = [20]  # Hard cap on recursive DNS queries to prevent amplification/loops
    if depth > 4 or budget[0] <= 0:
        return 0
    tokens = spf_record.split()
    lookups = 0
    for tok in tokens:
        if budget[0] <= 0:
            break
        t = tok.lstrip("+-~?").lower()
        if t.startswith(("include:", "a", "mx", "ptr", "exists:", "redirect=")):
            if t == "a" or t.startswith("a:") or t.startswith("a/"):
                lookups += 1
            elif t == "mx" or t.startswith("mx:") or t.startswith("mx/"):
                lookups += 1
            elif t.startswith("ptr") or t.startswith("exists:"):
                lookups += 1
            elif t.startswith("include:"):
                lookups += 1
                inc_domain = t.split(":", 1)[1]
                if inc_domain and inc_domain not in visited and budget[0] > 0:
                    visited.add(inc_domain)
                    budget[0] -= 1
                    sub_txts = [r for r in _dns_query(inc_domain, "TXT", nameserver=nameserver) if r.lower().startswith("v=spf1")]
                    if sub_txts:
                        lookups += _count_spf_lookups(sub_txts[0], visited, depth + 1, budget, nameserver=nameserver)
            elif t.startswith("redirect="):
                lookups += 1
                red_domain = t.split("=", 1)[1]
                if red_domain and red_domain not in visited and budget[0] > 0:
                    visited.add(red_domain)
                    budget[0] -= 1
                    sub_txts = [r for r in _dns_query(red_domain, "TXT", nameserver=nameserver) if r.lower().startswith("v=spf1")]
                    if sub_txts:
                        lookups += _count_spf_lookups(sub_txts[0], visited, depth + 1, budget, nameserver=nameserver)
    return lookups


def _fingerprint_mx(mx_records: List[str]) -> str:
    joined = " ".join(mx_records).lower()
    if "protection.outlook.com" in joined:
        return "Microsoft 365 (Exchange Online)"
    if "google.com" in joined or "googlemail.com" in joined:
        return "Google Workspace"
    if "pphosted.com" in joined:
        return "Proofpoint"
    if "mimecast.com" in joined:
        return "Mimecast"
    if "protonmail.ch" in joined:
        return "Proton Mail"
    if "zoho." in joined:
        return "Zoho Mail"
    return "Custom / Other" if mx_records else "None"


def run_dns_audit(
    domain: str,
    custom_dkim_selectors: Optional[List[str]] = None,
    nameserver: Optional[str] = None,
) -> Dict[str, Any]:
    clean_domain = (
        domain.strip()
        .lower()
        .removeprefix("https://")
        .removeprefix("http://")
        .split("/")[0]
        .split(":")[0]
    )
    findings: List[Dict[str, Any]] = []

    if not shutil.which("dig") and not shutil.which("nslookup"):
        return {
            "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "domain": clean_domain,
            "error": "Neither 'dig' nor 'nslookup' is available on PATH.",
            "score": 0,
            "risk_rating": "HIGH",
            "findings": [],
        }

    # 1. MX & Provider
    mx_records = _dns_query(clean_domain, "MX", nameserver=nameserver)
    mail_provider = _fingerprint_mx(mx_records)

    # 2. SPF
    root_txt = _dns_query(clean_domain, "TXT", nameserver=nameserver)
    spf_records = [r for r in root_txt if r.lower().startswith("v=spf1")]
    spf_info: Dict[str, Any] = {
        "records": spf_records,
        "dns_lookups": 0,
        "all_mechanism": None,
    }
    if not spf_records:
        findings.append(
            _make_finding(
                "DNS-SPF-001",
                "Missing SPF Record",
                "high",
                clean_domain,
                f"No TXT record starting with 'v=spf1' found on {clean_domain}.",
                "Publish a valid SPF TXT record authorizing only legitimate mail senders and ending with '-all' or '~all'.",
            )
        )
    else:
        if len(spf_records) > 1:
            findings.append(
                _make_finding(
                    "DNS-SPF-002",
                    "Multiple SPF Records Detected (PermError)",
                    "high",
                    clean_domain,
                    f"Found {len(spf_records)} SPF records on {clean_domain}. RFC 7208 permits only one.",
                    "Merge all SPF mechanisms into a single 'v=spf1 ...' TXT record.",
                )
            )
        spf = spf_records[0]
        m_all = re.search(r"([+\-~?]?all)\b", spf, re.IGNORECASE)
        all_mech = m_all.group(1).lower() if m_all else None
        spf_info["all_mechanism"] = all_mech
        if all_mech == "+all":
            findings.append(
                _make_finding(
                    "DNS-SPF-003",
                    "SPF Record Uses Permissive '+all' Qualifier",
                    "critical",
                    clean_domain,
                    f"SPF record contains '+all': {spf}",
                    "Immediately replace '+all' with '-all' (hardfail) or '~all' (softfail).",
                )
            )
        elif all_mech == "?all" or all_mech is None:
            findings.append(
                _make_finding(
                    "DNS-SPF-004",
                    "SPF Record Uses Neutral/Missing 'all' Qualifier",
                    "medium",
                    clean_domain,
                    f"SPF qualifier is {all_mech!r}: {spf}",
                    "End the SPF record with '-all' (or '~all' during migration).",
                )
            )

        lookups = _count_spf_lookups(spf, nameserver=nameserver)
        spf_info["dns_lookups"] = lookups
        if lookups > 10:
            findings.append(
                _make_finding(
                    "DNS-SPF-005",
                    f"SPF Exceeds RFC 7208 10-DNS-Lookup Limit ({lookups} lookups)",
                    "high",
                    clean_domain,
                    f"Recursive SPF lookup count is {lookups} (> 10), causing SPF PermError failures.",
                    "Flatten SPF includes, remove unused mail senders, or use an automated SPF flattening service.",
                )
            )

    # 3. DMARC
    dmarc_txt = _dns_query(f"_dmarc.{clean_domain}", "TXT", nameserver=nameserver)
    dmarc_records = [r for r in dmarc_txt if r.lower().startswith("v=dmarc1")]
    dmarc_info: Dict[str, Any] = {"record": dmarc_records[0] if dmarc_records else None, "tags": {}}
    if not dmarc_records:
        findings.append(
            _make_finding(
                "DNS-DMARC-001",
                "Missing DMARC Record",
                "high",
                f"_dmarc.{clean_domain}",
                f"No DMARC TXT record found at _dmarc.{clean_domain}.",
                f"Publish _dmarc.{clean_domain} TXT: 'v=DMARC1; p=quarantine; rua=mailto:dmarc@{clean_domain}; fo=1' and progress to p=reject.",
            )
        )
    else:
        dmarc = dmarc_records[0]
        tags = {}
        for part in dmarc.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                tags[k.strip().lower()] = v.strip()
        dmarc_info["tags"] = tags
        policy = tags.get("p", "").lower()
        if policy == "none":
            findings.append(
                _make_finding(
                    "DNS-DMARC-002",
                    "DMARC Policy Is Monitor-Only (p=none)",
                    "medium",
                    f"_dmarc.{clean_domain}",
                    f"DMARC record is set to p=none: {dmarc}",
                    "Review DMARC aggregate reports (rua) and migrate policy to p=quarantine and then p=reject.",
                )
            )
        if "rua" not in tags:
            findings.append(
                _make_finding(
                    "DNS-DMARC-003",
                    "DMARC Aggregate Reporting (rua) Not Configured",
                    "low",
                    f"_dmarc.{clean_domain}",
                    f"DMARC record has no 'rua=' URI: {dmarc}",
                    "Add 'rua=mailto:dmarc-reports@yourdomain' to gain visibility into spoofing attempts.",
                )
            )

    # 4. DKIM selector probe (politely paced)
    selectors = list(dict.fromkeys((custom_dkim_selectors or []) + DEFAULT_DKIM_SELECTORS))
    found_dkim: List[Dict[str, str]] = []
    for sel in selectors:
        time.sleep(0.08)
        rec = _dns_query(f"{sel}._domainkey.{clean_domain}", "TXT", nameserver=nameserver)
        dkim_hits = [r for r in rec if "v=dkim1" in r.lower() or "p=" in r.lower()]
        if dkim_hits:
            found_dkim.append({"selector": sel, "record_preview": dkim_hits[0][:96]})
    if not found_dkim:
        findings.append(
            _make_finding(
                "DNS-DKIM-001",
                "No Common DKIM Selectors Discovered",
                "info",
                clean_domain,
                f"Probed {len(selectors)} common selectors; none returned a DKIM TXT record.",
                "Verify active DKIM selector names with your mail provider (use --dkim-selectors) and ensure 2048-bit DKIM signing is enabled.",
            )
        )

    # 5. CAA
    caa_records = _dns_query(clean_domain, "CAA", nameserver=nameserver)
    if not caa_records:
        findings.append(
            _make_finding(
                "DNS-CAA-001",
                "No CAA Records Configured",
                "low",
                clean_domain,
                f"No CAA records found on {clean_domain}. Any public CA can issue certificates for this domain.",
                "Publish CAA records restricting certificate issuance to your authorized CA(s) (e.g., letsencrypt.org, digicert.com).",
                "RFC 8659 / Certificate Hygiene",
            )
        )

    # 6. MTA-STS & TLS-RPT
    mta_sts = _dns_query(f"_mta-sts.{clean_domain}", "TXT", nameserver=nameserver)
    tls_rpt = _dns_query(f"_smtp._tls.{clean_domain}", "TXT", nameserver=nameserver)
    if not any("v=stsv1" in r.lower() for r in mta_sts):
        findings.append(
            _make_finding(
                "DNS-SMTP-001",
                "MTA-STS Not Configured",
                "low",
                f"_mta-sts.{clean_domain}",
                "No valid _mta-sts TXT record found.",
                "Configure MTA-STS (_mta-sts TXT + policy file) to enforce TLS on inbound SMTP connections.",
                "RFC 8461",
            )
        )
    if not any("v=tlsrptv1" in r.lower() for r in tls_rpt):
        findings.append(
            _make_finding(
                "DNS-SMTP-002",
                "SMTP TLS-RPT Not Configured",
                "info",
                f"_smtp._tls.{clean_domain}",
                "No _smtp._tls TXT record found.",
                "Publish _smtp._tls TXT record (v=TLSRPTv1; rua=mailto:...) to receive SMTP TLS failure reports.",
                "RFC 8460",
            )
        )

    # 7. DNSSEC (DS record) & BIMI
    ds_records = _dns_query(clean_domain, "DS", nameserver=nameserver)
    bimi_records = _dns_query(f"default._bimi.{clean_domain}", "TXT", nameserver=nameserver)
    if not ds_records:
        findings.append(
            _make_finding(
                "DNS-SEC-001",
                "DNSSEC (DS Record) Not Detected",
                "low",
                clean_domain,
                f"No DS record returned for {clean_domain}.",
                "Enable DNSSEC at your authoritative DNS host and publish the DS record at your domain registrar.",
                "RFC 4033 / DNS Integrity",
            )
        )

    score, rating = _score_findings(findings)
    return {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "domain": clean_domain,
        "mx_records": mx_records,
        "mail_provider": mail_provider,
        "spf": spf_info,
        "dmarc": dmarc_info,
        "dkim_discovered": found_dkim,
        "caa_records": caa_records,
        "mta_sts": mta_sts,
        "tls_rpt": tls_rpt,
        "dnssec_ds": ds_records,
        "bimi": bimi_records,
        "score": score,
        "risk_rating": rating,
        "findings": findings,
    }


def format_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# HarbourShield Email & Domain Security Audit Report",
        "",
        f"- **Domain:** `{report.get('domain')}`",
        f"- **Generated (UTC):** `{report.get('generated_utc')}`",
        f"- **Security Score:** **{report.get('score', 0)} / 100** (`{report.get('risk_rating')}`)",
        f"- **Mail Provider:** `{report.get('mail_provider')}`",
        f"- **SPF Lookups:** `{report.get('spf', {}).get('dns_lookups', 0)} / 10`",
        f"- **DKIM Selectors Found:** `{len(report.get('dkim_discovered', []))}`",
        "",
        f"## Findings ({len(report.get('findings', []))})",
        "",
    ]
    if not report.get("findings"):
        lines.append("No email/DNS issues detected.")
    else:
        lines.append("| ID | Severity | Title | Remediation |")
        lines.append("| :--- | :---: | :--- | :--- |")
        for f in report["findings"]:
            lines.append(f"| `{f['id']}` | **{f['severity'].upper()}** | {f['title']} | {f['remediation']} |")
    return "\n".join(lines) + "\n"


def print_console(report: Dict[str, Any]) -> None:
    print("=" * 72)
    print("HarbourShield Advanced Email & Domain Surface Auditor (v2.0)")
    print("=" * 72)
    print(f"Domain        : {report.get('domain')}")
    print(f"Mail Provider : {report.get('mail_provider')}")
    print(f"Score / Risk  : {report.get('score')}/100 ({report.get('risk_rating')})")
    print(f"SPF Lookups   : {report.get('spf', {}).get('dns_lookups', 0)}/10 | All: {report.get('spf', {}).get('all_mechanism')}")
    print(f"DMARC Policy  : {report.get('dmarc', {}).get('tags', {}).get('p', 'MISSING')}")
    print(f"DKIM Found    : {[d['selector'] for d in report.get('dkim_discovered', [])]}")
    print(f"\nFindings ({len(report.get('findings', []))}):")
    for f in report.get("findings", []):
        print(f"  [{f['severity'].upper():8}] {f['id']} — {f['title']}")
        print(f"             Evidence   : {f['evidence']}")
        print(f"             Remediation: {f['remediation']}")
    print("=" * 72)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="HarbourShield Advanced Email & Domain Surface Auditor (zero-dependency, read-only)."
    )
    parser.add_argument("--domain", required=True, help="Authorized domain to inspect (e.g., example.com).")
    parser.add_argument(
        "--dkim-selectors",
        help="Comma-separated additional DKIM selectors to probe (e.g., s2026,mktg).",
    )
    parser.add_argument(
        "--nameserver",
        help="Optional DNS resolver IP/host to bypass stale local ISP cache (e.g., 1.1.1.1 or 8.8.8.8).",
    )
    parser.add_argument("--json", dest="json_out", help="Optional output path for JSON report.")
    parser.add_argument("--markdown", dest="md_out", help="Optional output path for Markdown report.")
    args = parser.parse_args()

    custom = [s.strip() for s in args.dkim_selectors.split(",") if s.strip()] if args.dkim_selectors else None
    report = run_dns_audit(args.domain, custom_dkim_selectors=custom, nameserver=args.nameserver)
    print_console(report)

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"Saved JSON report to {args.json_out}")
    if args.md_out:
        Path(args.md_out).write_text(format_markdown(report), encoding="utf-8")
        print(f"Saved Markdown report to {args.md_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
