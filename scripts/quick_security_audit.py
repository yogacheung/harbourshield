#!/usr/bin/env python3
"""
HarbourShield Cyber Advisory — Quick Security Baseline Audit (Public Edition)
Zero-dependency, read-only defensive starter script for:
  1. HTTP security headers & TLS certificate expiry check (--url)
  2. Email anti-spoofing DNS check: SPF & DMARC (--domain)
  3. Local repository secret & .env hygiene scan (--path)

Usage:
  python3 quick_security_audit.py --url https://example.com --domain example.com --path .

Authorization Notice:
  Only run --url or --domain checks against assets you own or are authorized to assess.
"""

import argparse
import datetime
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

SECURITY_HEADERS = {
    "strict-transport-security": "Enforces HTTPS and prevents downgrade attacks.",
    "content-security-policy": "Mitigates XSS and unauthorized script execution.",
    "x-content-type-options": "Prevents MIME-type sniffing (set to 'nosniff').",
    "x-frame-options": "Protects against clickjacking (or use CSP frame-ancestors).",
    "referrer-policy": "Controls sensitive URL data leaked in Referer headers.",
    "permissions-policy": "Restricts browser features (camera, mic, geolocation).",
}

SECRET_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b")),
    ("Generic Secret Assignment", re.compile(
        r"(?i)\b(?:api_key|apikey|secret_key|access_token|db_password|password)\s*[:=]\s*['\"][A-Za-z0-9_\-/.+=]{12,}['\"]"
    )),
]

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "vendor"
}
MAX_FILE_BYTES = 512 * 1024  # 512 KB per file to keep scan fast


def check_tls(hostname: str, port: int = 443) -> Dict[str, Any]:
    result: Dict[str, Any] = {"hostname": hostname, "port": port, "status": "ok", "issues": []}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                result["tls_version"] = ssock.version()
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                if not_after:
                    expires = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=datetime.timezone.utc
                    )
                    days_left = (expires - datetime.datetime.now(datetime.timezone.utc)).days
                    result["expires_utc"] = expires.isoformat()
                    result["days_until_expiry"] = days_left
                    if days_left < 0:
                        result["status"] = "critical"
                        result["issues"].append("TLS certificate is EXPIRED.")
                    elif days_left < 21:
                        result["status"] = "warning"
                        result["issues"].append(f"TLS certificate expires soon ({days_left} days left).")
                if result.get("tls_version") in {"TLSv1", "TLSv1.1"}:
                    result["status"] = "critical"
                    result["issues"].append(f"Deprecated TLS version negotiated: {result['tls_version']}.")
    except Exception as exc:
        result["status"] = "error"
        result["issues"].append(f"TLS check failed: {exc}")
    return result


def check_url_headers(url: str) -> Dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return {"url": url, "status": "error", "issues": ["Invalid URL. Include http:// or https://"]}

    report: Dict[str, Any] = {
        "url": url,
        "status": "ok",
        "http_status": None,
        "present_headers": [],
        "missing_headers": [],
        "leaked_headers": [],
        "tls": None,
        "issues": [],
    }

    if parsed.scheme == "https":
        report["tls"] = check_tls(parsed.hostname, parsed.port or 443)
    else:
        report["status"] = "warning"
        report["issues"].append("URL uses plain HTTP instead of HTTPS.")

    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "HarbourShield-BaselineCheck/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            report["http_status"] = resp.status
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        report["http_status"] = exc.code
        headers_lower = {k.lower(): v for k, v in exc.headers.items()}
    except Exception as exc:
        report["status"] = "error"
        report["issues"].append(f"HTTP request failed: {exc}")
        return report

    for header, advice in SECURITY_HEADERS.items():
        if header in headers_lower:
            report["present_headers"].append(header)
        else:
            report["missing_headers"].append({"header": header, "advice": advice})

    for leak_hdr in ("server", "x-powered-by", "x-aspnet-version"):
        if leak_hdr in headers_lower:
            report["leaked_headers"].append(f"{leak_hdr}: {headers_lower[leak_hdr]}")

    if report["missing_headers"]:
        report["status"] = "warning"
        report["issues"].append(f"Missing {len(report['missing_headers'])} recommended security header(s).")
    if report["leaked_headers"]:
        report["issues"].append("Server/framework version headers exposed; consider suppressing them.")

    return report


def _query_txt_records(name: str) -> List[str]:
    dig_path = shutil.which("dig")
    if dig_path:
        proc = subprocess.run(
            [dig_path, "+short", "TXT", name],
            capture_output=True, text=True, timeout=8, check=False
        )
        return [line.strip().strip('"') for line in proc.stdout.splitlines() if line.strip()]

    nslookup_path = shutil.which("nslookup")
    if nslookup_path:
        proc = subprocess.run(
            [nslookup_path, "-type=TXT", name],
            capture_output=True, text=True, timeout=8, check=False
        )
        return re.findall(r'"([^"]+)"', proc.stdout)

    return []


def check_email_dns(domain: str) -> Dict[str, Any]:
    domain = domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    report: Dict[str, Any] = {
        "domain": domain,
        "status": "ok",
        "spf": None,
        "dmarc": None,
        "issues": [],
    }
    if not shutil.which("dig") and not shutil.which("nslookup"):
        report["status"] = "skipped"
        report["issues"].append("Neither 'dig' nor 'nslookup' is available on PATH.")
        return report

    root_txt = _query_txt_records(domain)
    spf_records = [r for r in root_txt if r.lower().startswith("v=spf1")]
    if spf_records:
        report["spf"] = spf_records[0]
        if "+all" in spf_records[0].lower():
            report["status"] = "critical"
            report["issues"].append("SPF uses '+all' (allows anyone to spoof your domain).")
    else:
        report["status"] = "warning"
        report["issues"].append("No SPF record found.")

    dmarc_txt = _query_txt_records(f"_dmarc.{domain}")
    dmarc_records = [r for r in dmarc_txt if r.lower().startswith("v=dmarc1")]
    if dmarc_records:
        report["dmarc"] = dmarc_records[0]
        if "p=none" in dmarc_records[0].lower():
            report["status"] = "warning"
            report["issues"].append("DMARC is in monitor-only mode (p=none). Plan migration to p=quarantine or p=reject.")
    else:
        report["status"] = "warning"
        report["issues"].append("No DMARC record found at _dmarc." + domain)

    return report


def scan_local_repo(target_path: str) -> Dict[str, Any]:
    root = Path(target_path).resolve()
    report: Dict[str, Any] = {
        "path": str(root),
        "status": "ok",
        "files_scanned": 0,
        "env_files_found": [],
        "potential_secrets": [],
        "issues": [],
    }
    if not root.exists():
        report["status"] = "error"
        report["issues"].append(f"Path does not exist: {root}")
        return report

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            rel = str(fpath.relative_to(root))

            if fname == ".env" or (fname.startswith(".env.") and not fname.endswith(".example")):
                report["env_files_found"].append(rel)

            try:
                if fpath.stat().st_size > MAX_FILE_BYTES:
                    continue
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            report["files_scanned"] += 1
            for line_no, line in enumerate(content.splitlines(), start=1):
                for label, pattern in SECRET_PATTERNS:
                    if pattern.search(line):
                        report["potential_secrets"].append({
                            "file": rel,
                            "line": line_no,
                            "type": label,
                        })

    if report["env_files_found"]:
        report["status"] = "warning"
        report["issues"].append(f"Found {len(report['env_files_found'])} .env file(s) — ensure they are gitignored.")
    if report["potential_secrets"]:
        report["status"] = "critical"
        report["issues"].append(f"Found {len(report['potential_secrets'])} potential hardcoded secret(s).")

    return report


def print_summary(results: Dict[str, Any]) -> None:
    print("=" * 68)
    print("HarbourShield Quick Security Baseline Audit (Public Edition)")
    print("=" * 68)

    if "web" in results:
        w = results["web"]
        print(f"\n[WEB & TLS] {w['url']}  (Status: {w['status'].upper()})")
        if w.get("http_status"):
            print(f"  HTTP Status     : {w['http_status']}")
        if w.get("tls"):
            t = w["tls"]
            print(f"  TLS Version     : {t.get('tls_version', 'N/A')}")
            if "days_until_expiry" in t:
                print(f"  Cert Expiry     : {t['days_until_expiry']} days left ({t.get('expires_utc')})")
            for issue in t.get("issues", []):
                print(f"  ! TLS Issue     : {issue}")
        print(f"  Headers Present : {len(w.get('present_headers', []))}/{len(SECURITY_HEADERS)}")
        for m in w.get("missing_headers", []):
            print(f"  - Missing       : {m['header']} ({m['advice']})")
        for l in w.get("leaked_headers", []):
            print(f"  ! Info Leak     : {l}")

    if "dns" in results:
        d = results["dns"]
        print(f"\n[EMAIL DNS] {d['domain']}  (Status: {d['status'].upper()})")
        print(f"  SPF             : {d.get('spf') or 'MISSING'}")
        print(f"  DMARC           : {d.get('dmarc') or 'MISSING'}")
        for issue in d.get("issues", []):
            print(f"  ! DNS Issue     : {issue}")

    if "repo" in results:
        r = results["repo"]
        print(f"\n[LOCAL REPO] {r['path']}  (Status: {r['status'].upper()})")
        print(f"  Files Scanned   : {r['files_scanned']}")
        print(f"  .env Files      : {len(r['env_files_found'])}")
        for ef in r["env_files_found"][:10]:
            print(f"  - .env          : {ef}")
        print(f"  Secret Matches  : {len(r['potential_secrets'])}")
        for s in r["potential_secrets"][:15]:
            print(f"  ! Potential Key : {s['file']}:{s['line']} [{s['type']}]")

    print("\n" + "=" * 68)
    print("Note: Baseline checks only. For full penetration testing or compliance,")
    print("contact HarbourShield Cyber Advisory: cybersecurity@z-one.com.hk")
    print("=" * 68)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="HarbourShield Quick Security Baseline Audit (read-only, zero-dependency)."
    )
    parser.add_argument("--url", help="Authorized HTTPS/HTTP URL to check headers & TLS.")
    parser.add_argument("--domain", help="Authorized domain to check SPF & DMARC DNS records.")
    parser.add_argument("--path", help="Local directory path to scan for .env files & hardcoded secrets.")
    parser.add_argument("--json", dest="json_out", help="Optional file path to save JSON report.")
    args = parser.parse_args()

    if not any([args.url, args.domain, args.path]):
        parser.print_help()
        return 1

    results: Dict[str, Any] = {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    if args.url:
        results["web"] = check_url_headers(args.url)
    if args.domain:
        results["dns"] = check_email_dns(args.domain)
    if args.path:
        results["repo"] = scan_local_repo(args.path)

    print_summary(results)

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(results, indent=2), encoding="utf-8")
        print(f"Saved JSON report to {args.json_out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
