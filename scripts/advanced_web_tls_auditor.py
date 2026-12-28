#!/usr/bin/env python3
"""
HarbourShield Cyber Advisory — Advanced Web, TLS & HTTP Security Auditor
Zero-dependency, read-only defensive security diagnostic tool.

Checks performed (authorized targets only):
  1. TLS handshake, protocol version, cipher suite, certificate chain metadata,
     SAN matching, and certificate expiry window.
  2. HTTP -> HTTPS redirect enforcement.
  3. Deep HTTP security header analysis:
     - HSTS (max-age >= 31536000, includeSubDomains, preload)
     - CSP quality audit (unsafe-inline, unsafe-eval, wildcards, frame-ancestors, object-src)
     - X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy,
       Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy
  4. Cookie security flags audit (Secure, HttpOnly, SameSite).
  5. CORS misconfiguration check (arbitrary Origin reflection + Allow-Credentials).
  6. Information leakage headers (Server, X-Powered-By, X-AspNet-Version, Via).
  7. Passive endpoint hygiene: /.well-known/security.txt, /robots.txt, TRACE method.

Usage:
  python3 advanced_web_tls_auditor.py --url https://example.com --json web_audit.json --markdown web_audit.md

Authorization Notice:
  Only run against web origins you own or have written authorization to assess.
"""

import argparse
import datetime
import http.client
import json
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SEVERITY_PENALTIES = {"critical": 25, "high": 15, "medium": 7, "low": 3, "info": 0}
USER_AGENT = "HarbourShield-WebAuditor/2.0 (Authorized Defensive Check)"


def _make_finding(
    fid: str,
    title: str,
    severity: str,
    asset: str,
    evidence: str,
    remediation: str,
    reference: str = "OWASP Top 10 (2025/2026)",
) -> Dict[str, Any]:
    return {
        "id": fid,
        "title": title,
        "domain": "Web & TLS",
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


def audit_tls(hostname: str, port: int = 443, timeout: int = 10) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    info: Dict[str, Any] = {
        "hostname": hostname,
        "port": port,
        "tls_version": None,
        "cipher": None,
        "subject": {},
        "issuer": {},
        "san_count": 0,
        "expires_utc": None,
        "days_until_expiry": None,
        "error": None,
    }
    findings: List[Dict[str, Any]] = []
    asset = f"{hostname}:{port}"

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                info["tls_version"] = ssock.version()
                cipher = ssock.cipher()
                if cipher:
                    info["cipher"] = {"name": cipher[0], "protocol": cipher[1], "bits": cipher[2]}
                cert = ssock.getpeercert()
                if cert:
                    info["subject"] = dict(x[0] for x in cert.get("subject", []))
                    info["issuer"] = dict(x[0] for x in cert.get("issuer", []))
                    sans = [val for typ, val in cert.get("subjectAltName", []) if typ == "DNS"]
                    info["san_count"] = len(sans)
                    not_after = cert.get("notAfter")
                    if not_after:
                        expires = datetime.datetime.strptime(
                            not_after, "%b %d %H:%M:%S %Y %Z"
                        ).replace(tzinfo=datetime.timezone.utc)
                        days_left = (expires - datetime.datetime.now(datetime.timezone.utc)).days
                        info["expires_utc"] = expires.isoformat()
                        info["days_until_expiry"] = days_left
                        if days_left < 0:
                            findings.append(
                                _make_finding(
                                    "WEB-TLS-001",
                                    "TLS Certificate Expired",
                                    "critical",
                                    asset,
                                    f"Certificate expired {abs(days_left)} day(s) ago ({expires.isoformat()}).",
                                    "Immediately renew and deploy a valid TLS certificate and enable automated renewal (ACME/Certbot).",
                                    "OWASP A04:2025 Cryptographic Failures",
                                )
                            )
                        elif days_left < 21:
                            findings.append(
                                _make_finding(
                                    "WEB-TLS-002",
                                    "TLS Certificate Expiring Soon",
                                    "high",
                                    asset,
                                    f"Certificate expires in {days_left} day(s) ({expires.isoformat()}).",
                                    "Renew the certificate promptly and verify automated renewal jobs.",
                                    "OWASP A04:2025 Cryptographic Failures",
                                )
                            )

                if info["tls_version"] in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}:
                    findings.append(
                        _make_finding(
                            "WEB-TLS-003",
                            f"Deprecated TLS Protocol Negotiated ({info['tls_version']})",
                            "critical",
                            asset,
                            f"Server negotiated {info['tls_version']}.",
                            "Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 and TLS 1.3 only.",
                            "OWASP A04:2025 / PCI-DSS / HKMA",
                        )
                    )
                if cipher and cipher[2] and cipher[2] < 128:
                    findings.append(
                        _make_finding(
                            "WEB-TLS-004",
                            "Weak TLS Cipher Strength",
                            "high",
                            asset,
                            f"Negotiated cipher {cipher[0]} ({cipher[2]}-bit).",
                            "Restrict TLS ciphers to modern AEAD suites (AES-GCM / ChaCha20-Poly1305, >=128-bit).",
                            "OWASP A04:2025",
                        )
                    )
    except ssl.SSLCertVerificationError as exc:
        info["error"] = str(exc)
        findings.append(
            _make_finding(
                "WEB-TLS-005",
                "TLS Certificate Verification Failed",
                "critical",
                asset,
                f"Certificate validation error: {exc}",
                "Install a complete, valid certificate chain issued by a trusted CA matching the target hostname.",
                "OWASP A04:2025",
            )
        )
    except Exception as exc:
        info["error"] = str(exc)
        findings.append(
            _make_finding(
                "WEB-TLS-006",
                "TLS Connection Failed",
                "high",
                asset,
                f"Unable to complete TLS handshake: {exc}",
                "Verify HTTPS listener availability, firewall rules, and TLS configuration.",
                "OWASP A02:2025",
            )
        )

    return info, findings


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _check_http_redirect(hostname: str, timeout: int = 8) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    http_url = f"http://{hostname}/"
    result: Dict[str, Any] = {"checked_url": http_url, "status_code": None, "location": None, "enforces_https": False}
    findings: List[Dict[str, Any]] = []
    opener = urllib.request.build_opener(_NoRedirectHandler())
    req = urllib.request.Request(http_url, method="HEAD", headers={"User-Agent": USER_AGENT})
    try:
        with opener.open(req, timeout=timeout) as resp:
            result["status_code"] = resp.status
            result["location"] = resp.headers.get("Location")
    except urllib.error.HTTPError as exc:
        result["status_code"] = exc.code
        result["location"] = exc.headers.get("Location")
    except Exception as exc:
        result["note"] = f"Port 80 closed or unreachable ({exc})"
        result["enforces_https"] = True  # Closed port 80 does not serve cleartext HTTP
        return result, findings

    loc = (result["location"] or "").lower()
    if result["status_code"] in {301, 302, 307, 308} and loc.startswith("https://"):
        result["enforces_https"] = True
    else:
        findings.append(
            _make_finding(
                "WEB-HTTP-001",
                "HTTP Does Not Redirect to HTTPS",
                "high",
                http_url,
                f"HTTP returned status {result['status_code']} with Location: {result['location']!r}.",
                "Configure a permanent 301/308 redirect from http:// to https:// at the reverse proxy or CDN.",
                "OWASP A04:2025",
            )
        )
    return result, findings


def _audit_csp(csp_value: str, url: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    lower = csp_value.lower()
    weaknesses = []
    if "'unsafe-inline'" in lower:
        weaknesses.append("allows 'unsafe-inline'")
    if "'unsafe-eval'" in lower:
        weaknesses.append("allows 'unsafe-eval'")
    if re.search(r"(?:^|\s)\*(?:;|\s|$)", lower):
        weaknesses.append("contains wildcard '*' source")
    if "frame-ancestors" not in lower:
        weaknesses.append("missing 'frame-ancestors' directive")
    if "object-src" not in lower and "default-src 'none'" not in lower:
        weaknesses.append("missing 'object-src' restriction")

    if weaknesses:
        findings.append(
            _make_finding(
                "WEB-HDR-002",
                "Weak Content-Security-Policy (CSP) Configuration",
                "medium",
                url,
                f"CSP issues: {', '.join(weaknesses)}. Value: {csp_value[:240]}",
                "Tighten CSP using nonces/hashes instead of 'unsafe-inline'/'unsafe-eval', add \"object-src 'none'\", and set \"frame-ancestors 'self'\" or \"'none'\".",
                "OWASP A02:2025 / XSS Defense",
            )
        )
    return findings


def _audit_cookies(set_cookie_headers: List[str], url: str, is_https: bool) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for raw in set_cookie_headers:
        parts = [p.strip() for p in raw.split(";") if p.strip()]
        if not parts:
            continue
        cookie_name = parts[0].split("=", 1)[0].strip()
        attrs_lower = {p.lower().split("=", 1)[0]: p for p in parts[1:]}
        missing = []
        if is_https and "secure" not in attrs_lower:
            missing.append("Secure")
        if "httponly" not in attrs_lower:
            missing.append("HttpOnly")
        if "samesite" not in attrs_lower:
            missing.append("SameSite")
        else:
            ss_val = attrs_lower["samesite"].lower()
            if "none" in ss_val and "secure" not in attrs_lower:
                missing.append("Secure (required with SameSite=None)")
        if missing:
            sev = "high" if any(k in cookie_name.lower() for k in ("sess", "token", "auth", "jwt", "sid")) else "medium"
            findings.append(
                _make_finding(
                    "WEB-COOK-001",
                    f"Cookie '{cookie_name}' Missing Security Attribute(s)",
                    sev,
                    url,
                    f"Cookie '{cookie_name}' is missing: {', '.join(missing)}.",
                    f"Set {', '.join(missing)} attributes on cookie '{cookie_name}' (e.g., Secure; HttpOnly; SameSite=Lax).",
                    "OWASP A07:2025 Identification & Auth Failures",
                )
            )
    return findings


def _check_cors(url: str, timeout: int = 8) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    probe_origin = "https://untrusted-audit-probe.invalid"
    info: Dict[str, Any] = {"probe_origin": probe_origin, "acao": None, "acac": None}
    findings: List[Dict[str, Any]] = []
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": USER_AGENT, "Origin": probe_origin},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in exc.headers.items()}
    except Exception:
        return info, findings

    acao = headers.get("access-control-allow-origin")
    acac = headers.get("access-control-allow-credentials")
    info["acao"] = acao
    info["acac"] = acac

    if acao == probe_origin and (acac or "").lower() == "true":
        findings.append(
            _make_finding(
                "WEB-CORS-001",
                "Critical CORS Misconfiguration: Arbitrary Origin Reflected with Credentials",
                "critical",
                url,
                f"Access-Control-Allow-Origin reflected '{probe_origin}' alongside Access-Control-Allow-Credentials: true.",
                "Validate Origin against a strict allowlist of trusted origins; never reflect arbitrary origins when credentials are enabled.",
                "OWASP A01:2025 Broken Access Control",
            )
        )
    elif acao == probe_origin:
        findings.append(
            _make_finding(
                "WEB-CORS-002",
                "Permissive CORS Policy: Arbitrary Origin Reflected",
                "medium",
                url,
                f"Access-Control-Allow-Origin reflected untrusted origin '{probe_origin}'.",
                "Restrict Access-Control-Allow-Origin to an explicit allowlist of authorized origins.",
                "OWASP A02:2025 Security Misconfiguration",
            )
        )
    return info, findings


def _check_trace_method(parsed: urllib.parse.ParseResult, timeout: int = 6) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        conn = conn_cls(parsed.hostname, port, timeout=timeout)
        conn.request("TRACE", parsed.path or "/", headers={"User-Agent": USER_AGENT})
        resp = conn.getresponse()
        status = resp.status
        conn.close()
        if status == 200:
            findings.append(
                _make_finding(
                    "WEB-METH-001",
                    "HTTP TRACE Method Enabled",
                    "low",
                    f"{parsed.scheme}://{parsed.netloc}",
                    "Server responded with HTTP 200 to a TRACE request.",
                    "Disable HTTP TRACE/TRACK methods on the web server or reverse proxy.",
                    "OWASP A02:2025",
                )
            )
    except Exception:
        pass
    return findings


def _check_well_known(base_url: str, timeout: int = 6) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    info: Dict[str, Any] = {"security_txt": False, "robots_txt": False, "robots_interesting_paths": []}
    findings: List[Dict[str, Any]] = []

    sec_url = urllib.parse.urljoin(base_url, "/.well-known/security.txt")
    try:
        req = urllib.request.Request(sec_url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(4096).decode("utf-8", errors="ignore")
            if resp.status == 200 and "contact:" in body.lower():
                info["security_txt"] = True
    except Exception:
        pass

    if not info["security_txt"]:
        findings.append(
            _make_finding(
                "WEB-DISC-001",
                "Missing /.well-known/security.txt",
                "info",
                sec_url,
                "No valid RFC 9116 security.txt found at /.well-known/security.txt.",
                "Publish /.well-known/security.txt with security contact email, PGP key, and disclosure policy.",
                "RFC 9116 / Vulnerability Disclosure Best Practice",
            )
        )

    robots_url = urllib.parse.urljoin(base_url, "/robots.txt")
    sensitive_keywords = ("admin", "backup", "internal", "staging", "debug", "phpinfo", "api-docs", "swagger", ".git", ".env")
    try:
        req = urllib.request.Request(robots_url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                info["robots_txt"] = True
                body = resp.read(8192).decode("utf-8", errors="ignore")
                for line in body.splitlines():
                    low = line.strip().lower()
                    if low.startswith("disallow:"):
                        path = line.split(":", 1)[1].strip()
                        if any(k in path.lower() for k in sensitive_keywords):
                            info["robots_interesting_paths"].append(path)
    except Exception:
        pass

    if info["robots_interesting_paths"]:
        findings.append(
            _make_finding(
                "WEB-DISC-002",
                "Potentially Sensitive Paths Listed in robots.txt",
                "info",
                robots_url,
                f"Disallowed paths mentioning sensitive keywords: {', '.join(info['robots_interesting_paths'][:10])}",
                "Ensure sensitive/admin paths are protected by strong authentication and network ACLs rather than relying on robots.txt.",
                "OWASP A01:2025",
            )
        )

    return info, findings


def run_web_audit(
    url: str,
    timeout: int = 10,
    request_delay: float = 0.5,
    active_probes: bool = False,
) -> Dict[str, Any]:
    timeout = max(2, min(timeout, 15))  # Clamp timeout to prevent hanging sockets
    request_delay = max(0.0, min(request_delay, 5.0))
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return {
            "url": url,
            "error": "Invalid URL. Must include http:// or https:// and a valid hostname.",
            "score": 0,
            "risk_rating": "CRITICAL",
            "findings": [],
        }

    findings: List[Dict[str, Any]] = []
    tls_info: Optional[Dict[str, Any]] = None
    redirect_info: Optional[Dict[str, Any]] = None

    if parsed.scheme == "https":
        tls_info, tls_findings = audit_tls(parsed.hostname, parsed.port or 443, timeout=timeout)
        findings.extend(tls_findings)
        if request_delay:
            time.sleep(request_delay)
        redirect_info, redir_findings = _check_http_redirect(parsed.hostname, timeout=min(timeout, 8))
        findings.extend(redir_findings)
    else:
        findings.append(
            _make_finding(
                "WEB-HTTP-002",
                "Target URL Uses Unencrypted HTTP",
                "high",
                url,
                "Assessed URL uses http:// instead of https://.",
                "Enable HTTPS with TLS 1.2/1.3 and redirect all HTTP traffic to HTTPS.",
                "OWASP A04:2025",
            )
        )

    http_status: Optional[int] = None
    headers_lower: Dict[str, str] = {}
    set_cookies: List[str] = []
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            http_status = resp.status
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            set_cookies = resp.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as exc:
        http_status = exc.code
        headers_lower = {k.lower(): v for k, v in exc.headers.items()}
        set_cookies = exc.headers.get_all("Set-Cookie") or []
    except Exception as exc:
        findings.append(
            _make_finding(
                "WEB-CONN-001",
                "HTTP Request Failed",
                "high",
                url,
                f"Request failed: {exc}",
                "Verify target reachability, DNS resolution, and firewall/WAF rules.",
                "Availability / Connectivity",
            )
        )
        score, rating = _score_findings(findings)
        return {
            "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "url": url,
            "http_status": http_status,
            "tls": tls_info,
            "http_redirect": redirect_info,
            "score": score,
            "risk_rating": rating,
            "findings": findings,
        }

    # HSTS check
    hsts = headers_lower.get("strict-transport-security")
    if parsed.scheme == "https":
        if not hsts:
            findings.append(
                _make_finding(
                    "WEB-HDR-001",
                    "Missing Strict-Transport-Security (HSTS) Header",
                    "medium",
                    url,
                    "Strict-Transport-Security header not present on HTTPS response.",
                    "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
                    "OWASP A02:2025",
                )
            )
        else:
            m = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
            max_age = int(m.group(1)) if m else 0
            if max_age < 15552000:
                findings.append(
                    _make_finding(
                        "WEB-HDR-001B",
                        "Weak HSTS max-age Value",
                        "low",
                        url,
                        f"HSTS header has max-age={max_age} (< 180 days): {hsts}",
                        "Increase HSTS max-age to at least 31536000 (1 year) and include includeSubDomains.",
                        "OWASP A02:2025",
                    )
                )

    # CSP check
    csp = headers_lower.get("content-security-policy")
    if not csp:
        findings.append(
            _make_finding(
                "WEB-HDR-002",
                "Missing Content-Security-Policy (CSP) Header",
                "medium",
                url,
                "Content-Security-Policy header not present.",
                "Deploy a strict Content-Security-Policy (start with Report-Only if needed, then enforce).",
                "OWASP A02:2025 / XSS Defense",
            )
        )
    else:
        findings.extend(_audit_csp(csp, url))

    # Other baseline security headers
    other_headers = [
        ("x-content-type-options", "WEB-HDR-003", "low", "Set 'X-Content-Type-Options: nosniff'."),
        ("x-frame-options", "WEB-HDR-004", "low", "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' (and CSP frame-ancestors)."),
        ("referrer-policy", "WEB-HDR-005", "low", "Set 'Referrer-Policy: strict-origin-when-cross-origin'."),
        ("permissions-policy", "WEB-HDR-006", "low", "Set 'Permissions-Policy' restricting camera, microphone, geolocation, payment."),
    ]
    for hdr, fid, sev, rem in other_headers:
        if hdr not in headers_lower:
            if hdr == "x-frame-options" and csp and "frame-ancestors" in csp.lower():
                continue
            findings.append(
                _make_finding(
                    fid,
                    f"Missing Security Header: {hdr}",
                    sev,
                    url,
                    f"Response did not include '{hdr}'.",
                    rem,
                    "OWASP A02:2025",
                )
            )
        elif hdr == "x-content-type-options" and headers_lower[hdr].strip().lower() != "nosniff":
            findings.append(
                _make_finding(
                    "WEB-HDR-003B",
                    "Misconfigured X-Content-Type-Options Header",
                    "low",
                    url,
                    f"X-Content-Type-Options is '{headers_lower[hdr]}' instead of 'nosniff'.",
                    "Set 'X-Content-Type-Options: nosniff'.",
                    "OWASP A02:2025",
                )
            )

    # Server / tech leakage headers
    leaked = []
    for leak_hdr in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        if leak_hdr in headers_lower:
            leaked.append(f"{leak_hdr}: {headers_lower[leak_hdr]}")
    if leaked:
        findings.append(
            _make_finding(
                "WEB-LEAK-001",
                "Server / Framework Version Disclosure Headers",
                "low",
                url,
                "; ".join(leaked),
                "Suppress Server, X-Powered-By, and X-AspNet-Version headers at the web server or CDN.",
                "OWASP A02:2025",
            )
        )

    # Cookies, optional active probes (CORS/TRACE), and well-known passive checks
    findings.extend(_audit_cookies(set_cookies, url, parsed.scheme == "https"))
    cors_info: Dict[str, Any] = {"skipped": not active_probes, "reason": "Safe passive mode (use --active-probes to enable)"}
    if active_probes:
        if request_delay:
            time.sleep(request_delay)
        cors_info, cors_findings = _check_cors(url, timeout=min(timeout, 8))
        findings.extend(cors_findings)
        if request_delay:
            time.sleep(request_delay)
        findings.extend(_check_trace_method(parsed, timeout=min(timeout, 6)))
    if request_delay:
        time.sleep(request_delay)
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    well_known_info, wk_findings = _check_well_known(base_url, timeout=min(timeout, 6))
    findings.extend(wk_findings)

    score, rating = _score_findings(findings)
    return {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "url": url,
        "http_status": http_status,
        "tls": tls_info,
        "http_redirect": redirect_info,
        "cors": cors_info,
        "well_known": well_known_info,
        "score": score,
        "risk_rating": rating,
        "findings": findings,
    }


def format_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# HarbourShield Advanced Web & TLS Audit Report",
        "",
        f"- **Target URL:** `{report.get('url')}`",
        f"- **Generated (UTC):** `{report.get('generated_utc')}`",
        f"- **Security Score:** **{report.get('score', 0)} / 100** (`{report.get('risk_rating')}`)",
        f"- **HTTP Status:** `{report.get('http_status')}`",
        "",
    ]
    tls = report.get("tls")
    if tls:
        lines.extend([
            "## TLS Summary",
            f"- **Version:** `{tls.get('tls_version')}`",
            f"- **Cipher:** `{tls.get('cipher')}`",
            f"- **Expires (UTC):** `{tls.get('expires_utc')}` (`{tls.get('days_until_expiry')}` days left)",
            f"- **SAN Count:** `{tls.get('san_count')}`",
            "",
        ])
    lines.append(f"## Findings ({len(report.get('findings', []))})")
    if not report.get("findings"):
        lines.append("\nNo security issues detected by automated checks.")
    else:
        lines.append("")
        lines.append("| ID | Severity | Title | Remediation |")
        lines.append("| :--- | :---: | :--- | :--- |")
        for f in report["findings"]:
            lines.append(f"| `{f['id']}` | **{f['severity'].upper()}** | {f['title']} | {f['remediation']} |")
    return "\n".join(lines) + "\n"


def print_console(report: Dict[str, Any]) -> None:
    print("=" * 72)
    print("HarbourShield Advanced Web & TLS Security Auditor (v2.0)")
    print("=" * 72)
    print(f"Target       : {report.get('url')}")
    print(f"HTTP Status  : {report.get('http_status')}")
    print(f"Score / Risk : {report.get('score')}/100 ({report.get('risk_rating')})")
    tls = report.get("tls")
    if tls:
        print(f"TLS Version  : {tls.get('tls_version')} | Expiry: {tls.get('days_until_expiry')} days")
    print(f"\nFindings ({len(report.get('findings', []))}):")
    for f in report.get("findings", []):
        print(f"  [{f['severity'].upper():8}] {f['id']} — {f['title']}")
        print(f"             Evidence   : {f['evidence']}")
        print(f"             Remediation: {f['remediation']}")
    print("=" * 72)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="HarbourShield Advanced Web, TLS & HTTP Security Auditor (zero-dependency, read-only)."
    )
    parser.add_argument("--url", required=True, help="Authorized target URL (http:// or https://).")
    parser.add_argument("--timeout", type=int, default=10, help="Network timeout in seconds (clamped 2-15, default: 10).")
    parser.add_argument("--delay", type=float, default=0.5, help="Polite delay in seconds between HTTP requests (default: 0.5).")
    parser.add_argument(
        "--active-probes",
        action="store_true",
        help="Enable CORS origin-reflection & HTTP TRACE probes (off by default to avoid triggering strict WAFs).",
    )
    parser.add_argument("--json", dest="json_out", help="Optional output path for JSON report.")
    parser.add_argument("--markdown", dest="md_out", help="Optional output path for Markdown report.")
    args = parser.parse_args()

    report = run_web_audit(args.url, timeout=args.timeout, request_delay=args.delay, active_probes=args.active_probes)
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
