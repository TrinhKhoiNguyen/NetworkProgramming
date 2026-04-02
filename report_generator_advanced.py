"""
Advanced Security Assessment Report Generator
Tạo comprehensive reports từ real scan data, không phải AI reasoning
"""

import json
import sys
from datetime import datetime
from typing import Dict, Any, List
from pathlib import Path
from urllib.parse import urlparse
import os

# Disable OpenTelemetry-based telemetry by default to avoid slowdowns/timeouts
# in environments without outbound network access.
# To re-enable: set `HKII_ENABLE_CREWAI_TELEMETRY=1` in your environment.
if os.getenv("HKII_ENABLE_CREWAI_TELEMETRY") != "1":
    os.environ.setdefault("OTEL_SDK_DISABLED", "true")

from tools import (
    validate_target, dns_lookup, dns_comprehensive, port_scan,
    http_header_analysis, technology_detection, whois_lookup,
    ssl_tls_analysis, url_vulnerability_scan, common_endpoints_check,
    subdomain_enumeration, spf_dmarc_check, waf_detection,
    osint_github_search, authentication_check, idor_detection,
    command_injection_check, logging_audit_check, exception_handling_check
)


class SecurityAssessmentCollector:
    """Collect real security assessment data"""

    def __init__(self, target: str):
        self.target = target
        self.parsed_url, self.base_url, self.http_url, self.domain = self._normalize_target(target)
        self.url = target
        self.findings = {
            "reconnaissance": {},
            "vulnerability": {},
            "security_posture": {}
        }
        self.scan_metadata = {
            "timestamp": datetime.now().isoformat(),
            "target": target,
            "domain": self.domain
        }

    def _normalize_target(self, target: str):
        """Normalize target into parsed_url, base_url, http_url (no fragment), domain."""
        normalized = target.strip()
        if not normalized.startswith(("http://", "https://")):
            normalized = f"http://{normalized}"

        parsed = urlparse(normalized)
        domain = parsed.hostname or self._extract_domain(target)
        base_url = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else normalized
        path = parsed.path if parsed.path else "/"
        http_url = f"{base_url}{path}"
        return parsed, base_url, http_url, domain

    def _extract_domain(self, target: str) -> str:
        """Extract domain from URL/target"""
        # Remove protocol
        if target.startswith(('http://', 'https://')):
            target = target.split('//')[1].split('/')[0]
        # Remove port and fragment
        target = target.split(':')[0].split('#')[0]
        return target

    def collect_reconnaissance_data(self) -> Dict[str, Any]:
        """Phase 1: Collect reconnaissance data"""
        print("\n[*] Collecting Reconnaissance Data...")
        recon = {}

        # 1. DNS Lookup
        print("  [+] Performing DNS lookup...")
        recon["dns_lookup"] = dns_lookup(self.domain)

        # 2. Comprehensive DNS
        print("  [+] Performing comprehensive DNS enumeration...")
        recon["dns_comprehensive"] = dns_comprehensive(self.domain)

        # 3. Port Scanning
        print("  [+] Scanning ports...")
        ports = [80, 443, 22, 3306, 5432, 8080, 3000]
        if self.parsed_url.port:
            ports.insert(0, int(self.parsed_url.port))
        ports = list(dict.fromkeys(ports))
        recon["port_scan"] = port_scan(self.domain, ports=",".join(str(p) for p in ports))

        # 4. HTTP Headers
        print("  [+] Analyzing HTTP headers...")
        recon["http_headers"] = http_header_analysis(self.http_url)

        # 5. Technology Detection
        print("  [+] Detecting technologies...")
        recon["technology"] = technology_detection(self.http_url)

        # 6. WHOIS Lookup
        print("  [+] Performing WHOIS lookup...")
        recon["whois"] = whois_lookup(self.domain)

        # 7. Subdomain Enumeration
        print("  [+] Enumerating subdomains...")
        recon["subdomains"] = subdomain_enumeration(self.domain)

        # 8. SPF/DMARC Check
        print("  [+] Checking SPF/DMARC records...")
        recon["spf_dmarc"] = spf_dmarc_check(self.domain)

        # 9. WAF Detection
        print("  [+] Detecting WAF...")
        recon["waf"] = waf_detection(self.http_url)

        self.findings["reconnaissance"] = recon
        return recon

    def collect_vulnerability_data(self) -> Dict[str, Any]:
        """Phase 2: Collect vulnerability assessment data"""
        print("\n[*] Collecting Vulnerability Data...")
        vulns = {}

        # 1. SSL/TLS Analysis
        print("  [+] Analyzing SSL/TLS...")
        # ssl_tls_analysis expects a host/ip, not a full URL.
        vulns["ssl_tls"] = ssl_tls_analysis(self.domain)

        # 2. URL Vulnerability Scan
        print("  [+] Scanning for vulnerabilities...")
        vulns["url_scan"] = url_vulnerability_scan(self.http_url)

        # 3. Common Endpoints Check
        print("  [+] Checking common endpoints...")
        vulns["endpoints"] = common_endpoints_check(self.base_url)

        # 4. Authentication Check
        print("  [+] Checking authentication...")
        vulns["authentication"] = authentication_check(self.http_url)

        # 5. IDOR Detection
        print("  [+] Detecting IDOR vulnerabilities...")
        vulns["idor"] = idor_detection(self.http_url)

        # 6. Command Injection Check
        print("  [+] Checking for command injection...")
        vulns["command_injection"] = command_injection_check(self.http_url)

        # 7. Logging Audit
        print("  [+] Auditing logging mechanisms...")
        vulns["logging"] = logging_audit_check(self.http_url)

        # 8. Exception Handling
        print("  [+] Checking exception handling...")
        vulns["exception_handling"] = exception_handling_check(self.http_url)

        # 9. OSINT GitHub Search
        print("  [+] Searching GitHub for exposed code...")
        vulns["github_osint"] = osint_github_search(self.domain)

        self.findings["vulnerability"] = vulns
        return vulns

    def analyze_security_posture(self) -> Dict[str, Any]:
        """Analyze overall security posture"""
        print("\n[*] Analyzing Security Posture...")
        posture = {}

        recon = self.findings.get("reconnaissance", {})
        vulns = self.findings.get("vulnerability", {})

        # Extract key metrics
        posture["infrastructure"] = {
            "dns_configured": bool(recon.get("dns_lookup", {}).get("status") == "success"),
            "mail_servers": len(recon.get("dns_lookup", {}).get("mx_records", [])),
            "has_whois": bool(recon.get("whois", {}).get("status") == "success"),
            "waf_detected": bool(recon.get("waf", {}).get("waf_detected") is True)
        }

        posture["web_security"] = {
            "ssl_enabled": bool(
                (self.parsed_url.scheme == "https")
                and (vulns.get("ssl_tls", {}).get("status") == "success")
            ),
            "security_headers": self._count_security_headers(recon.get("http_headers", {})),
            "technologies_detected": bool(recon.get("technology", {}).get("status") == "success")
        }

        def _norm_sev(value: str) -> str:
            sev = str(value or "MEDIUM").upper()
            if sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
                return sev
            return "MEDIUM"

        # Count severities across all tools that emit structured issues.
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

        def _count_items(items: List[Dict[str, Any]]):
            for item in items or []:
                sev = _norm_sev(item.get("severity", "MEDIUM"))
                severity_counts[sev] += 1

        # URL heuristic scan
        _count_items(((vulns.get("url_scan", {}) or {}).get("vulnerabilities")) or [])

        # Auth/Access control/Injection/Monitoring/Exception tools
        _count_items(((vulns.get("authentication", {}) or {}).get("issues")) or [])
        _count_items(((vulns.get("idor", {}) or {}).get("issues")) or [])
        _count_items(((vulns.get("command_injection", {}) or {}).get("issues")) or [])
        _count_items(((vulns.get("logging", {}) or {}).get("issues")) or [])
        _count_items(((vulns.get("exception_handling", {}) or {}).get("issues")) or [])

        # Exposed endpoints (these are not vulnerabilities per se, but should count as findings)
        _count_items(((vulns.get("endpoints", {}) or {}).get("accessible_endpoints")) or [])

        # Email security issues
        _count_items(((recon.get("spf_dmarc", {}) or {}).get("vulnerabilities")) or [])

        # SSL/TLS issues don't carry severity per-item; map to MEDIUM if issues exist.
        ssl = vulns.get("ssl_tls", {}) or {}
        if ssl.get("status") == "error":
            severity_counts["HIGH"] += 1
        elif (ssl.get("security_issues") or []):
            severity_counts["MEDIUM"] += 1

        posture["vulnerabilities"] = {
            "critical_count": severity_counts["CRITICAL"],
            "high_count": severity_counts["HIGH"],
            "medium_count": severity_counts["MEDIUM"],
            "low_count": severity_counts["LOW"],
        }

        self.findings["security_posture"] = posture
        return posture

    def _generate_table_of_contents(self) -> str:
        """Generate table of contents"""
        return """## 📑 Table of Contents

1. [Executive Summary](#executive-summary)
2. [Attack Surface Analysis](#attack-surface-analysis)
3. [Reconnaissance Findings](#reconnaissance-findings)
   - DNS Information
   - Port Scanning Results
   - Technology Stack
   - Email Security
4. [Vulnerability Assessment](#vulnerability-assessment-results)
   - SSL/TLS Analysis
   - Authentication Security
   - Common Endpoints
   - IDOR Detection
5. [OWASP Top 10 Mapping](#owasp-top-10-mapping)
6. [GitHub OSINT Analysis](#github-osint-analysis)
7. [Security Posture](#security-posture-analysis)
8. [Detailed Technical Findings](#detailed-technical-findings)
9. [Compliance & Standards](#compliance--standards)
10. [Security Recommendations](#security-recommendations)
11. [Appendix](#appendix)

---"""

    def _generate_attack_surface_analysis(self) -> str:
        """Generate attack surface analysis"""
        recon = self.findings["findings"].get("reconnaissance", {})
        vulns = self.findings["findings"].get("vulnerability", {})

        section = """## 🎯 Attack Surface Analysis

This section analyzes the exposed attack surface of the target application.

### Network Attack Surface
"""

        # Analyze open ports
        ps = recon.get("port_scan", {}) or {}
        open_ports = ps.get("open_ports", []) or []
        closed_ports = ps.get("closed_ports", []) or []

        section += f"""
**Port Analysis:**
- Total ports scanned: {len(open_ports) + len(closed_ports)}
- Open ports: {len(open_ports)}
- Closed/Filtered ports: {len(closed_ports)}

"""

        if open_ports:
            section += "**Exposed Services:**\n"
            port_services = {
                21: "FTP",
                22: "SSH",
                23: "Telnet",
                25: "SMTP",
                80: "HTTP",
                443: "HTTPS",
                3306: "MySQL",
                5432: "PostgreSQL",
                8080: "HTTP-Alt",
                3000: "Node.js/Dev Server",
                8443: "HTTPS-Alt",
                27017: "MongoDB"
            }
            for port in open_ports:
                service = port_services.get(port, "Unknown")
                risk = "🔴 HIGH" if port in [21, 23, 3306, 5432, 27017] else "🟡 MEDIUM" if port in [22, 8080] else "🟢 LOW"
                section += f"- Port {port} ({service}) - Risk: {risk}\n"
        else:
            section += "[+] No open ports detected in scan (all common ports filtered/closed)\n"

        # DNS Attack Surface
        dns_comp = recon.get("dns_comprehensive", {}) or {}
        records = dns_comp.get("records", {}) or {}

        section += """
### DNS Attack Surface
"""

        section += f"""
**DNS Records Exposed:**
- A Records: {len(records.get('A', []) or [])}
- MX Records: {len(records.get('MX', []) or [])}
- NS Records: {len(records.get('NS', []) or [])}
- TXT Records: {len(records.get('TXT', []) or [])}
"""

        # Subdomain exposure
        subdomains = recon.get("subdomains", {}) or {}
        subdomain_count = subdomains.get("total_subdomains_found", 0)

        section += f"""
**Subdomain Exposure:**
- Discovered subdomains: {subdomain_count}
- Attack surface expansion: {'🔴 High' if subdomain_count > 10 else '🟡 Medium' if subdomain_count > 3 else '🟢 Low'}
"""

        # Web application surface
        endpoints = vulns.get("endpoints", {}) or {}
        accessible = endpoints.get("accessible_endpoints", []) or []

        section += f"""
### Web Application Attack Surface

**Accessible Endpoints:**
- Endpoints discovered: {len(accessible)}
- Potential entry points for attacks
"""

        if accessible:
            section += "\n**High-Value Targets:**\n"
            for ep in accessible[:10]:
                endpoint = ep.get("endpoint", "")
                severity = ep.get("severity", "LOW")
                section += f"- `{endpoint}` (Severity: {severity})\n"

        # GitHub exposure
        github = vulns.get("github_osint", {}) or {}
        repo_count = github.get("repositories_found", 0)

        section += f"""
### Information Disclosure (OSINT)

**GitHub Exposure:**
- Public repositories mentioning target: {repo_count}
- Risk of leaked credentials/keys: {'🔴 HIGH' if repo_count > 5 else '🟡 MEDIUM' if repo_count > 0 else '🟢 LOW'}
"""

        # Overall attack surface rating
        surface_score = 0
        if len(open_ports) > 0:
            surface_score += 20
        if subdomain_count > 5:
            surface_score += 15
        if len(accessible) > 10:
            surface_score += 25
        if repo_count > 5:
            surface_score += 20

        section += f"""
### Overall Attack Surface Rating

**Score: {surface_score}/100**

**Rating: {'🔴 CRITICAL - Large attack surface' if surface_score >= 60 else '🟠 HIGH - Significant exposure' if surface_score >= 40 else '🟡 MEDIUM - Moderate exposure' if surface_score >= 20 else '🟢 LOW - Minimal exposure'}**

---"""

        return section

    def _generate_owasp_mapping(self) -> str:
        """Generate OWASP Top 10 2025 mapping"""
        recon = self.findings["findings"].get("reconnaissance", {})
        vulns = self.findings["findings"].get("vulnerability", {})

        section = """## 🛡️ OWASP Top 10 Mapping

This section maps discovered vulnerabilities to the OWASP Top 10 2025 framework.

### Coverage Summary

| OWASP Category | Findings | Severity | Status |
|----------------|----------|----------|--------|
"""

        owasp_categories = {
            "A01:2025": {"name": "Broken Access Control", "findings": [], "max_severity": "INFO"},
            "A02:2025": {"name": "Cryptographic Failures", "findings": [], "max_severity": "INFO"},
            "A03:2025": {"name": "Injection", "findings": [], "max_severity": "INFO"},
            "A04:2025": {"name": "Insecure Design", "findings": [], "max_severity": "INFO"},
            "A05:2025": {"name": "Security Misconfiguration", "findings": [], "max_severity": "INFO"},
            "A06:2025": {"name": "Vulnerable Components", "findings": [], "max_severity": "INFO"},
            "A07:2025": {"name": "Authentication Failures", "findings": [], "max_severity": "INFO"},
            "A08:2025": {"name": "Software/Data Integrity", "findings": [], "max_severity": "INFO"},
            "A09:2025": {"name": "Logging/Monitoring Failures", "findings": [], "max_severity": "INFO"},
            "A10:2025": {"name": "SSRF", "findings": [], "max_severity": "INFO"},
        }

        # Collect findings
        # A01: IDOR
        idor = vulns.get("idor", {}) or {}
        for issue in idor.get("issues", []) or []:
            owasp_categories["A01:2025"]["findings"].append(issue)
            owasp_categories["A01:2025"]["max_severity"] = self._compare_severity(
                owasp_categories["A01:2025"]["max_severity"], issue.get("severity", "INFO")
            )

        # A02: SSL/TLS
        ssl = vulns.get("ssl_tls", {}) or {}
        if ssl.get("status") == "error" or ssl.get("security_issues"):
            owasp_categories["A02:2025"]["findings"].append({
                "type": "SSL/TLS Issues",
                "severity": "HIGH" if ssl.get("status") == "error" else "MEDIUM",
                "description": ssl.get("error") or "SSL/TLS security issues detected"
            })
            owasp_categories["A02:2025"]["max_severity"] = "HIGH" if ssl.get("status") == "error" else "MEDIUM"

        # A05: Security Headers
        headers = recon.get("http_headers", {}) or {}
        for issue in headers.get("security_issues", []) or []:
            owasp_categories["A05:2025"]["findings"].append({
                "type": "Missing Security Headers",
                "severity": "MEDIUM",
                "description": issue
            })
            owasp_categories["A05:2025"]["max_severity"] = "MEDIUM"

        # Email security (SPF/DMARC) - A05
        spf_dmarc = recon.get("spf_dmarc", {}) or {}
        for vuln in spf_dmarc.get("vulnerabilities", []) or []:
            owasp_categories["A05:2025"]["findings"].append(vuln)
            owasp_categories["A05:2025"]["max_severity"] = self._compare_severity(
                owasp_categories["A05:2025"]["max_severity"], vuln.get("severity", "INFO")
            )

        # A07: Authentication
        auth = vulns.get("authentication", {}) or {}
        for issue in auth.get("issues", []) or []:
            owasp_categories["A07:2025"]["findings"].append(issue)
            owasp_categories["A07:2025"]["max_severity"] = self._compare_severity(
                owasp_categories["A07:2025"]["max_severity"], issue.get("severity", "INFO")
            )

        # A09: Logging
        logging_data = vulns.get("logging", {}) or {}
        for issue in logging_data.get("issues", []) or []:
            if issue.get("severity") != "INFO":
                owasp_categories["A09:2025"]["findings"].append(issue)
                owasp_categories["A09:2025"]["max_severity"] = self._compare_severity(
                    owasp_categories["A09:2025"]["max_severity"], issue.get("severity", "INFO")
                )

        # Generate table
        for code, data in owasp_categories.items():
            name = data["name"]
            finding_count = len(data["findings"])
            severity = data["max_severity"]
            status_icon = "🔴" if severity in ["CRITICAL", "HIGH"] else "🟡" if severity == "MEDIUM" else "🟢" if severity == "LOW" else "[o]"
            status = "Found issue" if finding_count > 0 else "No issues"
            section += f"| {code} {name} | {finding_count} | {severity} | {status_icon} {status} |\n"

        section += "\n### Detailed OWASP Findings\n"

        for code, data in owasp_categories.items():
            if data["findings"]:
                section += f"\n#### {code}: {data['name']}\n\n"
                for finding in data["findings"]:
                    severity_icon = "🔴" if finding.get("severity") in ["CRITICAL", "HIGH"] else "🟡" if finding.get("severity") == "MEDIUM" else "🟢"
                    section += f"- {severity_icon} **[{finding.get('severity', 'INFO')}]** {finding.get('type', 'Issue')}\n"
                    section += f"  - {finding.get('description', 'No description')}\n"

        section += "\n---"
        return section

    def _generate_github_analysis(self) -> str:
        """Generate detailed GitHub OSINT analysis"""
        vulns = self.findings["findings"].get("vulnerability", {})
        github = vulns.get("github_osint", {}) or {}

        section = """## 🔍 GitHub OSINT Analysis

### Overview
"""

        repo_count = github.get("repositories_found", 0)
        repos = github.get("repositories", []) or []

        if repo_count == 0:
            section += "[+] **No public repositories found mentioning this target**\n\n"
            section += "This is a positive finding - no obvious information leakage via GitHub.\n"
            return section + "\n---"

        section += f"""
**Total Repositories Found:** {repo_count}

**Risk Assessment:** {'🔴 HIGH RISK - Many repos expose target details' if repo_count > 10 else '🟡 MEDIUM RISK - Some exposure' if repo_count > 3 else '🟢 LOW RISK - Minimal exposure'}

### Repository Analysis
"""

        # Group by owner
        owners = {}
        for repo in repos:
            owner = repo.get("owner", "Unknown")
            if owner not in owners:
                owners[owner] = []
            owners[owner].append(repo)

        # Deduplicate repos
        unique_repos = {}
        for repo in repos:
            repo_id = f"{repo.get('owner')}/{repo.get('name')}"
            if repo_id not in unique_repos:
                unique_repos[repo_id] = repo

        section += f"\n**Unique Repositories:** {len(unique_repos)}\n"
        section += f"**Unique Owners:** {len(owners)}\n\n"

        section += "### Top Repositories by Stars\n\n"
        sorted_repos = sorted(unique_repos.values(), key=lambda x: x.get("stars", 0), reverse=True)

        for i, repo in enumerate(sorted_repos[:10], 1):
            name = repo.get("name", "Unknown")
            url = repo.get("url", "#")
            desc = repo.get("description", "No description")
            stars = repo.get("stars", 0)
            lang = repo.get("language") or "Not specified"
            owner = repo.get("owner", "Unknown")

            section += f"""
{i}. **{name}** by `{owner}`
   - 🔗 URL: {url}
   - ⭐ Stars: {stars}
   - 💻 Language: {lang}
   - 📝 Description: {desc}
"""

        section += """
### Security Implications

**Potential Risks:**
1. **Leaked Credentials:** Repositories may contain API keys, passwords, or tokens
2. **Architecture Exposure:** Code may reveal system design and vulnerabilities
3. **Attack Vectors:** Disclosed bugs and issues can guide attackers
4. **Social Engineering:** Contributor information can be used for targeted attacks

**Recommendations:**
- Review each repository for sensitive information
- Search for hardcoded credentials (API keys, passwords, tokens)
- Check commit history for accidentally committed secrets
- Contact repository owners to remove sensitive content if found
- Monitor repositories for future updates

---"""
        return section

    def _generate_compliance_section(self) -> str:
        """Generate compliance and standards section"""
        posture = self.findings["findings"].get("security_posture", {})
        recon = self.findings["findings"].get("reconnaissance", {})

        section = """## [+] Compliance & Standards

### Security Framework Compliance

#### OWASP ASVS (Application Security Verification Standard)
"""

        web = posture.get("web_security", {})
        # Recompute from raw HTTP headers to avoid stale/inconsistent schema.
        headers_count = self._count_security_headers(recon.get("http_headers", {}))

        section += f"""
- **V1: Architecture** - Basic review completed [+]
- **V2: Authentication** - Tested for common issues [+]
- **V3: Session Management** - Headers analyzed [+]
- **V9: Communications** - SSL/TLS: {'[+] Compliant' if web.get('ssl_enabled') else '[x] Non-compliant'}
- **V10: Malicious Code** - GitHub scan completed [+]
- **V14: Configuration** - Security headers: {'[+] Compliant' if headers_count >= 4 else '[!] Partial' if headers_count >= 2 else '[x] Non-compliant'}
"""

        section += """
#### PCI DSS (Payment Card Industry Data Security Standard)
"""

        ssl_enabled = web.get("ssl_enabled")
        waf_detected = posture.get("infrastructure", {}).get("waf_detected")

        pci_items = {
            "Req 4: Encrypt transmission of cardholder data": "[+] Pass" if ssl_enabled else "[x] Fail",
            "Req 6: Develop secure systems": "[!] Partial - Review needed",
            "Req 10: Track and monitor access": "[!] Partial - Logging checked",
            "Req 11: Test security systems": "[+] Pass - Assessment conducted",
        }

        for req, status in pci_items.items():
            section += f"- **{req}:** {status}\n"

        section += """
#### GDPR (General Data Protection Regulation)
"""

        gdpr_items = {
            "Art 32: Security of Processing": "[!] Partial" if not ssl_enabled else "[+] Compliant",
            "Art 33: Breach Notification": "[!] Unknown - Logging review needed",
            "Art 25: Data Protection by Design": "[!] Partial compliance",
        }

        for art, status in gdpr_items.items():
            section += f"- **{art}:** {status}\n"

        section += """
### Industry Best Practices

#### CIS Controls
"""

        section += f"""
- **Control 3: Data Protection** - Encryption: {'[+]' if ssl_enabled else '[x]'}
- **Control 9: Email Security** - SPF/DMARC: {'[x] Missing' if not recon.get('spf_dmarc', {}).get('email_security', {}).get('spf', {}).get('exists') else '[+] Configured'}
- **Control 13: Network Monitoring** - WAF: {'[+] Detected' if waf_detected else '[x] Not found'}
- **Control 16: Application Security** - Assessment completed [+]
"""

        section += """
---"""
        return section

    def _compare_severity(self, sev1: str, sev2: str) -> str:
        """Compare two severity levels and return the higher one"""
        severity_order = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        level1 = severity_order.get(sev1.upper(), 0)
        level2 = severity_order.get(sev2.upper(), 0)
        return sev1 if level1 >= level2 else sev2

    def _count_security_headers(self, headers_data: Dict) -> int:
        """Count security headers in response"""
        if not headers_data or headers_data.get("status") != "success":
            return 0
        headers = headers_data.get("headers", {})
        headers_lower = {str(k).lower(): v for k, v in headers.items()}
        security_headers = [
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
            "strict-transport-security",
            "x-xss-protection"
        ]
        count = sum(1 for h in security_headers if h in headers_lower)
        return count

    def get_all_findings(self) -> Dict[str, Any]:
        """Get all collected findings"""
        return {
            "metadata": self.scan_metadata,
            "findings": self.findings
        }


class DetailedReportGenerator:
    """Generate professional detailed reports"""

    def __init__(self, collector: SecurityAssessmentCollector):
        self.collector = collector
        self.findings = collector.get_all_findings()

    def _compare_severity(self, sev1: str, sev2: str) -> str:
        """Compare two severity levels and return the higher one"""
        severity_order = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        level1 = severity_order.get(sev1.upper(), 0)
        level2 = severity_order.get(sev2.upper(), 0)
        return sev1 if level1 >= level2 else sev2

    def _count_security_headers_from_map(self, headers: Dict[str, Any]) -> int:
        """Count common security headers from an HTTP header dictionary."""
        if not isinstance(headers, dict):
            return 0

        headers_lower = {str(k).lower() for k in headers.keys()}
        security_headers = {
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
            "strict-transport-security",
            "x-xss-protection",
        }
        return sum(1 for h in security_headers if h in headers_lower)

    def _normalize_security_headers_count(self, web_security: Dict[str, Any]) -> int:
        """Return a stable integer count even if security_headers uses mixed schemas."""
        if not isinstance(web_security, dict):
            return 0

        value = web_security.get("security_headers", 0)

        if isinstance(value, bool):
            return int(value)
        if isinstance(value, (int, float)):
            return int(value)
        if isinstance(value, str):
            try:
                return int(float(value.strip()))
            except (ValueError, TypeError):
                return 0

        if isinstance(value, dict):
            count_value = value.get("count")
            if isinstance(count_value, (int, float)):
                return int(count_value)
            if isinstance(count_value, str):
                try:
                    return int(float(count_value.strip()))
                except (ValueError, TypeError):
                    pass

            present = value.get("present")
            if isinstance(present, list):
                return len(present)

            missing_headers = value.get("missing_headers")
            if isinstance(missing_headers, list):
                return max(0, 5 - len(missing_headers))

            headers_map = value.get("headers")
            if isinstance(headers_map, dict):
                return self._count_security_headers_from_map(headers_map)

            nested_value = value.get("security_headers")
            if nested_value is not value and isinstance(nested_value, (dict, int, float, str, bool)):
                return self._normalize_security_headers_count({"security_headers": nested_value})

            return self._count_security_headers_from_map(value)

        return 0

    def generate_markdown_report(self) -> str:
        """Generate detailed markdown report"""
        report_parts = []

        # Header
        report_parts.append(self._generate_header())

        # Executive Summary
        report_parts.append(self._generate_executive_summary())

        # Table of Contents
        report_parts.append(self._generate_table_of_contents())

        # Attack Surface Analysis
        report_parts.append(self._generate_attack_surface_analysis())

        # Reconnaissance Section
        report_parts.append(self._generate_reconnaissance_section())

        # Vulnerability Section
        report_parts.append(self._generate_vulnerability_section())

        # OWASP Top 10 Mapping
        report_parts.append(self._generate_owasp_mapping())

        # GitHub OSINT Analysis
        report_parts.append(self._generate_github_analysis())

        # Security Posture Section
        report_parts.append(self._generate_posture_section())

        # Detailed Findings (human-readable analysis; raw JSON is saved separately)
        report_parts.append(self._generate_detailed_findings())

        # Compliance & Standards
        report_parts.append(self._generate_compliance_section())

        # Recommendations
        report_parts.append(self._generate_recommendations())

        # Appendix
        report_parts.append(self._generate_appendix())

        return "\n\n".join(report_parts)

    def _generate_table_of_contents(self) -> str:
        """Generate table of contents."""
        return """## 📑 Table of Contents

1. [Executive Summary](#executive-summary)
2. [Attack Surface Analysis](#-attack-surface-analysis)
3. [Reconnaissance Findings](#-reconnaissance-findings)
4. [Vulnerability Assessment](#-vulnerability-assessment-results)
5. [OWASP Top 10 Mapping](#-owasp-top-10-mapping)
6. [GitHub OSINT Analysis](#-github-osint-analysis)
7. [Security Posture](#security-posture-analysis)
8. [Detailed Technical Findings](#detailed-technical-findings)
9. [Compliance & Standards](#-compliance--standards)
10. [Security Recommendations](#-security-recommendations)
11. [Appendix](#-appendix)

---"""

    def _generate_attack_surface_analysis(self) -> str:
        """Generate attack surface analysis from collected findings."""
        recon = (self.findings.get("findings") or {}).get("reconnaissance", {}) or {}
        vulns = (self.findings.get("findings") or {}).get("vulnerability", {}) or {}

        section = """## 🎯 Attack Surface Analysis

This section analyzes the exposed attack surface of the target application.

### Network Attack Surface
"""

        ps = recon.get("port_scan", {}) or {}
        open_ports = ps.get("open_ports", []) or []
        closed_ports = ps.get("closed_ports", []) or []
        filtered_ports = ps.get("filtered_ports", []) or []

        section += f"""
**Port Analysis:**
- Total ports scanned: {len(open_ports) + len(closed_ports) + len(filtered_ports)}
- Open ports: {len(open_ports)}
- Closed ports: {len(closed_ports)}
- Filtered ports: {len(filtered_ports)}

"""

        if open_ports:
            section += "**Exposed Services (heuristic):**\n"
            port_services = {
                21: "FTP",
                22: "SSH",
                23: "Telnet",
                25: "SMTP",
                80: "HTTP",
                443: "HTTPS",
                3306: "MySQL",
                5432: "PostgreSQL",
                8080: "HTTP-Alt",
                3000: "Node.js/Dev Server",
                8443: "HTTPS-Alt",
                27017: "MongoDB",
            }
            for port in open_ports:
                service = port_services.get(int(port), "Unknown")
                if int(port) in [23, 27017]:
                    risk = "🔴 CRITICAL"
                elif int(port) in [21, 3306, 5432]:
                    risk = "🔴 HIGH"
                elif int(port) in [22, 8080, 3000]:
                    risk = "🟡 MEDIUM"
                else:
                    risk = "🟢 LOW"
                section += f"- Port {port} ({service}) - Risk: {risk}\n"
        else:
            section += "[+] No open ports detected in the scanned list.\n"

        # DNS Attack Surface
        dns_comp = recon.get("dns_comprehensive", {}) or {}
        records = dns_comp.get("records", {}) or {}
        section += """

### DNS Attack Surface
"""
        section += f"""
**DNS Records Exposed:**
- A Records: {len(records.get('A', []) or [])}
- MX Records: {len(records.get('MX', []) or [])}
- NS Records: {len(records.get('NS', []) or [])}
- TXT Records: {len(records.get('TXT', []) or [])}
"""

        # Subdomain exposure
        subdomains = recon.get("subdomains", {}) or {}
        subdomain_count = int(subdomains.get("total_subdomains_found", 0) or 0)
        section += f"""

**Subdomain Exposure:**
- Discovered subdomains: {subdomain_count}
- Attack surface expansion: {'🔴 High' if subdomain_count > 10 else '🟡 Medium' if subdomain_count > 3 else '🟢 Low'}
"""

        # Web application surface
        endpoints = vulns.get("endpoints", {}) or {}
        accessible = endpoints.get("accessible_endpoints", []) or []
        section += f"""

### Web Application Attack Surface

**Accessible Endpoints (heuristic):**
- Endpoints discovered: {len(accessible)}
"""
        if accessible:
            section += "\n**High-Value Targets (first 10):**\n"
            for ep in accessible[:10]:
                endpoint = ep.get("endpoint", "")
                severity = ep.get("severity", "LOW")
                section += f"- `{endpoint}` (Severity: {severity})\n"

        # GitHub exposure
        github = vulns.get("github_osint", {}) or {}
        repo_count = int(github.get("repositories_found", 0) or 0)
        section += f"""

### Information Disclosure (OSINT)

**GitHub Exposure:**
- Public repositories mentioning target: {repo_count}
- Risk of leaked credentials/keys: {'🔴 HIGH' if repo_count > 5 else '🟡 MEDIUM' if repo_count > 0 else '🟢 LOW'}
"""

        # Overall attack surface rating (simple heuristic)
        surface_score = 0
        if len(open_ports) > 0:
            surface_score += 20
        if subdomain_count > 5:
            surface_score += 15
        if len(accessible) > 10:
            surface_score += 25
        if repo_count > 5:
            surface_score += 20
        surface_score = min(surface_score, 100)

        rating = (
            "🔴 CRITICAL - Large attack surface" if surface_score >= 60
            else "🟠 HIGH - Significant exposure" if surface_score >= 40
            else "🟡 MEDIUM - Moderate exposure" if surface_score >= 20
            else "🟢 LOW - Minimal exposure"
        )

        section += f"""

### Overall Attack Surface Rating

**Score: {surface_score}/100**

**Rating: {rating}**

---"""
        return section

    def _generate_owasp_mapping(self) -> str:
        """Map observed findings to OWASP Top 10:2025 categories."""
        recon = (self.findings.get("findings") or {}).get("reconnaissance", {}) or {}
        vulns = (self.findings.get("findings") or {}).get("vulnerability", {}) or {}

        section = """## 🛡️ OWASP Top 10 Mapping

This section maps discovered signals to the OWASP Top 10 2025 framework.

### Coverage Summary

| OWASP Category | Findings | Severity | Status |
|----------------|----------|----------|--------|
"""

        owasp_categories = {
            "A01:2025": {"name": "Broken Access Control", "findings": [], "max_severity": "INFO"},
            "A02:2025": {"name": "Cryptographic Failures", "findings": [], "max_severity": "INFO"},
            "A03:2025": {"name": "Injection", "findings": [], "max_severity": "INFO"},
            "A04:2025": {"name": "Insecure Design", "findings": [], "max_severity": "INFO"},
            "A05:2025": {"name": "Security Misconfiguration", "findings": [], "max_severity": "INFO"},
            "A06:2025": {"name": "Vulnerable Components", "findings": [], "max_severity": "INFO"},
            "A07:2025": {"name": "Authentication Failures", "findings": [], "max_severity": "INFO"},
            "A08:2025": {"name": "Software/Data Integrity", "findings": [], "max_severity": "INFO"},
            "A09:2025": {"name": "Logging/Monitoring Failures", "findings": [], "max_severity": "INFO"},
            "A10:2025": {"name": "Mishandling of Exceptional Conditions", "findings": [], "max_severity": "INFO"},
        }

        # A01: IDOR
        idor = vulns.get("idor", {}) or {}
        for issue in idor.get("issues", []) or []:
            if issue.get("severity") == "INFO":
                continue
            owasp_categories["A01:2025"]["findings"].append(issue)
            owasp_categories["A01:2025"]["max_severity"] = self._compare_severity(
                owasp_categories["A01:2025"]["max_severity"], issue.get("severity", "INFO")
            )

        # A02: SSL/TLS
        ssl = vulns.get("ssl_tls", {}) or {}
        if ssl.get("status") == "error" or (ssl.get("security_issues") or []):
            owasp_categories["A02:2025"]["findings"].append({
                "type": "SSL/TLS Issues",
                "severity": "HIGH" if ssl.get("status") == "error" else "MEDIUM",
                "description": ssl.get("error") or "SSL/TLS security issues detected",
            })
            owasp_categories["A02:2025"]["max_severity"] = "HIGH" if ssl.get("status") == "error" else "MEDIUM"

        # A03/A05: Injection-ish signals (from URL scan and command injection tool)
        url_scan = vulns.get("url_scan", {}) or {}
        for finding in url_scan.get("vulnerabilities", []) or []:
            vtype = str(finding.get("type", "")).lower()
            sev = finding.get("severity", "INFO")
            if "sql" in vtype or "xss" in vtype or "csrf" in vtype or "injection" in vtype:
                owasp_categories["A03:2025"]["findings"].append(finding)
                owasp_categories["A03:2025"]["max_severity"] = self._compare_severity(
                    owasp_categories["A03:2025"]["max_severity"], sev
                )
            if "security" in vtype or "header" in vtype:
                owasp_categories["A05:2025"]["findings"].append(finding)
                owasp_categories["A05:2025"]["max_severity"] = self._compare_severity(
                    owasp_categories["A05:2025"]["max_severity"], sev
                )

        cmd_inj = vulns.get("command_injection", {}) or {}
        for issue in cmd_inj.get("issues", []) or []:
            if issue.get("severity") == "INFO":
                continue
            owasp_categories["A03:2025"]["findings"].append(issue)
            owasp_categories["A03:2025"]["max_severity"] = self._compare_severity(
                owasp_categories["A03:2025"]["max_severity"], issue.get("severity", "INFO")
            )

        # A05: Security headers and email security
        headers = recon.get("http_headers", {}) or {}
        for issue in headers.get("security_issues", []) or []:
            owasp_categories["A05:2025"]["findings"].append({
                "type": "Security Header / Info Exposure",
                "severity": "MEDIUM",
                "description": str(issue),
            })
            owasp_categories["A05:2025"]["max_severity"] = self._compare_severity(
                owasp_categories["A05:2025"]["max_severity"], "MEDIUM"
            )

        spf_dmarc = recon.get("spf_dmarc", {}) or {}
        for vuln in spf_dmarc.get("vulnerabilities", []) or []:
            owasp_categories["A05:2025"]["findings"].append(vuln)
            owasp_categories["A05:2025"]["max_severity"] = self._compare_severity(
                owasp_categories["A05:2025"]["max_severity"], vuln.get("severity", "INFO")
            )

        # A07: Authentication
        auth = vulns.get("authentication", {}) or {}
        for issue in auth.get("issues", []) or []:
            if issue.get("severity") == "INFO":
                continue
            owasp_categories["A07:2025"]["findings"].append(issue)
            owasp_categories["A07:2025"]["max_severity"] = self._compare_severity(
                owasp_categories["A07:2025"]["max_severity"], issue.get("severity", "INFO")
            )

        # A09: Logging
        logging_data = vulns.get("logging", {}) or {}
        for issue in logging_data.get("issues", []) or []:
            if issue.get("severity") == "INFO":
                continue
            owasp_categories["A09:2025"]["findings"].append(issue)
            owasp_categories["A09:2025"]["max_severity"] = self._compare_severity(
                owasp_categories["A09:2025"]["max_severity"], issue.get("severity", "INFO")
            )

        # A10: Exception handling
        exc = vulns.get("exception_handling", {}) or {}
        for issue in exc.get("issues", []) or []:
            if issue.get("severity") == "INFO":
                continue
            owasp_categories["A10:2025"]["findings"].append(issue)
            owasp_categories["A10:2025"]["max_severity"] = self._compare_severity(
                owasp_categories["A10:2025"]["max_severity"], issue.get("severity", "INFO")
            )

        # Render summary table
        for code, data in owasp_categories.items():
            name = data["name"]
            finding_count = len(data["findings"])
            severity = data["max_severity"]
            status_icon = "🔴" if severity in ["CRITICAL", "HIGH"] else "🟡" if severity == "MEDIUM" else "🟢" if severity == "LOW" else "[o]"
            status = "Found issue" if finding_count > 0 else "No issues"
            section += f"| {code} {name} | {finding_count} | {severity} | {status_icon} {status} |\n"

        section += "\n### Detailed OWASP Findings\n"
        for code, data in owasp_categories.items():
            if not data["findings"]:
                continue
            section += f"\n#### {code}: {data['name']}\n\n"
            for finding in data["findings"]:
                sev = finding.get("severity", "INFO")
                severity_icon = "🔴" if sev in ["CRITICAL", "HIGH"] else "🟡" if sev == "MEDIUM" else "🟢" if sev == "LOW" else "[o]"
                section += f"- {severity_icon} **[{sev}]** {finding.get('type', 'Issue')}\n"
                section += f"  - {finding.get('description', 'No description')}\n"

        section += "\n---"
        return section

    def _generate_github_analysis(self) -> str:
        """Generate GitHub OSINT analysis section."""
        vulns = (self.findings.get("findings") or {}).get("vulnerability", {}) or {}
        github = vulns.get("github_osint", {}) or {}

        section = """## 🔍 GitHub OSINT Analysis

### Overview
"""

        repo_count = int(github.get("repositories_found", 0) or 0)
        repos = github.get("repositories", []) or []

        if repo_count == 0:
            section += "[+] **No public repositories found mentioning this target**\n\n"
            section += "This is a positive finding - no obvious information leakage via GitHub.\n"
            return section + "\n---"

        section += f"""
**Total Repositories Found:** {repo_count}

**Risk Assessment:** {'🔴 HIGH RISK - Many repos expose target details' if repo_count > 10 else '🟡 MEDIUM RISK - Some exposure' if repo_count > 3 else '🟢 LOW RISK - Minimal exposure'}

### Repository Highlights
"""

        # Deduplicate repos (best effort)
        unique_repos = {}
        for repo in repos:
            rid = f"{repo.get('owner')}/{repo.get('name')}"
            unique_repos.setdefault(rid, repo)

        sorted_repos = sorted(unique_repos.values(), key=lambda x: x.get("stars", 0) or 0, reverse=True)
        for i, repo in enumerate(sorted_repos[:10], 1):
            name = repo.get("name", "Unknown")
            url = repo.get("url", "#")
            desc = repo.get("description", "No description")
            stars = repo.get("stars", 0)
            lang = repo.get("language") or "Not specified"
            owner = repo.get("owner", "Unknown")
            section += f"""
{i}. **{name}** by `{owner}`
   - 🔗 URL: {url}
   - ⭐ Stars: {stars}
   - 💻 Language: {lang}
   - 📝 Description: {desc}
"""

        section += """

### Recommendations

- Review repositories for hardcoded secrets (API keys, passwords, tokens)
- Check commit history for accidentally committed credentials
- If sensitive content is found, rotate credentials and request removal

---"""
        return section

    def _generate_compliance_section(self) -> str:
        """Generate compliance and standards section (high-level)."""
        posture = (self.findings.get("findings") or {}).get("security_posture", {}) or {}
        recon = (self.findings.get("findings") or {}).get("reconnaissance", {}) or {}

        section = """## [+] Compliance & Standards

### Security Framework Compliance

#### OWASP ASVS (Application Security Verification Standard)
"""

        web = posture.get("web_security", {}) or {}
        headers_count = self._normalize_security_headers_count(web)

        section += f"""
- **V1: Architecture** - Basic review completed [+]
- **V2: Authentication** - Tested for common issues [+]
- **V3: Session Management** - Headers analyzed [+]
- **V9: Communications** - SSL/TLS: {'[+] Compliant' if web.get('ssl_enabled') else '[x] Non-compliant'}
- **V10: Malicious Code** - GitHub scan completed [+]
- **V14: Configuration** - Security headers: {'[+] Compliant' if headers_count >= 4 else '[!] Partial' if headers_count >= 2 else '[x] Non-compliant'}
"""

        section += """
#### CIS Controls (Selected)
"""
        infra = posture.get("infrastructure", {}) or {}
        waf_detected = bool(infra.get("waf_detected"))

        # Safely extract SPF exists value
        try:
            spf_data = recon.get("spf_dmarc", {})
            if isinstance(spf_data, dict):
                email_security = spf_data.get("email_security", {})
                if isinstance(email_security, dict):
                    spf = email_security.get("spf", {})
                    if isinstance(spf, dict):
                        spf_exists = bool(spf.get("exists", False))
                    else:
                        spf_exists = False
                else:
                    spf_exists = False
            else:
                spf_exists = False
        except (AttributeError, TypeError):
            spf_exists = False

        section += f"""
- **Control 3: Data Protection** - Encryption: {'[+]' if web.get('ssl_enabled') else '[x]'}
- **Control 9: Email Security** - SPF: {'[+] Configured' if spf_exists else '[x] Missing'}
- **Control 13: Network Monitoring** - WAF: {'[+] Detected' if waf_detected else '[x] Not found'}

---"""
        return section

    def _generate_header(self) -> str:
        """Generate report header"""
        metadata = self.findings["metadata"]
        return f"""# Web Security Assessment Report

**Target:** {metadata["target"]}
**Domain:** {metadata["domain"]}
**Assessment Date:** {metadata["timestamp"]}
**Report Generated:** {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}"""

    def _calculate_risk_score(self) -> dict:
        """Calculate overall risk score based on findings"""
        posture = self.findings["findings"].get("security_posture", {})
        recon = self.findings["findings"].get("reconnaissance", {})
        vulns = self.findings["findings"].get("vulnerability", {})

        risk_score = 0
        max_score = 100
        findings_list = []

        # Infrastructure risks (20 points)
        infra = posture.get("infrastructure", {})
        if not infra.get("waf_detected"):
            risk_score += 5
            findings_list.append("No WAF detected (+5 risk)")
        if not infra.get("has_whois"):
            risk_score += 3
            findings_list.append("No WHOIS data (+3 risk)")

        # Web security risks (30 points)
        web = posture.get("web_security", {})
        headers_count = self._normalize_security_headers_count(web)
        if not web.get("ssl_enabled"):
            risk_score += 15
            findings_list.append("SSL/TLS not enabled (+15 risk)")
        if headers_count < 3:
            risk_score += 10
            findings_list.append(f"Missing security headers ({headers_count}/5) (+10 risk)")

        # Email security risks (10 points)
        spf_dmarc = recon.get("spf_dmarc", {})
        email_vulns = spf_dmarc.get("vulnerabilities", [])
        risk_score += len(email_vulns) * 5
        if email_vulns:
            findings_list.append(f"Email security issues: {len(email_vulns)} (+{len(email_vulns)*5} risk)")

        # Finding counts (40 points)
        v = posture.get("vulnerabilities", {})
        risk_score += int(v.get("critical_count", 0) or 0) * 20
        risk_score += int(v.get("high_count", 0) or 0) * 10
        risk_score += int(v.get("medium_count", 0) or 0) * 5
        risk_score += int(v.get("low_count", 0) or 0) * 2

        # Exposed endpoints increase attack surface (cap small bonus)
        endpoints = (vulns.get("endpoints", {}) or {}).get("accessible_endpoints", []) or []
        if len(endpoints) >= 10:
            risk_score += 10
            findings_list.append(f"Many exposed endpoints: {len(endpoints)} (+10 risk)")
        elif len(endpoints) >= 3:
            risk_score += 5
            findings_list.append(f"Some exposed endpoints: {len(endpoints)} (+5 risk)")

        # GitHub exposure risk
        github = vulns.get("github_osint", {})
        repo_count = github.get("repositories_found", 0)
        if repo_count > 5:
            risk_score += 10
            findings_list.append(f"High GitHub exposure: {repo_count} repos (+10 risk)")
        elif repo_count > 0:
            risk_score += 5
            findings_list.append(f"GitHub exposure: {repo_count} repos (+5 risk)")

        # Cap at max score
        risk_score = min(risk_score, max_score)

        # Determine risk level
        if risk_score >= 70:
            risk_level = "CRITICAL"
            risk_color = "🔴"
        elif risk_score >= 50:
            risk_level = "HIGH"
            risk_color = "🟠"
        elif risk_score >= 30:
            risk_level = "MEDIUM"
            risk_color = "🟡"
        else:
            risk_level = "LOW"
            risk_color = "🟢"

        return {
            "score": risk_score,
            "max_score": max_score,
            "percentage": round((risk_score / max_score) * 100, 1),
            "level": risk_level,
            "color": risk_color,
            "findings": findings_list
        }

    def _generate_executive_summary(self) -> str:
        """Generate executive summary"""
        posture = self.findings["findings"].get("security_posture", {})
        recon = self.findings["findings"].get("reconnaissance", {})
        vulns = self.findings["findings"].get("vulnerability", {})

        # Calculate risk score
        risk_assessment = self._calculate_risk_score()

        summary = f"""## Executive Summary

### 🎯 Assessment Overview
This comprehensive security assessment was conducted on **{self.findings['metadata']['target']}** using automated reconnaissance and vulnerability scanning tools.

**Assessment Date:** {self.findings['metadata']['timestamp']}

**Phases Completed:**
- [+] **Reconnaissance Phase:** DNS enumeration, subdomain discovery, technology detection, OSINT
- [+] **Vulnerability Assessment Phase:** SSL/TLS analysis, endpoint scanning, authentication checks
- [+] **Security Posture Analysis:** Risk scoring, compliance mapping, attack surface analysis

---

### 📊 Overall Risk Assessment

**Risk Score: {risk_assessment['score']}/{risk_assessment['max_score']} ({risk_assessment['percentage']}%)**

**Risk Level: {risk_assessment['color']} {risk_assessment['level']}**

```
Risk Breakdown:
"""

        for finding in risk_assessment['findings']:
            summary += f"  • {finding}\n"

        summary += """```

---

### 🔍 Quick Statistics
"""

        # Add key metrics table
        summary += """
| Category | Status | Details |
|----------|--------|---------|
"""

        # Infrastructure stats
        infra = posture.get("infrastructure", {})
        summary += f"| DNS Resolution | {'[+] Active' if infra.get('dns_configured') else '[x] Failed'} | "
        summary += f"{infra.get('mail_servers', 0)} mail servers found |\n"

        summary += f"| WHOIS Data | {'[+] Available' if infra.get('has_whois') else '[x] Not Available'} | Domain registration info |\n"
        summary += f"| WAF Protection | {'[+] Detected' if infra.get('waf_detected') else '[!] Not Detected'} | Web Application Firewall |\n"

        # Web security stats
        web = posture.get("web_security", {})
        headers_count = self._normalize_security_headers_count(web)
        summary += f"| SSL/TLS | {'[+] Enabled' if web.get('ssl_enabled') else '[x] Disabled'} | Encryption status |\n"
        summary += f"| Security Headers | {headers_count}/5 | "
        summary += f"{'[+] Good' if headers_count >= 4 else '[!] Needs improvement' if headers_count >= 2 else '[x] Poor'} |\n"

        # Vulnerability stats
        v = posture.get("vulnerabilities", {})
        total_vulns = v.get("critical_count", 0) + v.get("high_count", 0) + v.get("medium_count", 0) + v.get("low_count", 0)
        summary += f"| Vulnerabilities | {total_vulns} found | "
        summary += f"🔴 {v.get('critical_count', 0)} Critical, 🟠 {v.get('high_count', 0)} High, 🟡 {v.get('medium_count', 0)} Medium, 🔵 {v.get('low_count', 0)} Low |\n"

        # GitHub exposure
        github = vulns.get("github_osint", {})
        repo_count = github.get("repositories_found", 0)
        summary += f"| GitHub Exposure | {repo_count} repositories | "
        summary += f"{'[!] High exposure' if repo_count > 5 else '[+] Low exposure' if repo_count <= 2 else '[!] Moderate'} |\n"

        summary += "\n---\n"

        return summary

    def _generate_reconnaissance_section(self) -> str:
        """Generate reconnaissance findings section"""
        recon = self.findings["findings"].get("reconnaissance", {})

        section = """## 🔎 Reconnaissance Findings

### 🌐 DNS Information & Resolution

"""

        # DNS Lookup
        if recon.get("dns_lookup", {}).get("status") == "success":
            dns_data = recon["dns_lookup"]
            section += f"""
**Primary DNS Resolution:**
```
Domain:     {dns_data.get('domain', 'N/A')}
IP Address: {dns_data.get('ip_address', 'N/A')}
Status:     [+] Resolved Successfully
Timestamp:  {dns_data.get('timestamp', 'N/A')}
```
"""
            if dns_data.get("mx_records"):
                section += f"\n**Mail Infrastructure:** {len(dns_data['mx_records'])} MX record(s) found\n"
                for mx in dns_data['mx_records'][:5]:
                    section += f"  - {mx}\n"
        else:
            section += "[x] **DNS resolution failed**\n"

        # Comprehensive DNS
        dns_comp = recon.get("dns_comprehensive", {}) or {}
        if dns_comp.get("status") == "success":
            records = dns_comp.get("records", {}) or {}
            section += """
#### Complete DNS Record Analysis

| Record Type | Count | Details |
|-------------|-------|---------|
"""
            section += f"| A (IPv4) | {len(records.get('A', []) or [])} | "
            section += f"{', '.join(records.get('A', [])[:3]) or 'None'} |\n"

            section += f"| MX (Mail) | {len(records.get('MX', []) or [])} | "
            section += f"{'Configured' if records.get('MX') else 'Not configured'} |\n"

            section += f"| NS (Nameserver) | {len(records.get('NS', []) or [])} | "
            section += f"{', '.join(records.get('NS', [])[:2]) or 'None'} |\n"

            section += f"| TXT (Text) | {len(records.get('TXT', []) or [])} | "
            txt_records = records.get('TXT', []) or []
            section += f"{'SPF, DKIM, etc.' if txt_records else 'None'} |\n"

            # SPF/DMARC specific
            spf = records.get('SPF')
            dmarc = records.get('DMARC')
            section += f"| SPF | {'1' if spf else '0'} | "
            section += f"{'[+] Configured' if spf else '[x] Missing'} |\n"
            section += f"| DMARC | {'1' if dmarc else '0'} | "
            section += f"{'[+] Configured' if dmarc else '[x] Missing'} |\n"

        # Email security analysis
        spf_dmarc = recon.get("spf_dmarc", {}) or {}
        if spf_dmarc.get("status") == "success":
            email_sec = spf_dmarc.get("email_security", {}) or {}
            section += """
#### 📧 Email Security Configuration

"""
            spf_info = email_sec.get("spf", {}) or {}
            dmarc_info = email_sec.get("dmarc", {}) or {}

            section += f"""
**SPF (Sender Policy Framework):**
- Status: {'[+] Configured' if spf_info.get('exists') else '[x] Not Configured'}
- Valid: {'Yes' if spf_info.get('valid') else 'No' if spf_info.get('exists') else 'N/A'}
- Record: `{spf_info.get('record') or 'None'}`
- **Risk:** {'🟢 Low' if spf_info.get('exists') and spf_info.get('valid') else '🔴 High - Email spoofing possible'}

**DMARC (Domain-based Message Authentication):**
- Status: {'[+] Configured' if dmarc_info.get('exists') else '[x] Not Configured'}
- Valid: {'Yes' if dmarc_info.get('valid') else 'No' if dmarc_info.get('exists') else 'N/A'}
- Policy: `{dmarc_info.get('policy') or 'None'}`
- **Risk:** {'🟢 Low' if dmarc_info.get('exists') and dmarc_info.get('valid') else '🔴 High - Phishing protection absent'}
"""

            # Email security vulnerabilities
            email_vulns = spf_dmarc.get("vulnerabilities", []) or []
            if email_vulns:
                section += "\n**Identified Email Security Issues:**\n"
                for vuln in email_vulns:
                    severity = vuln.get("severity", "MEDIUM")
                    icon = "🔴" if severity == "HIGH" else "🟡" if severity == "MEDIUM" else "🟢"
                    section += f"- {icon} **[{severity}]** {vuln.get('type', 'Issue')}\n"
                    section += f"  - {vuln.get('description', '')}\n"

        # Port scan
        if recon.get("port_scan", {}).get("status") == "success":
            ps = recon["port_scan"]
            open_ports = ps.get("open_ports", []) or []
            closed_ports = ps.get("closed_ports", []) or []
            filtered_ports = ps.get("filtered_ports", []) or []

            section += """
### 🔌 Port Scanning Results

"""
            section += f"""
**Scan Summary:**
- Total ports scanned: {len(open_ports) + len(closed_ports) + len(filtered_ports)}
- Open ports: **{len(open_ports)}**
- Closed ports: {len(closed_ports)}
- Filtered ports: {len(filtered_ports)}
- Scan time: {ps.get('scan_timestamp', 'N/A')}

"""

            if open_ports:
                section += "**[!] Open Ports Detected:**\n\n"
                section += "| Port | Service | Risk Level | Notes |\n"
                section += "|------|---------|------------|-------|\n"

                port_info = {
                    21: ("FTP", "🔴 HIGH", "Unencrypted file transfer"),
                    22: ("SSH", "🟡 MEDIUM", "Remote access - ensure strong auth"),
                    23: ("Telnet", "🔴 CRITICAL", "Unencrypted remote access"),
                    25: ("SMTP", "🟡 MEDIUM", "Email server"),
                    80: ("HTTP", "🟡 MEDIUM", "Unencrypted web traffic"),
                    443: ("HTTPS", "🟢 LOW", "Encrypted web traffic"),
                    3306: ("MySQL", "🔴 HIGH", "Database exposed"),
                    5432: ("PostgreSQL", "🔴 HIGH", "Database exposed"),
                    8080: ("HTTP-Alt", "🟡 MEDIUM", "Alternative web port"),
                    3000: ("Node/Dev", "🟠 MEDIUM-HIGH", "Development server"),
                    8443: ("HTTPS-Alt", "🟢 LOW", "Alternative HTTPS"),
                    27017: ("MongoDB", "🔴 CRITICAL", "NoSQL database exposed"),
                }

                for port in open_ports:
                    service, risk, notes = port_info.get(port, ("Unknown", "🟡 MEDIUM", "Unknown service"))
                    section += f"| {port} | {service} | {risk} | {notes} |\n"
            else:
                section += "[+] **No open ports detected** - All scanned ports are closed or filtered\n"
                section += "\n*Note: This could indicate a firewall or that services are bound to different ports.*\n"

        # Technology Detection (schema: {technologies:{cms,frameworks,...}})
        if recon.get("technology", {}).get("status") == "success":
            techs = (recon.get("technology", {}) or {}).get("technologies", {}) or {}
            section += "\n### 🛠️ Technology Stack Detection\n\n"
            section += "Identified technologies and frameworks:\n\n"
            section += "| Category | Technologies | Security Implications |\n"
            section += "|----------|--------------|---------------------|\n"

            tech_mapping = [
                ("CMS", "cms", "CMS-specific vulnerabilities may exist"),
                ("Frameworks", "frameworks", "Check for known framework vulnerabilities"),
                ("JavaScript Libraries", "javascript", "Outdated libraries may have CVEs"),
                ("Web Servers", "servers", "Server misconfigurations can be exploited"),
                ("Programming Languages", "languages", "Language-specific security issues"),
                ("Other Technologies", "other", "Additional attack vectors"),
            ]

            for label, key, implication in tech_mapping:
                items = techs.get(key, []) or []
                tech_list = ', '.join(items) if items else 'Not detected'
                section += f"| {label} | {tech_list} | {implication if items else 'N/A'} |\n"

            section += "\n**Security Notes:**\n"
            all_techs = []
            for _, key, _ in tech_mapping:
                all_techs.extend(techs.get(key, []) or [])

            if all_techs:
                section += "- Verify that all detected technologies are up-to-date\n"
                section += "- Check for known CVEs in identified versions\n"
                section += "- Review vendor security advisories regularly\n"
            else:
                section += "- Technology fingerprinting blocked or failed\n"
                section += "- This may indicate security hardening or connection issues\n"

        elif recon.get("technology", {}).get("status") == "error":
            section += "\n### 🛠️ Technology Stack Detection\n\n"
            section += f"[x] **Technology detection failed:** {recon['technology'].get('error', 'Unknown error')}\n"
            section += "\n*This could be due to connection timeout, WAF blocking, or other network issues.*\n"

        # HTTP Headers
        if recon.get("http_headers", {}).get("status") == "success":
            headers = recon["http_headers"].get("headers", {})
            issues = recon["http_headers"].get("security_issues", []) or []
            recs = recon["http_headers"].get("recommendations", []) or []

            section += """
### 📋 HTTP Headers Analysis

**Response Headers Received:**
```
"""
            for key, value in list(headers.items())[:15]:
                # Truncate long values
                display_value = str(value)[:100] + "..." if len(str(value)) > 100 else value
                section += f"{key}: {display_value}\n"
            section += "```\n"

            if issues:
                section += "\n**🔴 Security Header Issues Detected:**\n"
                for i, issue in enumerate(issues, 1):
                    section += f"{i}. {issue}\n"

            if recs:
                section += "\n**💡 Header Recommendations:**\n"
                for r, rec in enumerate(recs, 1):
                    section += f"{r}. {rec}\n"

            # Security headers checklist
            section += "\n**Security Headers Checklist:**\n\n"
            section += "| Header | Status | Importance | Impact |\n"
            section += "|--------|--------|------------|--------|\n"

            headers_lower = {str(k).lower(): v for k, v in headers.items()}
            security_checks = [
                ("Strict-Transport-Security", "strict-transport-security", "HIGH", "Prevents protocol downgrade attacks"),
                ("Content-Security-Policy", "content-security-policy", "HIGH", "Mitigates XSS attacks"),
                ("X-Frame-Options", "x-frame-options", "MEDIUM", "Prevents clickjacking"),
                ("X-Content-Type-Options", "x-content-type-options", "MEDIUM", "Prevents MIME sniffing"),
                ("X-XSS-Protection", "x-xss-protection", "LOW", "Legacy XSS protection"),
                ("Referrer-Policy", "referrer-policy", "LOW", "Controls referrer information"),
                ("Permissions-Policy", "permissions-policy", "MEDIUM", "Controls browser features"),
            ]

            for display_name, header_key, importance, impact in security_checks:
                present = header_key in headers_lower
                status = "[+] Present" if present else "[x] Missing"
                section += f"| {display_name} | {status} | {importance} | {impact} |\n"

        elif recon.get("http_headers", {}).get("status") == "error":
            section += """
### 📋 HTTP Headers Analysis

"""
            section += f"[x] **HTTP headers analysis failed:** {recon['http_headers'].get('error', 'Unknown error')}\n"
            section += "\n*This could indicate connection issues, timeout, or network restrictions.*\n"

        # WAF Detection
        if recon.get("waf", {}).get("status") == "success":
            waf = recon.get("waf", {}) or {}
            section += "\n### 🛡️ Web Application Firewall (WAF) Detection\n\n"

            if waf.get("waf_detected"):
                section += "**Status:** 🟢 WAF Detected\n\n"
                section += "**Detected WAF Solutions:**\n"
                for item in waf.get("detected_waf", []) or []:
                    waf_name = item.get('waf', 'Unknown')
                    confidence = item.get('confidence', 'Unknown')
                    detected_by = item.get('detected_by', 'Unknown')
                    section += f"- **{waf_name}**\n"
                    section += f"  - Confidence: {confidence}\n"
                    section += f"  - Detection method: {detected_by}\n"

                section += "\n**Security Implications:**\n"
                section += "- [+] Additional layer of protection against common attacks\n"
                section += "- [!] May give false sense of security - WAF is not foolproof\n"
                section += "- Testing may be limited by WAF rules\n"
            else:
                section += "**Status:** 🔴 No WAF Detected\n\n"
                section += "**Security Implications:**\n"
                section += "- [!] No additional protection layer detected\n"
                section += "- Application directly exposed to attacks\n"
                section += "- **Recommendation:** Consider implementing a WAF (e.g., Cloudflare, AWS WAF, ModSecurity)\n"

        # Subdomains
        if recon.get("subdomains", {}).get("status") == "success":
            subdomains_data = recon["subdomains"]
            subdomains = subdomains_data.get("subdomains", [])
            total = subdomains_data.get("total_subdomains_found", 0)

            section += f"""
### 🌍 Subdomain Enumeration

**Total Subdomains Found:** {total}

"""
            if subdomains:
                section += f"**Attack Surface Expansion:** {'🔴 HIGH' if total > 10 else '🟡 MEDIUM' if total > 3 else '🟢 LOW'}\n\n"
                section += "**Discovered Subdomains:**\n"
                for subdomain in subdomains[:30]:
                    section += f"- `{subdomain}`\n"

                if len(subdomains) > 30:
                    section += f"\n*...and {len(subdomains) - 30} more*\n"

                section += "\n**Security Notes:**\n"
                section += "- Each subdomain represents a potential attack vector\n"
                section += "- Verify that all subdomains are intentional and secured\n"
                section += "- Check for orphaned/forgotten subdomains running outdated software\n"
                section += "- Review DNS records for subdomain takeover vulnerabilities\n"
            else:
                section += "[+] No subdomains discovered in this scan\n"
                section += "\n*Note: This doesn't mean no subdomains exist - they may be using different naming patterns.*\n"

        # WHOIS Information
        whois_data = recon.get("whois", {}) or {}
        if whois_data.get("status") == "success":
            section += "\n### 📝 WHOIS Information\n\n"
            section += "[+] WHOIS data successfully retrieved\n"
            # Add more WHOIS details if available
        elif whois_data.get("status") == "error":
            section += "\n### 📝 WHOIS Information\n\n"
            section += f"[!] WHOIS lookup failed: {whois_data.get('error', 'Unknown error')}\n"
            section += "\n*WHOIS may not be available on this system or domain privacy is enabled.*\n"

        section += "\n---"
        return section

    def _generate_vulnerability_section(self) -> str:
        """Generate vulnerability findings section"""
        vulns = self.findings["findings"].get("vulnerability", {})

        section = """## 🚨 Vulnerability Assessment Results

### 🔐 SSL/TLS Security Analysis

"""

        ssl = vulns.get("ssl_tls", {}) or {}
        if ssl.get("status") == "success":
            section += f"""
**Status:** [+] SSL/TLS Connection Successful

**Configuration Details:**
- SSL/TLS Version: `{ssl.get('ssl_version', 'Unknown')}`
- Cipher Suite: `{ssl.get('cipher', 'Unknown')}`
- Connection: Encrypted
"""

            issues = ssl.get("security_issues", []) or []
            if issues:
                section += "\n**🔴 Security Issues Detected:**\n"
                for issue in issues:
                    section += f"- {issue}\n"

                section += "\n**Recommendations:**\n"
                section += "- Upgrade to TLS 1.2 or higher\n"
                section += "- Use strong cipher suites only\n"
                section += "- Enable Perfect Forward Secrecy (PFS)\n"
                section += "- Disable weak protocols (SSLv2, SSLv3, TLS 1.0, TLS 1.1)\n"
            else:
                section += "\n[+] No major SSL/TLS issues detected\n"

        elif ssl.get("status") == "error":
            section += f"""
**Status:** [x] SSL/TLS Check Failed

**Error:** {ssl.get('error', 'Unknown error')}

**Possible Causes:**
- Target does not support HTTPS
- Connection timeout or network issue
- Certificate validation failure
- Firewall blocking SSL/TLS connections

**Security Impact:** 🔴 **HIGH**
- No encryption for data in transit
- Vulnerable to man-in-the-middle attacks
- Credentials and sensitive data transmitted in plaintext

**Critical Recommendation:** Enable HTTPS/TLS immediately for production environments
"""

        # URL Vulnerability Scan
        url_scan = vulns.get("url_scan", {}) or {}
        section += "\n### 🔍 URL Vulnerability Scanning\n\n"

        if url_scan.get("status") == "success":
            findings = url_scan.get("vulnerabilities", []) or []

            if not findings:
                section += "[+] **No vulnerabilities flagged by heuristic scanner**\n\n"
                section += "*Note: This doesn not guarantee the application is secure. Manual testing is recommended.*\n"
            else:
                section += f"**Total Findings:** {len(findings)}\n\n"

                # Group by severity
                by_severity = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
                for f in findings:
                    sev = f.get("severity", "MEDIUM").upper()
                    if sev not in by_severity:
                        sev = "MEDIUM"
                    by_severity[sev].append(f)

                # Display by severity
                for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
                    items = by_severity[severity]
                    if items:
                        icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "[o]"}.get(severity, "[o]")
                        section += f"\n#### {icon} {severity} Severity ({len(items)})\n\n"
                        for item in items:
                            vtype = item.get('type', 'Unknown')
                            desc = item.get('description', 'No description')
                            section += f"**{vtype}**\n"
                            section += f"- Description: {desc}\n"
                            if item.get('evidence'):
                                section += f"- Evidence: `{item.get('evidence')}`\n"
                            if item.get('remediation'):
                                section += f"- Remediation: {item.get('remediation')}\n"
                            section += "\n"

        else:
            section += f"[x] **URL scan failed:** {url_scan.get('error', 'Unknown error')}\n"
            section += "\n*This could be due to connection timeout or network restrictions.*\n"

        # Authentication Security
        section += """
### 🔑 Authentication Security Analysis

"""
        auth = vulns.get("authentication", {}) or {}
        if auth.get("status") == "success":
            issues_count = auth.get("auth_issues_found", 0)
            issues = auth.get("issues", []) or []

            if issues_count == 0:
                section += "[+] **No obvious authentication issues detected**\n\n"
                section += "**Basic checks passed:**\n"
                for issue in issues:
                    if issue.get("severity") == "INFO":
                        section += f"- {issue.get('description', '')}\n"
            else:
                section += f"[!] **{issues_count} authentication issue(s) detected**\n\n"
                for issue in issues:
                    severity = issue.get("severity", "MEDIUM")
                    if severity != "INFO":
                        icon = "🔴" if severity in ["HIGH", "CRITICAL"] else "🟡"
                        section += f"{icon} **[{severity}]** {issue.get('type', 'Issue')}\n"
                        section += f"  - {issue.get('description', '')}\n"
                        section += f"  - OWASP: {issue.get('owasp', 'N/A')}\n\n"

            section += """
**Authentication Security Checklist:**
- [ ] Multi-factor authentication (MFA) enabled
- [ ] Strong password policy enforced
- [ ] Account lockout after failed attempts
- [ ] Session timeout configured
- [ ] Secure session cookie flags (HttpOnly, Secure)
- [ ] Password reset mechanism secure
- [ ] No credentials in URLs or logs
"""

        # Common Endpoints Check
        section += """
### 🌐 Common Endpoints Security

"""
        endpoints_data = vulns.get("endpoints", {}) or {}
        if endpoints_data.get("status") == "success":
            accessible = endpoints_data.get("accessible_endpoints", []) or []
            filtered = int(endpoints_data.get("spa_fallback_filtered", 0) or 0)
            total_found = endpoints_data.get("endpoints_found", 0)

            section += f"""
**Scan Results:**
- Total endpoints checked: {total_found}
- Accessible endpoints: {len(accessible)}
- SPA fallback responses filtered: {filtered}

"""

            if accessible:
                section += f"[!] **{len(accessible)} accessible endpoint(s) found that require review:**\n\n"
                section += "| Endpoint | Status Code | Severity | Risk |\n"
                section += "|----------|-------------|----------|------|\n"

                for item in accessible[:20]:
                    ep = item.get("endpoint", "")
                    code = item.get("status_code", "")
                    sev = item.get("severity", "LOW")
                    risk = item.get("risk", "Review needed")
                    icon = "🔴" if sev in ["HIGH", "CRITICAL"] else "🟡" if sev == "MEDIUM" else "🟢"
                    section += f"| `{ep}` | {code} | {icon} {sev} | {risk} |\n"

                if len(accessible) > 20:
                    section += f"\n*...and {len(accessible) - 20} more endpoints*\n"

                section += "\n**Security Recommendations:**\n"
                section += "- Verify each endpoint is intentionally exposed\n"
                section += "- Ensure proper authentication/authorization\n"
                section += "- Remove or secure admin/debug endpoints\n"
                section += "- Implement rate limiting\n"
            else:
                section += "[+] **No high-risk exposed endpoints detected**\n\n"
                section += "*Note: Common admin/config paths appear to be properly secured or not present.*\n"

        # IDOR Detection
        section += """
### 🔓 IDOR (Insecure Direct Object Reference) Analysis

"""
        idor_data = vulns.get("idor", {}) or {}
        if idor_data.get("status") == "success":
            issues_count = idor_data.get("idor_issues_found", 0)
            issues = idor_data.get("issues", []) or []

            if issues_count == 0:
                section += "[+] **No obvious IDOR vulnerabilities detected**\n\n"
                for issue in issues:
                    if issue.get("severity") == "INFO":
                        section += f"- {issue.get('description', '')}\n"
            else:
                section += f"[!] **{issues_count} potential IDOR issue(s) detected**\n\n"
                for issue in issues:
                    severity = issue.get("severity", "MEDIUM")
                    if severity != "INFO":
                        icon = "🔴" if severity in ["HIGH", "CRITICAL"] else "🟡"
                        section += f"{icon} **[{severity}]** {issue.get('type', 'Issue')}\n"
                        section += f"  - {issue.get('description', '')}\n\n"

            section += """
**IDOR Testing Checklist:**
- [ ] Object references properly validated
- [ ] Authorization checks on all sensitive operations
- [ ] No predictable IDs in URLs
- [ ] Indirect reference maps used where appropriate
"""

        # Command Injection
        cmd_inj = vulns.get("command_injection", {}) or {}
        if cmd_inj.get("status") == "success":
            section += "\n### 💉 Command Injection Analysis\n\n"
            issues_count = cmd_inj.get("injection_issues_found", 0)
            issues = cmd_inj.get("issues", []) or []

            if issues_count == 0:
                section += "[+] **No command injection vulnerabilities detected**\n"
            else:
                section += f"🔴 **{issues_count} potential injection issue(s) detected**\n\n"
                for issue in issues:
                    if issue.get("severity") != "INFO":
                        section += f"- **[{issue.get('severity')}]** {issue.get('type')}\n"
                        section += f"  - {issue.get('description')}\n"

        # Logging & Monitoring
        logging_data = vulns.get("logging", {}) or {}
        if logging_data.get("status") == "success":
            section += "\n### 📊 Logging & Monitoring Assessment\n\n"
            issues_count = logging_data.get("logging_issues_found", 0)

            if issues_count == 0:
                section += "[+] **Basic logging checks passed**\n"
            else:
                section += f"[!] **{issues_count} logging/monitoring issue(s) detected**\n"

        # Exception Handling
        except_data = vulns.get("exception_handling", {}) or {}
        if except_data.get("status") == "success":
            section += "\n### [!] Exception Handling Analysis\n\n"
            issues_count = except_data.get("exception_issues_found", 0)

            if issues_count == 0:
                section += "[+] **No obvious exception handling issues detected**\n"
            else:
                section += f"[!] **{issues_count} exception handling issue(s) detected**\n"

        section += "\n---"
        return section

    def _generate_posture_section(self) -> str:
        """Generate security posture section"""
        posture = self.findings["findings"].get("security_posture", {})

        section = """## Security Posture Analysis

### Overall Assessment
"""

        infra = posture.get("infrastructure", {}) or {}
        web = posture.get("web_security", {}) or {}
        vulns = posture.get("vulnerabilities", {}) or {}
        if infra or web or vulns:
            headers_count = self._normalize_security_headers_count(web)
            section += "\n**Infrastructure Security:**\n"
            section += f"- DNS resolved: {'Yes' if infra.get('dns_configured') else 'No'}\n"
            section += f"- WHOIS available: {'Yes' if infra.get('has_whois') else 'No'}\n"
            section += f"- WAF detected: {'Yes' if infra.get('waf_detected') else 'No'}\n"

            section += "\n**Web Application Security:**\n"
            section += f"- SSL/TLS enabled: {'Yes' if web.get('ssl_enabled') else 'No'}\n"
            section += f"- Security headers present: {headers_count}\n"
            section += f"- Technology detected: {'Yes' if web.get('technologies_detected') else 'No'}\n"

            section += "\n**Vulnerability Summary (Automated Heuristics):**\n"
            section += (
                f"- Critical: {vulns.get('critical_count', 0)}, High: {vulns.get('high_count', 0)}, "
                f"Medium: {vulns.get('medium_count', 0)}, Low: {vulns.get('low_count', 0)}\n"
            )

        return section

    def _generate_detailed_findings(self) -> str:
        """Generate detailed findings as analysis (raw JSON is saved separately)."""
        recon = self.findings["findings"].get("reconnaissance", {}) or {}
        vulns = self.findings["findings"].get("vulnerability", {}) or {}

        section = """## Detailed Technical Findings

This section summarizes what the automated tools observed. Full raw outputs are stored in a separate JSON artifact (not embedded in this report).
"""

        # Recon details
        section += "\n### Reconnaissance (Observed)\n"
        dns = recon.get("dns_lookup", {}) or {}
        if dns.get("status") == "success":
            section += f"- Resolved `{dns.get('domain')}` -> `{dns.get('ip_address')}`\n"

        ps = recon.get("port_scan", {}) or {}
        if ps.get("status") == "success":
            open_ports = ps.get("open_ports", []) or []
            section += f"- Open ports detected: {', '.join(str(p) for p in open_ports) if open_ports else 'None in scanned list'}\n"

        headers = recon.get("http_headers", {}) or {}
        if headers.get("status") == "success":
            issues = headers.get("security_issues", []) or []
            section += f"- Header issues: {len(issues)} flagged\n"
            for i in issues[:10]:
                section += f"  - {i}\n"

        waf = recon.get("waf", {}) or {}
        if waf.get("status") == "success":
            section += f"- WAF detected: {'Yes' if waf.get('waf_detected') else 'No'}\n"

        # Vulnerability details
        section += "\n### Vulnerability Checks (Observed)\n"
        url_scan = vulns.get("url_scan", {}) or {}
        if url_scan.get("status") == "success":
            findings = url_scan.get("vulnerabilities", []) or []
            section += f"- Heuristic findings: {len(findings)}\n"
            for f in findings[:10]:
                section += f"  - [{f.get('severity', 'MEDIUM')}] {f.get('type', 'Issue')}: {f.get('description', '')}\n"

        endpoints = vulns.get("endpoints", {}) or {}
        if endpoints.get("status") == "success":
            accessible = endpoints.get("accessible_endpoints", []) or []
            filtered = int(endpoints.get("spa_fallback_filtered", 0) or 0)
            section += f"- Exposed endpoint signals: {len(accessible)} (SPA fallback filtered: {filtered})\n"
            for ep in accessible[:10]:
                section += f"  - {ep.get('endpoint')} (HTTP {ep.get('status_code')})\n"

        ssl = vulns.get("ssl_tls", {}) or {}
        if ssl.get("status") == "success":
            section += f"- TLS: {ssl.get('ssl_version')} / {ssl.get('cipher')}\n"
        elif ssl.get("status") == "error":
            section += f"- TLS: not available or refused ({ssl.get('error')})\n"

        section += "\n### Notes on Accuracy\n"
        section += "- If the app is a SPA (client-side routing like `#/score-board`), many server-side endpoint probes may return the same `index.html` with HTTP 200; this report filters those when detected, but manual verification is still recommended.\n"
        section += "- Heuristic scanners can flag false positives; treat findings as candidates for verification, not confirmed vulnerabilities.\n"

        return section

    def _generate_recommendations(self) -> str:
        """Generate security recommendations"""
        recon = self.findings["findings"].get("reconnaissance", {}) or {}
        vulns = self.findings["findings"].get("vulnerability", {}) or {}
        posture = self.findings["findings"].get("security_posture", {}) or {}

        header_issues = (recon.get("http_headers", {}) or {}).get("security_issues", []) or []
        endpoints = (vulns.get("endpoints", {}) or {}).get("accessible_endpoints", []) or []
        ssl = vulns.get("ssl_tls", {}) or {}
        url_scan = vulns.get("url_scan", {}) or {}
        spf_dmarc = recon.get("spf_dmarc", {}) or {}
        web = posture.get("web_security", {}) or {}
        infra = posture.get("infrastructure", {}) or {}

        section = """## 🛠️ Security Recommendations

This section provides prioritized, actionable recommendations to improve the security posture of the target application.

---

### 🔴 CRITICAL PRIORITY (Immediate Action Required)

"""

        critical_items = []

        # SSL/TLS not enabled
        if not web.get("ssl_enabled"):
            critical_items.append({
                "title": "Enable HTTPS/TLS Encryption",
                "risk": "Data transmitted in plaintext can be intercepted",
                "impact": "Credentials, session tokens, and sensitive data exposed",
                "steps": [
                    "1. Obtain SSL/TLS certificate (Let's Encrypt for free, or commercial CA)",
                    "2. Configure web server to use HTTPS (port 443)",
                    "3. Redirect all HTTP traffic to HTTPS",
                    "4. Update all internal links to use HTTPS",
                    "5. Test with SSL Labs (ssllabs.com/ssltest/)"
                ],
                "timeline": "Immediate (within 24 hours)"
            })

        # Missing HSTS
        if any("hsts" in str(i).lower() or "strict-transport-security" in str(i).lower() for i in header_issues):
            critical_items.append({
                "title": "Implement HTTP Strict Transport Security (HSTS)",
                "risk": "Protocol downgrade and man-in-the-middle attacks",
                "impact": "Attackers can force HTTP connections to intercept traffic",
                "steps": [
                    "1. Verify HTTPS is working correctly first",
                    "2. Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains",
                    "3. Test on a subdomain first",
                    "4. Gradually increase max-age value",
                    "5. Submit to HSTS preload list (hstspreload.org)"
                ],
                "timeline": "Within 1 week"
            })

        # Command injection
        cmd_inj = vulns.get("command_injection", {}) or {}
        if cmd_inj.get("injection_issues_found", 0) > 0:
            critical_items.append({
                "title": "Fix Command Injection Vulnerabilities",
                "risk": "Arbitrary code execution on server",
                "impact": "Complete system compromise possible",
                "steps": [
                    "1. Never pass user input directly to system commands",
                    "2. Use parameterized APIs instead of shell commands",
                    "3. Implement strict input validation and whitelist patterns",
                    "4. Apply principle of least privilege to application processes",
                    "5. Code review all command execution points"
                ],
                "timeline": "Immediate (within 24-48 hours)"
            })

        if critical_items:
            for i, item in enumerate(critical_items, 1):
                section += f"""
**{i}. {item['title']}**

- **Risk:** {item['risk']}
- **Impact:** {item['impact']}
- **Timeline:** {item['timeline']}

**Implementation Steps:**
"""
                for step in item['steps']:
                    section += f"   {step}\n"
                section += "\n"
        else:
            section += "[+] No critical security issues requiring immediate action\n\n"

        section += "---\n\n### 🟠 HIGH PRIORITY (Within 30 Days)\n\n"

        high_items = []

        # Missing CSP
        if any("csp" in str(i).lower() or "content-security-policy" in str(i).lower() for i in header_issues):
            high_items.append({
                "title": "Implement Content Security Policy (CSP)",
                "benefit": "Significantly reduce XSS attack surface",
                "steps": [
                    "1. Start with CSP in report-only mode",
                    "2. Monitor violation reports to understand current resource usage",
                    "3. Create policy: default-src 'self'; script-src 'self' trusted-cdn.com",
                    "4. Test thoroughly in staging environment",
                    "5. Deploy to production and monitor",
                    "6. Iterate and tighten policy over time"
                ]
            })

        # Missing security headers
        headers_count = self._normalize_security_headers_count(web)
        if headers_count < 3:
            high_items.append({
                "title": "Configure Essential Security Headers",
                "benefit": "Protect against common web attacks (clickjacking, MIME sniffing, XSS)",
                "steps": [
                    "X-Frame-Options: DENY (or SAMEORIGIN if iframes needed)",
                    "X-Content-Type-Options: nosniff",
                    "X-XSS-Protection: 1; mode=block (for legacy browsers)",
                    "Referrer-Policy: strict-origin-when-cross-origin",
                    "Permissions-Policy: geolocation=(), microphone=(), camera=()"
                ]
            })

        # Email security
        email_vulns = spf_dmarc.get("vulnerabilities", []) or []
        if len(email_vulns) > 0:
            high_items.append({
                "title": "Configure Email Security (SPF, DMARC, DKIM)",
                "benefit": "Prevent email spoofing and phishing attacks",
                "steps": [
                    "1. Create SPF record: v=spf1 include:_spf.google.com ~all (adjust for your mail servers)",
                    "2. Set up DKIM signing on your email server",
                    "3. Create DMARC policy: v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com",
                    "4. Monitor DMARC reports for 30 days",
                    "5. Escalate to p=reject after confidence established",
                    "6. Use tools like dmarcian.com or postmarkapp.com for monitoring"
                ]
            })

        # Accessible endpoints
        if len(endpoints) > 5:
            high_items.append({
                "title": "Secure Exposed Endpoints",
                "benefit": "Reduce attack surface and prevent unauthorized access",
                "steps": [
                    "1. Review each exposed endpoint for business necessity",
                    "2. Remove or disable unused admin/debug/test endpoints",
                    "3. Implement authentication for sensitive endpoints",
                    "4. Add IP whitelisting for admin interfaces",
                    "5. Implement rate limiting on all public endpoints",
                    "6. Use Web Application Firewall (WAF) rules"
                ]
            })

        # No WAF
        if not infra.get("waf_detected"):
            high_items.append({
                "title": "Deploy Web Application Firewall (WAF)",
                "benefit": "Add layer of protection against OWASP Top 10 attacks",
                "steps": [
                    "1. Evaluate WAF solutions: Cloudflare, AWS WAF, Azure WAF, ModSecurity",
                    "2. Start with WAF in detection mode",
                    "3. Review and tune rules based on legitimate traffic patterns",
                    "4. Enable blocking mode with gradual rule deployment",
                    "5. Set up alerts for attack patterns",
                    "6. Regularly update WAF rules"
                ]
            })

        if high_items:
            for i, item in enumerate(high_items, 1):
                section += f"""
**{i}. {item['title']}**

- **Benefit:** {item['benefit']}

**Implementation Steps:**
"""
                for step in item['steps']:
                    section += f"   - {step}\n"
                section += "\n"
        else:
            section += "[+] No high-priority items identified\n\n"

        section += "---\n\n### 🟡 MEDIUM PRIORITY (Within 90 Days)\n\n"

        medium_items = [
            "**Implement Security Logging & Monitoring**",
            "  - Centralized log aggregation (ELK, Splunk, CloudWatch)",
            "  - Alert on suspicious activities (failed logins, unusual patterns)",
            "  - Log retention policy (minimum 90 days for security logs)",
            "  - Regular log review process\n",

            "**Establish Vulnerability Management Program**",
            "  - Regular automated security scans (weekly)",
            "  - Dependency scanning for known CVEs",
            "  - Patch management process and SLAs",
            "  - Subscribe to security advisories for all technologies in use\n",

            "**Implement Rate Limiting & DDoS Protection**",
            "  - Rate limit all API endpoints",
            "  - Implement CAPTCHA for authentication endpoints",
            "  - Use CDN with DDoS protection (Cloudflare, AWS Shield)",
            "  - Set up load balancing and auto-scaling\n",

            "**Security Training for Development Team**",
            "  - OWASP Top 10 awareness training",
            "  - Secure coding practices workshops",
            "  - Security code review guidelines",
            "  - Incident response procedures\n",
        ]

        for item in medium_items:
            section += f"{item}\n"

        section += """---

### 🔵 LONG-TERM STRATEGY (6-12 Months)

1. **Adopt Secure SDLC (Software Development Lifecycle)**
   - Threat modeling in design phase
   - Security requirements in user stories
   - Automated security testing in CI/CD pipeline
   - Pre-production security signoff process

2. **Implement Defense in Depth**
   - Network segmentation
   - Principle of Least Privilege (POLP)
   - Multi-factor authentication (MFA) everywhere
   - Zero Trust architecture principles

3. **Conduct Regular Security Assessments**
   - Quarterly automated scans
   - Annual penetration testing by third party
   - Bug bounty program consideration
   - Red team exercises for critical systems

4. **Achieve Compliance Certifications**
   - SOC 2 Type II (if applicable)
   - ISO 27001 (if applicable)
   - PCI DSS (if handling payments)
   - Industry-specific compliance (HIPAA, GDPR, etc.)

---

### 📊 Quick Wins (Can Implement Today)

These items provide immediate security value with minimal effort:

"""

        quick_wins = [
            "[+] Add security.txt file to .well-known/security.txt for responsible disclosure",
            "[+] Remove server version information from HTTP headers",
            "[+] Enable HTTPS-only cookies (Secure flag)",
            "[+] Set HttpOnly flag on session cookies to prevent XSS",
            "[+] Change default admin credentials if any exist",
            "[+] Disable directory listing on web server",
            "[+] Remove test/demo files from production",
            "[+] Configure appropriate CORS policies",
            "[+] Set up automated backup and test restore procedures",
            "[+] Document incident response plan and contact information"
        ]

        for win in quick_wins:
            section += f"- {win}\n"

        section += """
---

### 📚 Recommended Resources

**Security Testing Tools:**
- OWASP ZAP (Web application scanner)
- Burp Suite (Web security testing)
- Nmap (Network scanning)
- SSL Labs (SSL/TLS testing)
- SecurityHeaders.com (Header analysis)

**Security Guidelines:**
- OWASP Top 10: https://owasp.org/www-project-top-ten/
- OWASP ASVS: https://owasp.org/www-project-application-security-verification-standard/
- CWE Top 25: https://cwe.mitre.org/top25/
- NIST Cybersecurity Framework: https://www.nist.gov/cyberframework

**Compliance Frameworks:**
- PCI DSS: https://www.pcisecuritystandards.org/
- GDPR: https://gdpr.eu/
- SOC 2: https://www.aicpa.org/soc

---
"""

        return section

    def _generate_appendix(self) -> str:
        """Generate appendix with metadata"""
        metadata = self.findings["metadata"]
        recon = self.findings["findings"].get("reconnaissance", {})
        vulns = self.findings["findings"].get("vulnerability", {})

        section = """## 📎 Appendix

### A. Assessment Methodology

This security assessment followed a structured approach based on industry best practices:

**Phase 1: Target Validation**
- Domain/URL validation
- Connectivity testing
- Scope definition

**Phase 2: Passive Reconnaissance**
- WHOIS lookup
- DNS enumeration (A, MX, NS, TXT, SOA records)
- SPF/DMARC/DKIM analysis
- Subdomain enumeration
- GitHub OSINT search
- Technology fingerprinting

**Phase 3: Active Reconnaissance**
- Port scanning (common ports)
- HTTP header analysis
- WAF detection
- Service identification

**Phase 4: Vulnerability Assessment**
- SSL/TLS security analysis
- Authentication mechanism review
- IDOR (Insecure Direct Object Reference) detection
- Common endpoint vulnerability checking
- Command injection testing
- URL-based vulnerability scanning
- Logging and monitoring assessment
- Exception handling analysis

**Phase 5: Analysis & Reporting**
- Security posture evaluation
- OWASP Top 10 mapping
- Risk scoring and prioritization
- Compliance framework alignment
- Actionable recommendations

---

### B. Tools & Techniques Used

| Category | Tools/Methods | Purpose |
|----------|--------------|---------|
| DNS Analysis | nslookup, DNS queries | Enumerate DNS records and mail servers |
| Port Scanning | Socket connections | Identify open ports and services |
| HTTP Analysis | HTTP requests, header inspection | Analyze security headers and configurations |
| SSL/TLS Testing | SSL socket connections | Verify encryption and certificate security |
| Technology Detection | Response analysis, header fingerprinting | Identify web technologies and frameworks |
| OSINT | GitHub API | Discover exposed code repositories |
| Subdomain Enum | DNS queries, common patterns | Expand attack surface visibility |
| Email Security | DNS TXT record analysis | Evaluate SPF, DMARC, DKIM configuration |
| WAF Detection | Probe requests, header analysis | Identify Web Application Firewall |
| Endpoint Testing | HTTP status code analysis | Find exposed admin/debug endpoints |
| Vuln Scanning | Heuristic pattern matching | Identify common vulnerabilities |

---

### C. Scan Coverage Summary

"""

        # Generate scan coverage stats
        total_checks = 0
        successful_checks = 0
        failed_checks = 0

        checks = [
            ("dns_lookup", recon),
            ("dns_comprehensive", recon),
            ("port_scan", recon),
            ("http_headers", recon),
            ("technology", recon),
            ("whois", recon),
            ("subdomains", recon),
            ("spf_dmarc", recon),
            ("waf", recon),
            ("ssl_tls", vulns),
            ("url_scan", vulns),
            ("endpoints", vulns),
            ("authentication", vulns),
            ("idor", vulns),
            ("command_injection", vulns),
            ("logging", vulns),
            ("exception_handling", vulns),
            ("github_osint", vulns),
        ]

        for check_name, source in checks:
            total_checks += 1
            check_data = source.get(check_name, {})
            if check_data.get("status") == "success":
                successful_checks += 1
            elif check_data.get("status") == "error":
                failed_checks += 1

        success_rate = (successful_checks / total_checks * 100) if total_checks > 0 else 0

        section += f"""
**Total Security Checks:** {total_checks}
- [+] Successful: {successful_checks}
- [x] Failed/Errors: {failed_checks}
- **Success Rate:** {success_rate:.1f}%

**Scan Details:**

"""

        # Detail each check
        for check_name, source in checks:
            check_data = source.get(check_name, {})
            status = check_data.get("status", "unknown")
            status_icon = "[+]" if status == "success" else "[x]" if status == "error" else "[o]"
            check_display = check_name.replace("_", " ").title()
            section += f"- {status_icon} **{check_display}:** {status}"

            if status == "error":
                error_msg = check_data.get("error", "Unknown error")
                # Truncate long error messages
                if len(error_msg) > 100:
                    error_msg = error_msg[:100] + "..."
                section += f" ({error_msg})"

            section += "\n"

        section += """
---

### D. Timestamp Information

"""
        section += f"""
**Assessment Timeline:**
- Assessment Started: `{metadata['timestamp']}`
- Report Generated: `{datetime.now().isoformat()}`
- Duration: Automated scan (varies by network conditions)

**Target Information:**
- Target: `{metadata['target']}`
- Domain: `{metadata['domain']}`
"""

        # Add DNS info if available
        dns_data = recon.get("dns_lookup", {})
        if dns_data.get("status") == "success":
            section += f"- Resolved IP: `{dns_data.get('ip_address', 'N/A')}`\n"

        section += """
---

### E. Definitions & Glossary

**Common Security Terms:**

- **A Record:** DNS record that maps domain to IPv4 address
- **CSP (Content Security Policy):** HTTP header that prevents XSS by controlling resource loading
- **DMARC:** Email authentication protocol that builds on SPF and DKIM
- **HSTS:** HTTP Strict Transport Security - forces HTTPS connections
- **IDOR:** Insecure Direct Object References - access control vulnerability
- **MX Record:** Mail Exchange record for email routing
- **OSINT:** Open Source Intelligence - publicly available information gathering
- **OWASP:** Open Web Application Security Project - security standards organization
- **SPF (Sender Policy Framework):** Email authentication to prevent spoofing
- **TLS:** Transport Layer Security - encryption protocol for secure communications
- **WAF:** Web Application Firewall - filters malicious HTTP traffic
- **XSS:** Cross-Site Scripting - injection attack through untrusted data

**Severity Levels:**

- 🔴 **CRITICAL:** Immediate action required - severe risk of compromise
- 🟠 **HIGH:** Significant risk - should be addressed urgently
- 🟡 **MEDIUM:** Moderate risk - should be addressed in near term
- 🟢 **LOW:** Minor risk - address when resources permit
- [o] **INFO:** Informational - no immediate security impact

---

### F. Limitations & Disclaimers

**Assessment Limitations:**

1. **Automated Scanning:**
   - This assessment used automated tools which may not detect all vulnerabilities
   - Manual penetration testing is recommended for comprehensive coverage
   - False positives and false negatives are possible

2. **Network Conditions:**
   - Some checks may fail due to network timeouts or connectivity issues
   - Firewalls and WAFs may block certain scan attempts
   - Results reflect the state at the time of scanning

3. **Scope:**
   - Assessment focused on publicly accessible interfaces
   - Internal networks and authenticated areas may require separate testing
   - Source code review not included in this automated assessment

4. **Recommendations:**
   - Recommendations are general best practices
   - Should be evaluated in context of your specific environment
   - Consult security professionals before implementing changes

**Disclaimer:**
This report is provided for informational and educational purposes. The assessment tools used are non-invasive and designed for authorized security testing. Always ensure you have proper authorization before conducting security assessments.

---

### G. Next Steps

1. **Prioritize Findings:** Review critical and high-priority items first
2. **Verify Results:** Manually verify automated findings before remediation
3. **Create Remediation Plan:** Assign owners and timelines for each recommendation
4. **Implement Fixes:** Address vulnerabilities in priority order
5. **Retest:** Run assessment again after fixes to verify effectiveness
6. **Continuous Monitoring:** Schedule regular security assessments
7. **Document Changes:** Maintain log of security improvements

---

### H. Contact & Support

**For Questions About This Report:**
- Review the detailed sections above
- Consult OWASP documentation for specific vulnerabilities
- Engage security professionals for remediation assistance

**Security Resources:**
- OWASP: https://owasp.org
- NIST: https://www.nist.gov/cyberframework
- SANS: https://www.sans.org
- CIS Controls: https://www.cisecurity.org

---

**End of Report**

*Generated by Advanced Security Assessment Tool*
*Report Version: 2.0*
*Framework: OWASP-aligned, Multi-layered Security Assessment*
"""

        return section


def main():
    """Main entry point"""
    if len(sys.argv) < 2:
        print("Usage: python report_generator_advanced.py <target> [output_dir]")
        sys.exit(1)

    target = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else "results/reports"

    # Validate target
    print(f"[*] Starting advanced assessment for: {target}")
    validation = validate_target(target)
    if not validation.get("valid"):
        print(f"[!] Target validation failed: {validation.get('error')}")
        sys.exit(1)

    print("[[+]] Target validated successfully")

    # Collect data
    collector = SecurityAssessmentCollector(target)

    try:
        collector.collect_reconnaissance_data()
        collector.collect_vulnerability_data()
        collector.analyze_security_posture()
    except Exception as e:
        print(f"[!] Error during data collection: {e}")

    # Generate report
    print("\n[*] Generating detailed report...")
    generator = DetailedReportGenerator(collector)
    report_md = generator.generate_markdown_report()

    # Save report
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = target.replace("/", "_").replace(":", "_").replace("#", "_")

    report_file = Path(output_dir) / f"{safe_target}_{timestamp}_detailed.md"
    report_file.write_text(report_md, encoding="utf-8")

    print(f"[[+]] Report saved to: {report_file}")

    # Also save JSON data
    json_file = Path(output_dir) / f"{safe_target}_{timestamp}_data.json"
    json_file.write_text(
        json.dumps(collector.get_all_findings(), indent=2, ensure_ascii=False),
        encoding="utf-8"
    )

    print(f"[[+]] Raw data saved to: {json_file}")

    print("\n[[+]] Advanced report generation complete!")


if __name__ == "__main__":
    main()
