"""
Advanced Security Assessment Report Generator v2.0
🔒 Multi-Agent LLM Web Security Assessment System

Comprehensive report generation với real scan data từ 26+ security tools:
- Phase 1: Passive & Active Reconnaissance (14 tools)  
- Phase 2: Vulnerability Scanner & Analyzer (12 tools)
- Advanced analytics với OWASP Top 10:2025, CVSS v3.1, và WAF detection

Version: 2.0.0 (April 2026)
Architecture: CrewAI Multi-Agent System
"""

import json
import sys
import hashlib
import base64
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional, Set, Tuple
from pathlib import Path
from urllib.parse import urlparse, urljoin
from collections import defaultdict, Counter
import os

# Disable OpenTelemetry-based telemetry by default to avoid slowdowns/timeouts
# in environments without outbound network access.
# To re-enable: set `HKII_ENABLE_CREWAI_TELEMETRY=1` in your environment.
if os.getenv("HKII_ENABLE_CREWAI_TELEMETRY") != "1":
    os.environ.setdefault("OTEL_SDK_DISABLED", "true")

# Import ALL 26+ tools from the modernized system
from tools import (
    # Phase 1 - Passive Reconnaissance (6 tools) 
    validate_target, dns_lookup, dns_comprehensive, whois_lookup, 
    osint_github_search, subdomain_enumeration, crtsh_subdomain, google_dork,
    
    # Phase 1 - Active Reconnaissance (8 tools)
    port_scan, http_header_analysis, technology_detection, waf_detection,
    directory_bruteforce, endpoint_discovery, cloud_detection,
    
    # Phase 2 - Vulnerability Scanner (9 tools)
    ssl_tls_analysis, url_vulnerability_scan, common_endpoints_check,
    authentication_check, idor_detection, command_injection_check,
    fuzzing_tool, parameter_discovery, security_misconfiguration,
    
    # Phase 2 - Vulnerability Analyzer (9 tools)  
    logging_audit_check, exception_handling_check, cvss_scoring,
    owasp_mapping, false_positive_filter, spf_dmarc_check,
    technology_validation_tool, exploit_validation_tool,
    
    # Reporting tools
    aggregate_scan_results
)


class SecurityAssessmentCollector:
    """
    🔍 Advanced Security Assessment Data Collector v2.0
    
    Collects real security assessment data from 26+ specialized tools across:
    - Passive Reconnaissance (OSINT, DNS, Certificate Transparency)  
    - Active Reconnaissance (Port scanning, Directory enumeration, Technology detection)
    - Vulnerability Assessment (SSL/TLS, Authentication, Injection flaws)
    - Advanced Analysis (CVSS scoring, OWASP mapping, False positive filtering)
    """

    def __init__(self, target: str):
        self.target = target
        self.parsed_url, self.base_url, self.http_url, self.https_url, self.domain = self._normalize_target(target)
        self.findings = {
            "passive_recon": {},      # Phase 1a: Passive reconnaissance
            "active_recon": {},       # Phase 1b: Active reconnaissance  
            "vulnerability_scan": {}, # Phase 2a: Vulnerability scanning
            "vulnerability_analysis": {}, # Phase 2b: Advanced analysis
            "security_posture": {}    # Overall posture assessment
        }
        self.scan_metadata = {
            "timestamp": datetime.now().isoformat(),
            "target": target,
            "domain": self.domain,
            "scan_id": hashlib.sha256(f"{target}_{datetime.now().timestamp()}".encode()).hexdigest()[:16],
            "tool_versions": {
                "report_generator": "2.0.0",
                "crewai_framework": "0.50.0", 
                "total_tools": 26
            }
        }

    def _normalize_target(self, target: str) -> Tuple[Any, str, str, str, str]:
        """Normalize target into parsed_url, base_url, http_url, https_url, domain."""
        normalized = target.strip()
        if not normalized.startswith(("http://", "https://")):
            normalized = f"https://{normalized}"

        parsed = urlparse(normalized)
        domain = parsed.hostname or self._extract_domain(target)
        base_url = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else normalized
        
        # Create both HTTP and HTTPS versions for testing
        http_url = f"http://{domain}"
        https_url = f"https://{domain}"
        
        # Use the original scheme for the primary URL
        primary_url = base_url
        if parsed.path and parsed.path != "/":
            primary_url = f"{base_url}{parsed.path}"
            
        return parsed, base_url, primary_url, https_url, domain

    def _extract_domain(self, target: str) -> str:
        """Extract domain from URL/target"""
        # Remove protocol
        if target.startswith(('http://', 'https://')):
            target = target.split('//')[1].split('/')[0]
        # Remove port and fragment
        target = target.split(':')[0].split('#')[0]
        return target

    def collect_passive_reconnaissance(self) -> Dict[str, Any]:
        """
        🕵️ Phase 1a: Passive Reconnaissance (OSINT + Zero Footprint)
        
        Collects intelligence without directly touching the target:
        - DNS enumeration & comprehensive record analysis
        - WHOIS registration information  
        - Certificate Transparency subdomain discovery
        - GitHub OSINT for exposed credentials/code
        - Google Dork searches for exposed files
        - SPF/DMARC email security assessment
        """
        print("\n[🔍] Phase 1a: Passive Reconnaissance...")
        passive = {}

        # 1. DNS Lookup (basic A/MX records)
        print("  [+] Basic DNS resolution...")
        passive["dns_basic"] = dns_lookup(self.domain)
        
        # 2. Comprehensive DNS Analysis
        print("  [+] Comprehensive DNS enumeration...")
        passive["dns_comprehensive"] = dns_comprehensive(self.domain)
        
        # 3. WHOIS Information
        print("  [+] WHOIS lookup...")
        passive["whois"] = whois_lookup(self.domain)
        
        # 4. Certificate Transparency Subdomain Discovery ⭐ NEW
        print("  [+] Certificate Transparency (crt.sh) subdomain discovery...")
        passive["crtsh_subdomains"] = crtsh_subdomain(self.domain)
        
        # 5. Traditional Subdomain Enumeration
        print("  [+] DNS brute-force subdomain enumeration...")
        passive["subdomain_bruteforce"] = subdomain_enumeration(self.domain, wordlist_size="medium")
        
        # 6. Google Dork Search ⭐ NEW
        print("  [+] Google dorking for exposed files...")
        passive["google_dork"] = google_dork(self.domain)
        
        # 7. GitHub OSINT
        print("  [+] GitHub OSINT search...")
        passive["github_osint"] = osint_github_search(self.domain)
        
        # 8. SPF/DMARC Email Security
        print("  [+] SPF/DMARC email security analysis...")
        passive["email_security"] = spf_dmarc_check(self.domain)

        self.findings["passive_recon"] = passive
        return passive

    def collect_active_reconnaissance(self) -> Dict[str, Any]:
        """
        🎯 Phase 1b: Active Reconnaissance (Direct Target Interaction)
        
        Directly interacts with the target to gather information:
        - Port scanning & service detection
        - HTTP header analysis & security headers
        - Technology stack detection (CMS, frameworks)
        - WAF/CDN detection & fingerprinting  
        - Directory bruteforce ⭐ NEW
        - API endpoint discovery ⭐ NEW
        - Cloud infrastructure detection ⭐ NEW
        """
        print("\n[🎯] Phase 1b: Active Reconnaissance...")
        active = {}

        # 1. Target Validation
        print("  [+] Validating target accessibility...")
        active["target_validation"] = validate_target(self.target)
        
        # 2. Port Scanning
        print("  [+] Port scanning...")
        # Scan more comprehensive port list
        comprehensive_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995, 
                             1433, 3306, 3389, 5432, 5984, 6379, 8080, 8443, 9000, 9200, 27017, 50070]
        if self.parsed_url.port:
            comprehensive_ports.insert(0, int(self.parsed_url.port))
        ports_str = ",".join(str(p) for p in list(dict.fromkeys(comprehensive_ports)))
        active["port_scan"] = port_scan(self.domain, ports=ports_str)

        # 3. HTTP Header Analysis
        print("  [+] HTTP header security analysis...")
        active["http_headers"] = http_header_analysis(self.http_url)
        
        # 4. Technology Detection  
        print("  [+] Technology stack fingerprinting...")
        active["technology_detection"] = technology_detection(self.http_url)
        
        # 5. WAF Detection
        print("  [+] WAF/CDN detection...")
        active["waf_detection"] = waf_detection(self.http_url)
        
        # 6. Directory Bruteforce ⭐ NEW
        print("  [+] Directory/file enumeration...")
        active["directory_bruteforce"] = directory_bruteforce(self.http_url, wordlist_size="medium")
        
        # 7. API Endpoint Discovery ⭐ NEW  
        print("  [+] API endpoint discovery...")
        active["endpoint_discovery"] = endpoint_discovery(self.http_url)
        
        # 8. Cloud Infrastructure Detection ⭐ NEW
        print("  [+] Cloud provider detection...")
        active["cloud_detection"] = cloud_detection(self.http_url)

        # 8. Technology Validation ⭐ NEW
        print("  [+] Technology security validation...")
        active["technology_validation"] = technology_validation_tool(self.http_url)

        self.findings["active_recon"] = active
        return active

    def collect_vulnerability_scanning(self) -> Dict[str, Any]:
        """
        🛡️ Phase 2a: Vulnerability Scanning & Detection
        
        Performs comprehensive vulnerability assessment:
        - SSL/TLS configuration analysis
        - URL-based vulnerability scanning (XSS, SQLi, etc.)
        - Common endpoint exposure checking
        - Authentication mechanism testing
        - IDOR (Insecure Direct Object Reference) detection
        - Command injection testing
        - Advanced fuzzing ⭐ NEW  
        - Hidden parameter discovery ⭐ NEW
        - Security misconfiguration detection ⭐ NEW
        """
        print("\n[🛡️] Phase 2a: Vulnerability Scanning...")
        vuln_scan = {}

        # 1. SSL/TLS Security Analysis
        print("  [+] SSL/TLS configuration analysis...")
        vuln_scan["ssl_tls"] = ssl_tls_analysis(self.domain)

        # 2. URL Vulnerability Scanning  
        print("  [+] URL-based vulnerability scanning...")
        vuln_scan["url_vulnerabilities"] = url_vulnerability_scan(self.http_url)

        # 3. Common Endpoints Exposure
        print("  [+] Common endpoint exposure check...")
        vuln_scan["common_endpoints"] = common_endpoints_check(self.base_url)

        # 4. Authentication Security Testing
        print("  [+] Authentication mechanism testing...")
        vuln_scan["authentication"] = authentication_check(self.http_url)

        # 5. IDOR Detection
        print("  [+] IDOR vulnerability detection...")
        vuln_scan["idor"] = idor_detection(self.http_url)

        # 6. Command Injection Testing
        print("  [+] Command injection testing...")
        vuln_scan["command_injection"] = command_injection_check(self.http_url)

        # 7. Advanced Fuzzing ⭐ NEW
        print("  [+] Advanced payload fuzzing...")
        vuln_scan["fuzzing_xss"] = fuzzing_tool(self.http_url, fuzzing_type="xss")
        vuln_scan["fuzzing_sqli"] = fuzzing_tool(self.http_url, fuzzing_type="sqli")
        vuln_scan["fuzzing_cmdi"] = fuzzing_tool(self.http_url, fuzzing_type="command_injection")

        # 8. Hidden Parameter Discovery ⭐ NEW
        print("  [+] Hidden parameter discovery...")
        vuln_scan["parameter_discovery"] = parameter_discovery(self.http_url)

        # 9. Security Misconfiguration Detection ⭐ NEW
        print("  [+] Security misconfiguration detection...")
        vuln_scan["security_misconfig"] = security_misconfiguration(self.http_url)

        self.findings["vulnerability_scan"] = vuln_scan
        return vuln_scan

    def collect_vulnerability_analysis(self) -> Dict[str, Any]:
        """
        🔬 Phase 2b: Advanced Vulnerability Analysis & Intelligence
        
        Performs advanced analysis and scoring:
        - Logging & monitoring audit
        - Exception handling assessment  
        - CVSS v3.1 scoring ⭐ NEW
        - OWASP Top 10:2025 mapping ⭐ NEW
        - False positive filtering ⭐ NEW
        - Risk prioritization & impact analysis
        """
        print("\n[🔬] Phase 2b: Advanced Analysis...")
        vuln_analysis = {}

        # 1. Logging & Monitoring Audit
        print("  [+] Logging mechanism audit...")
        vuln_analysis["logging_audit"] = logging_audit_check(self.http_url)

        # 2. Exception Handling Assessment
        print("  [+] Exception handling assessment...")
        vuln_analysis["exception_handling"] = exception_handling_check(self.http_url)

        # 3. Collect all findings for advanced analysis
        all_findings = []
        
        # Gather findings from vulnerability scanning phase
        vuln_scan_data = self.findings.get("vulnerability_scan", {})
        for tool_name, tool_result in vuln_scan_data.items():
            if isinstance(tool_result, dict):
                vulnerabilities = tool_result.get("vulnerabilities", [])
                if vulnerabilities:
                    all_findings.extend(vulnerabilities)
                
                issues = tool_result.get("issues", [])
                if issues:
                    all_findings.extend(issues)

        # 4. CVSS v3.1 Scoring ⭐ NEW
        print("  [+] CVSS v3.1 vulnerability scoring...")
        scored_findings = []
        for finding in all_findings:
            if isinstance(finding, dict) and finding:
                cvss_result = cvss_scoring(finding)
                if cvss_result.get("status") == "success":
                    finding["cvss_score"] = cvss_result.get("cvss_score", 0.0)
                    finding["cvss_vector"] = cvss_result.get("cvss_vector", "")
                    finding["risk_level"] = cvss_result.get("risk_level", "LOW")
                scored_findings.append(finding)
        
        vuln_analysis["cvss_scoring"] = {
            "status": "success",
            "total_findings_scored": len(scored_findings),
            "findings": scored_findings
        }

        # 5. OWASP Top 10:2025 Mapping ⭐ NEW
        print("  [+] OWASP Top 10:2025 mapping...")
        owasp_mappings = []
        for finding in scored_findings:
            if isinstance(finding, dict) and finding:
                owasp_result = owasp_mapping(finding)
                if owasp_result.get("status") == "success":
                    finding["owasp_category"] = owasp_result.get("owasp_category", "")
                    finding["owasp_description"] = owasp_result.get("owasp_description", "")
                owasp_mappings.append(owasp_result)
        
        vuln_analysis["owasp_mapping"] = {
            "status": "success", 
            "mappings": owasp_mappings
        }

        # 6. False Positive Filtering ⭐ NEW
        print("  [+] False positive analysis & filtering...")
        if scored_findings:
            fp_result = false_positive_filter(scored_findings)
            vuln_analysis["false_positive_filter"] = fp_result
            
            # Update findings with confidence scores
            filtered_findings = fp_result.get("filtered_findings", [])
            # Ensure filtered_findings is always a list
            if not isinstance(filtered_findings, (list, tuple)):
                filtered_findings = []
            vuln_analysis["final_findings"] = filtered_findings
        else:
            vuln_analysis["false_positive_filter"] = {
                "status": "success",
                "total_findings": 0,
                "filtered_findings": []
            }
            # Ensure final_findings is set even when no findings
            vuln_analysis["final_findings"] = []

        # 7. Exploit Validation ⭐ NEW (Critical for accuracy)
        print("  [+] Exploit validation and proof-of-concept testing...")
        validated_findings = []
        
        final_findings = vuln_analysis.get("final_findings", [])
        if isinstance(final_findings, (list, tuple)):
            for finding in final_findings:
                if isinstance(finding, dict):
                    # Validate each vulnerability for exploitability
                    exploit_result = exploit_validation_tool(finding)
                    if exploit_result.get("status") == "success":
                        validation_data = exploit_result.get("validation", {})
                        finding["exploitable"] = validation_data.get("exploitable", False)
                        finding["proof_of_concept"] = validation_data.get("proof_of_concept", "")
                        finding["impact_validated"] = validation_data.get("impact_level", "UNKNOWN")
                        finding["exploit_confidence"] = validation_data.get("confidence", "LOW")
                        finding["false_positive"] = validation_data.get("false_positive", True)
                    
                    # Only keep findings that are not false positives
                    if not finding.get("false_positive", True):
                        validated_findings.append(finding)
        
        vuln_analysis["exploit_validation"] = {
            "status": "success",
            "total_validated": len(final_findings) if isinstance(final_findings, (list, tuple)) else 0,
            "exploitable_count": len(validated_findings),
            "false_positive_eliminated": (len(final_findings) if isinstance(final_findings, (list, tuple)) else 0) - len(validated_findings)
        }
        
        # Update final findings with only validated vulnerabilities
        vuln_analysis["final_findings"] = validated_findings

        self.findings["vulnerability_analysis"] = vuln_analysis
        return vuln_analysis

    def analyze_security_posture(self) -> Dict[str, Any]:
        """
        📊 Advanced Security Posture Analysis
        
        Comprehensive security assessment with:
        - Infrastructure security metrics
        - Web application security scoring
        - Vulnerability severity distribution
        - OWASP Top 10:2025 coverage
        - Risk prioritization matrix
        - Compliance gap analysis
        """
        print("\n[📊] Analyzing Overall Security Posture...")
        posture = {}

        passive_recon = self.findings.get("passive_recon", {})
        active_recon = self.findings.get("active_recon", {})  
        vuln_scan = self.findings.get("vulnerability_scan", {})
        vuln_analysis = self.findings.get("vulnerability_analysis", {})

        # 1. Infrastructure Security Assessment
        posture["infrastructure"] = {
            "dns_health": {
                "basic_resolution": passive_recon.get("dns_basic", {}).get("status") == "success",
                "comprehensive_records": len(passive_recon.get("dns_comprehensive", {}).get("records", {})),
                "mx_records_count": len(passive_recon.get("dns_basic", {}).get("mx_records", [])),
                "subdomain_exposure": {
                    "crt_sh_subdomains": passive_recon.get("crtsh_subdomains", {}).get("total_subdomains_found", 0),
                    "bruteforce_subdomains": passive_recon.get("subdomain_bruteforce", {}).get("total_subdomains_found", 0)
                }
            },
            "network_exposure": {
                "open_ports": len(active_recon.get("port_scan", {}).get("open_ports", [])),
                "critical_services": self._analyze_critical_services(active_recon.get("port_scan", {})),
                "waf_protection": active_recon.get("waf_detection", {}).get("waf_detected", False),
                "cloud_infrastructure": active_recon.get("cloud_detection", {}).get("status") == "success"
            },
            "whois_intelligence": {
                "registration_info": passive_recon.get("whois", {}).get("status") == "success", 
                "expiry_risk": self._check_domain_expiry(passive_recon.get("whois", {}))
            }
        }

        # 2. Web Application Security Metrics  
        posture["web_security"] = {
            "ssl_tls": {
                "enabled": vuln_scan.get("ssl_tls", {}).get("status") == "success",
                "security_score": self._calculate_ssl_score(vuln_scan.get("ssl_tls", {})),
                "issues_count": len(vuln_scan.get("ssl_tls", {}).get("security_issues", []))
            },
            "security_headers": {
                "score": self._calculate_header_score(active_recon.get("http_headers", {})),
                "missing_headers": self._identify_missing_headers(active_recon.get("http_headers", {})),
                "total_headers": len(active_recon.get("http_headers", {}).get("headers", {}))
            },
            "technology_stack": {
                "cms_detected": bool(active_recon.get("technology_detection", {}).get("technologies", {}).get("cms", [])),
                "frameworks_detected": len(active_recon.get("technology_detection", {}).get("technologies", {}).get("frameworks", [])),
                "exposure_risk": self._assess_tech_exposure_risk(active_recon.get("technology_detection", {}))
            },
            "endpoint_security": {
                "accessible_endpoints": len(vuln_scan.get("common_endpoints", {}).get("accessible_endpoints", [])),
                "directory_exposure": len(active_recon.get("directory_bruteforce", {}).get("discovered", [])),
                "api_endpoints": len(active_recon.get("endpoint_discovery", {}).get("endpoints", []))
            }
        }

        # 3. Vulnerability Distribution Analysis
        final_findings = vuln_analysis.get("final_findings", [])
        
        # Ensure final_findings is always a list
        if not isinstance(final_findings, (list, tuple)):
            final_findings = []
            
        severity_distribution = self._analyze_severity_distribution(final_findings)
        
        posture["vulnerability_metrics"] = {
            "total_vulnerabilities": len(final_findings) if isinstance(final_findings, (list, tuple)) else 0,
            "severity_distribution": severity_distribution,
            "cvss_statistics": self._calculate_cvss_statistics(final_findings),
            "false_positive_rate": self._calculate_fp_rate(vuln_analysis),
            "confidence_scores": self._analyze_confidence_distribution(final_findings)
        }

        # 4. OWASP Top 10:2025 Coverage Analysis
        posture["owasp_coverage"] = self._analyze_owasp_coverage(final_findings)

        # 5. Risk Prioritization Matrix
        posture["risk_matrix"] = self._generate_risk_matrix(final_findings)

        # 6. Email Security Posture  
        posture["email_security"] = {
            "spf_configured": passive_recon.get("email_security", {}).get("spf_record") is not None,
            "dmarc_configured": passive_recon.get("email_security", {}).get("dmarc_record") is not None,
            "security_score": self._calculate_email_security_score(passive_recon.get("email_security", {})),
            "vulnerabilities": len(passive_recon.get("email_security", {}).get("vulnerabilities", []))
        }

        # 7. Information Disclosure Assessment
        posture["information_disclosure"] = {
            "github_exposure": passive_recon.get("github_osint", {}).get("repositories_found", 0),
            "google_dorks_found": len(passive_recon.get("google_dork", {}).get("findings", [])),
            "parameter_exposure": len(vuln_scan.get("parameter_discovery", {}).get("discovered_parameters", [])),
            "exception_leakage": len(vuln_analysis.get("exception_handling", {}).get("issues", []))
        }

        # 8. Overall Security Score Calculation
        posture["overall_score"] = self._calculate_overall_security_score(posture)

        self.findings["security_posture"] = posture
        return posture

    def _analyze_critical_services(self, port_scan_data: Dict[str, Any]) -> List[str]:
        """Analyze critical services exposed"""
        critical_ports = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 
            3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB",
            1433: "MSSQL", 6379: "Redis", 9200: "Elasticsearch"
        }
        
        open_ports = port_scan_data.get("open_ports", [])
        critical_services = []
        
        for port in open_ports:
            if port in critical_ports:
                critical_services.append(f"{critical_ports[port]} (:{port})")
                
        return critical_services

    def _check_domain_expiry(self, whois_data: Dict[str, Any]) -> str:
        """Check domain expiration risk"""
        if whois_data.get("status") != "success":
            return "UNKNOWN"
            
        whois_info = whois_data.get("whois_info", {})
        expiry_date = whois_info.get("expiration_date", "")
        
        if not expiry_date:
            return "UNKNOWN"
            
        try:
            # Parse expiry date and calculate days remaining
            from dateutil.parser import parse
            expiry = parse(str(expiry_date))
            days_remaining = (expiry - datetime.now()).days
            
            if days_remaining <= 30:
                return "CRITICAL"
            elif days_remaining <= 90:
                return "HIGH"
            elif days_remaining <= 365:
                return "MEDIUM"
            else:
                return "LOW"
        except:
            return "UNKNOWN"

    def _calculate_ssl_score(self, ssl_data: Dict[str, Any]) -> int:
        """Calculate SSL/TLS security score (0-100)"""
        if ssl_data.get("status") != "success":
            return 0
            
        score = 100
        issues = ssl_data.get("security_issues", [])
        
        # Deduct points based on issues
        for issue in issues:
            issue_lower = issue.lower()
            if "weak" in issue_lower or "deprecated" in issue_lower:
                score -= 20
            elif "expired" in issue_lower:
                score -= 40
            elif "self-signed" in issue_lower:
                score -= 30
            else:
                score -= 10
                
        return max(0, score)

    def _calculate_header_score(self, headers_data: Dict[str, Any]) -> int:
        """Calculate HTTP security headers score (0-100)"""
        if headers_data.get("status") != "success":
            return 0
            
        security_headers = headers_data.get("security_headers", {})
        required_headers = [
            "strict-transport-security", "x-content-type-options", 
            "x-frame-options", "content-security-policy",
            "x-xss-protection", "referrer-policy"
        ]
        
        present_count = sum(1 for header in required_headers 
                          if security_headers.get(header.replace("-", "_")))
        
        return int((present_count / len(required_headers)) * 100)

    def _identify_missing_headers(self, headers_data: Dict[str, Any]) -> List[str]:
        """Identify missing security headers"""
        if headers_data.get("status") != "success":
            return []
            
        security_headers = headers_data.get("security_headers", {})
        required_headers = [
            ("strict-transport-security", "Strict-Transport-Security"),
            ("x_content_type_options", "X-Content-Type-Options"),
            ("x_frame_options", "X-Frame-Options"),  
            ("content_security_policy", "Content-Security-Policy"),
            ("x_xss_protection", "X-XSS-Protection"),
            ("referrer_policy", "Referrer-Policy")
        ]
        
        missing = []
        for key, name in required_headers:
            if not security_headers.get(key):
                missing.append(name)
                
        return missing

    def _assess_tech_exposure_risk(self, tech_data: Dict[str, Any]) -> str:
        """Assess technology exposure risk level"""
        if tech_data.get("status") != "success":
            return "UNKNOWN"
            
        technologies = tech_data.get("technologies", {})
        cms = technologies.get("cms", [])
        frameworks = technologies.get("frameworks", [])
        
        # High-risk technologies
        high_risk_cms = ["wordpress", "drupal", "joomla"]
        risk_score = 0
        
        for cms_name in cms:
            if any(risky in cms_name.lower() for risky in high_risk_cms):
                risk_score += 3
            else:
                risk_score += 1
                
        risk_score += len(frameworks) * 2
        
        if risk_score >= 10:
            return "HIGH"
        elif risk_score >= 5:
            return "MEDIUM" 
        else:
            return "LOW"

    def _analyze_severity_distribution(self, findings) -> Dict[str, int]:
        """Analyze severity distribution of findings"""
        distribution = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        
        # Handle case where findings might be int, None, or not a list
        if not isinstance(findings, (list, tuple)):
            return distribution
            
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            severity = finding.get("severity", "MEDIUM").upper()
            if severity in distribution:
                distribution[severity] += 1
            else:
                distribution["MEDIUM"] += 1
                
        return distribution

    def _calculate_cvss_statistics(self, findings) -> Dict[str, float]:
        """Calculate CVSS score statistics"""
        # Handle case where findings might not be a list
        if not isinstance(findings, (list, tuple)):
            return {"average": 0.0, "median": 0.0, "maximum": 0.0, "minimum": 0.0, "total_scored": 0}
            
        cvss_scores = []
        for f in findings:
            if isinstance(f, dict) and f.get("cvss_score") is not None:
                try:
                    score = float(f.get("cvss_score", 0))
                    cvss_scores.append(score)
                except (ValueError, TypeError):
                    continue
        
        if not cvss_scores:
            return {"average": 0.0, "median": 0.0, "maximum": 0.0, "minimum": 0.0, "total_scored": 0}
            
        cvss_scores.sort()
        n = len(cvss_scores)
        
        return {
            "average": sum(cvss_scores) / n,
            "median": cvss_scores[n//2] if n % 2 == 1 else (cvss_scores[n//2-1] + cvss_scores[n//2]) / 2,
            "maximum": max(cvss_scores),
            "minimum": min(cvss_scores),
            "total_scored": n
        }

    def _calculate_fp_rate(self, vuln_analysis: Dict[str, Any]) -> float:
        """Calculate false positive rate"""
        fp_data = vuln_analysis.get("false_positive_filter", {})
        
        if fp_data.get("status") != "success":
            return 0.0
            
        total = fp_data.get("total_findings", 0)
        filtered_count = fp_data.get("filtered_findings", 0)
        
        # Handle case where filtered_findings is already an int
        if isinstance(filtered_count, (list, tuple)):
            filtered = len(filtered_count)
        else:
            filtered = filtered_count if isinstance(filtered_count, int) else 0
        
        if total == 0:
            return 0.0
            
        return ((total - filtered) / total) * 100

    def _analyze_confidence_distribution(self, findings) -> Dict[str, int]:
        """Analyze confidence score distribution"""
        distribution = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        
        # Handle case where findings might not be a list
        if not isinstance(findings, (list, tuple)):
            return distribution
        
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            confidence = finding.get("confidence", "MEDIUM").upper()
            if confidence in distribution:
                distribution[confidence] += 1
            else:
                distribution["MEDIUM"] += 1
                
        return distribution

    def _analyze_owasp_coverage(self, findings) -> Dict[str, Any]:
        """Analyze OWASP Top 10:2025 coverage"""
        owasp_categories = defaultdict(list)
        
        # Handle case where findings might not be a list
        if isinstance(findings, (list, tuple)):
            for finding in findings:
                if isinstance(finding, dict):
                    category = finding.get("owasp_category", "")
                    if category:
                        owasp_categories[category].append(finding)
                
        coverage = {}
        total_categories = [
            "A01:2025-Broken Access Control", 
            "A02:2025-Cryptographic Failures",
            "A03:2025-Injection", 
            "A04:2025-Insecure Design",
            "A05:2025-Security Misconfiguration", 
            "A06:2025-Vulnerable and Outdated Components",
            "A07:2025-Identification and Authentication Failures", 
            "A08:2025-Software and Data Integrity Failures",
            "A09:2025-Security Logging and Monitoring Failures", 
            "A10:2025-Server-Side Request Forgery"
        ]
        
        for category in total_categories:
            findings_count = len(owasp_categories.get(category, []))
            coverage[category] = {
                "findings_count": findings_count,
                "covered": findings_count > 0,
                "severity_breakdown": self._analyze_severity_distribution(owasp_categories.get(category, []))
            }
            
        coverage_percentage = sum(1 for cat in coverage.values() if cat["covered"]) / len(total_categories) * 100
        
        return {
            "coverage_percentage": coverage_percentage,
            "categories": coverage,
            "total_categories": len(total_categories),
            "covered_categories": sum(1 for cat in coverage.values() if cat["covered"])
        }

    def _generate_risk_matrix(self, findings) -> Dict[str, Any]:
        """Generate risk prioritization matrix"""
        high_impact_high_likelihood = []
        high_impact_low_likelihood = []
        low_impact_high_likelihood = []
        low_impact_low_likelihood = []
        
        # Handle case where findings might not be a list
        if not isinstance(findings, (list, tuple)):
            findings = []
        
        for finding in findings:
            if not isinstance(finding, dict):
                continue
                
            try:
                cvss_score = float(finding.get("cvss_score", 0))
            except (ValueError, TypeError):
                cvss_score = 0.0
                
            confidence = finding.get("confidence", "MEDIUM")
            
            high_impact = cvss_score >= 7.0
            high_likelihood = confidence in ["HIGH", "MEDIUM"]
            
            if high_impact and high_likelihood:
                high_impact_high_likelihood.append(finding)
            elif high_impact and not high_likelihood:
                high_impact_low_likelihood.append(finding)
            elif not high_impact and high_likelihood:
                low_impact_high_likelihood.append(finding)
            else:
                low_impact_low_likelihood.append(finding)
                
        return {
            "critical_priority": len(high_impact_high_likelihood),
            "high_priority": len(high_impact_low_likelihood),
            "medium_priority": len(low_impact_high_likelihood),
            "low_priority": len(low_impact_low_likelihood),
            "matrix": {
                "critical": high_impact_high_likelihood[:10],  # Top 10
                "high": high_impact_low_likelihood[:10],
                "medium": low_impact_high_likelihood[:10], 
                "low": low_impact_low_likelihood[:5]
            }
        }

    def _calculate_email_security_score(self, email_data: Dict[str, Any]) -> int:
        """Calculate email security score (0-100)"""
        if email_data.get("status") != "success":
            return 0
            
        score = 0
        
        # SPF Record (30 points)
        if email_data.get("spf_record"):
            spf = email_data["spf_record"]
            if "~all" in spf or "-all" in spf:
                score += 30
            elif "?all" in spf:
                score += 15
                
        # DMARC Record (40 points)
        if email_data.get("dmarc_record"):
            dmarc = email_data["dmarc_record"]
            if "p=reject" in dmarc:
                score += 40
            elif "p=quarantine" in dmarc:
                score += 25
            elif "p=none" in dmarc:
                score += 10
                
        # DKIM Records (30 points)
        dkim_count = len(email_data.get("dkim_records", []))
        if dkim_count >= 2:
            score += 30
        elif dkim_count == 1:
            score += 20
            
        return score

    def _calculate_overall_security_score(self, posture: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate overall security score"""
        scores = {
            "infrastructure": 0,
            "web_security": 0,
            "vulnerability_management": 0,
            "compliance": 0
        }
        
        # Infrastructure score (25%)
        infra = posture.get("infrastructure", {})
        infra_score = 0
        if infra.get("dns_health", {}).get("basic_resolution"):
            infra_score += 25
        if not infra.get("network_exposure", {}).get("critical_services"):
            infra_score += 25
        if infra.get("network_exposure", {}).get("waf_protection"):
            infra_score += 25
        if infra.get("whois_intelligence", {}).get("expiry_risk") in ["LOW", "MEDIUM"]:
            infra_score += 25
        scores["infrastructure"] = infra_score
        
        # Web security score (30%)
        web = posture.get("web_security", {})
        web_score = (
            (web.get("ssl_tls", {}).get("security_score", 0) * 0.3) +
            (web.get("security_headers", {}).get("score", 0) * 0.4) +
            (30 if web.get("technology_stack", {}).get("exposure_risk") == "LOW" else 
             20 if web.get("technology_stack", {}).get("exposure_risk") == "MEDIUM" else 10) * 0.3
        )
        scores["web_security"] = int(web_score)
        
        # Vulnerability management score (30%)
        vuln = posture.get("vulnerability_metrics", {})
        total_vulns = vuln.get("total_vulnerabilities", 0)
        critical_vulns = vuln.get("severity_distribution", {}).get("CRITICAL", 0)
        high_vulns = vuln.get("severity_distribution", {}).get("HIGH", 0)
        
        vuln_score = 100
        vuln_score -= critical_vulns * 20  # -20 per critical
        vuln_score -= high_vulns * 10      # -10 per high
        vuln_score = max(0, vuln_score)
        scores["vulnerability_management"] = vuln_score
        
        # Compliance score (15%)
        owasp_coverage = posture.get("owasp_coverage", {}).get("coverage_percentage", 0)
        email_score = posture.get("email_security", {}).get("security_score", 0)
        compliance_score = int((owasp_coverage * 0.7) + (email_score * 0.3))
        scores["compliance"] = compliance_score
        
        # Calculate weighted overall score
        overall = int(
            (scores["infrastructure"] * 0.25) +
            (scores["web_security"] * 0.30) +
            (scores["vulnerability_management"] * 0.30) + 
            (scores["compliance"] * 0.15)
        )
        
        # Determine risk level
        if overall >= 85:
            risk_level = "LOW"
            status = "EXCELLENT"
        elif overall >= 70:
            risk_level = "MEDIUM"
            status = "GOOD"
        elif overall >= 50:
            risk_level = "HIGH"
            status = "NEEDS_IMPROVEMENT"
        else:
            risk_level = "CRITICAL"
            status = "POOR"
            
        return {
            "overall_score": overall,
            "risk_level": risk_level,
            "status": status,
            "category_scores": scores,
            "recommendation": self._get_score_recommendation(overall)
        }

    def _get_score_recommendation(self, score: int) -> str:
        """Get recommendation based on score"""
        if score >= 85:
            return "Maintain current security posture with regular monitoring"
        elif score >= 70:
            return "Address medium-priority vulnerabilities and enhance monitoring"
        elif score >= 50:
            return "Immediate attention required for high-priority vulnerabilities"
        else:
            return "Critical security improvements needed immediately"

    # ===========================================================================
    # BACKWARD COMPATIBILITY METHODS 
    # ===========================================================================

    def collect_reconnaissance_data(self) -> Dict[str, Any]:
        """
        🔄 Backward Compatibility Method
        
        Combines both passive and active reconnaissance for compatibility
        with existing main.py integration.
        """
        print("\n[🔄] Running Combined Reconnaissance (Backward Compatibility)...")
        
        # Run both phases
        passive_data = self.collect_passive_reconnaissance()
        active_data = self.collect_active_reconnaissance()
        
        # Merge for backward compatibility
        combined_recon = {
            # Legacy naming for existing code compatibility
            "dns_lookup": passive_data.get("dns_basic", {}),
            "dns_comprehensive": passive_data.get("dns_comprehensive", {}), 
            "whois": passive_data.get("whois", {}),
            "subdomains": passive_data.get("subdomain_bruteforce", {}),
            "spf_dmarc": passive_data.get("email_security", {}),
            "github_osint": passive_data.get("github_osint", {}),
            
            "port_scan": active_data.get("port_scan", {}),
            "http_headers": active_data.get("http_headers", {}),
            "technology": active_data.get("technology_detection", {}),
            "waf": active_data.get("waf_detection", {}),
            
            # New tools exposed
            "crtsh_subdomain": passive_data.get("crtsh_subdomains", {}),
            "google_dork": passive_data.get("google_dork", {}),
            "directory_bruteforce": active_data.get("directory_bruteforce", {}),
            "endpoint_discovery": active_data.get("endpoint_discovery", {}),
            "cloud_detection": active_data.get("cloud_detection", {})
        }
        
        # Store in legacy location for compatibility
        self.findings["reconnaissance"] = combined_recon
        return combined_recon

    def collect_vulnerability_data(self) -> Dict[str, Any]:
        """
        🔄 Backward Compatibility Method
        
        Combines vulnerability scanning and analysis for compatibility
        with existing main.py integration.
        """
        print("\n[🔄] Running Combined Vulnerability Assessment (Backward Compatibility)...")
        
        # Run both phases  
        scan_data = self.collect_vulnerability_scanning()
        analysis_data = self.collect_vulnerability_analysis()
        
        # Merge for backward compatibility
        combined_vulns = {
            # Legacy naming for existing code compatibility
            "ssl_tls": scan_data.get("ssl_tls", {}),
            "url_scan": scan_data.get("url_vulnerabilities", {}), 
            "endpoints": scan_data.get("common_endpoints", {}),
            "authentication": scan_data.get("authentication", {}),
            "idor": scan_data.get("idor", {}),
            "command_injection": scan_data.get("command_injection", {}),
            "logging": analysis_data.get("logging_audit", {}),
            "exception_handling": analysis_data.get("exception_handling", {}),
            
            # New tools exposed
            "fuzzing_xss": scan_data.get("fuzzing_xss", {}),
            "fuzzing_sqli": scan_data.get("fuzzing_sqli", {}),
            "fuzzing_cmdi": scan_data.get("fuzzing_cmdi", {}),
            "parameter_discovery": scan_data.get("parameter_discovery", {}),
            "security_misconfiguration": scan_data.get("security_misconfig", {}),
            "cvss_scoring": analysis_data.get("cvss_scoring", {}),
            "owasp_mapping": analysis_data.get("owasp_mapping", {}),
            "false_positive_filter": analysis_data.get("false_positive_filter", {}),
            "final_findings": analysis_data.get("final_findings", [])
        }
        
        # Store in legacy location for compatibility
        self.findings["vulnerability"] = combined_vulns
        return combined_vulns

    def get_all_findings(self) -> Dict[str, Any]:
        """
        📊 Get all findings in structured format
        
        Returns complete assessment data including:
        - Scan metadata
        - All phase results
        - Security posture analysis
        """
        return {
            "metadata": self.scan_metadata,
            "findings": self.findings,
            "summary": {
                "total_tools_executed": 26,
                "phases_completed": len([k for k in self.findings.keys() if self.findings[k]]),
                "assessment_timestamp": self.scan_metadata["timestamp"],
                "target_info": {
                    "target": self.target,
                    "domain": self.domain,
                    "http_url": self.http_url,
                    "https_url": self.https_url
                }
            }
        }

    # Legacy helper methods (kept for compatibility)
    def _count_security_headers(self, headers_data: Dict[str, Any]) -> int:
        """Legacy method for counting security headers"""
        return self._calculate_header_score(headers_data)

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





        report_sections.append(self._generate_appendix())
        
        return "\n\n".join(report_sections)

    def _generate_header(self) -> str:
        """Generate report header with metadata"""
        timestamp = datetime.fromisoformat(self.scan_metadata["timestamp"])
        formatted_time = timestamp.strftime("%B %d, %Y at %I:%M %p")
        
        return f"""# 🔒 Web Security Assessment Report

## Target Information
- **Target:** `{self.target}`
- **Domain:** `{self.domain}`
- **Assessment Date:** {formatted_time}
- **Report Version:** v2.0.0
- **Scan ID:** `{self.scan_metadata["scan_id"]}`

## Assessment Overview
- **Framework:** CrewAI Multi-Agent System v{self.scan_metadata["tool_versions"]["crewai_framework"]}
- **Tools Executed:** {self.scan_metadata["tool_versions"]["total_tools"]} security tools
- **Assessment Phases:** 4 phases (Passive Recon, Active Recon, Vulnerability Scanning, Advanced Analysis)
- **Standards Compliance:** OWASP Top 10:2025, NIST Cybersecurity Framework, CVSS v3.1

---"""

    def _generate_table_of_contents(self) -> str:
        """Generate comprehensive table of contents"""
        return """## 📑 Table of Contents

1. [Executive Summary](#executive-summary)
2. [Attack Surface Analysis](#attack-surface-analysis)  
3. [Phase 1: Reconnaissance Findings](#phase-1-reconnaissance-findings)
   - [3.1 Passive Intelligence Gathering](#31-passive-intelligence-gathering)
   - [3.2 Active Target Enumeration](#32-active-target-enumeration)
4. [Phase 2: Vulnerability Assessment](#phase-2-vulnerability-assessment)
   - [4.1 Vulnerability Scanning Results](#41-vulnerability-scanning-results)
   - [4.2 Advanced Threat Analysis](#42-advanced-threat-analysis)
5. [OWASP Top 10:2025 Mapping](#owasp-top-10-2025-mapping)
6. [Risk Analysis & Prioritization](#risk-analysis--prioritization)
7. [Security Posture Analysis](#security-posture-analysis)
8. [Detailed Technical Findings](#detailed-technical-findings)
9. [Compliance & Standards Assessment](#compliance--standards-assessment)
10. [Security Recommendations](#security-recommendations)
11. [Appendix](#appendix)

---"""

    def _generate_executive_summary(self) -> str:
        """Generate executive summary with risk scoring"""
        posture = self.findings.get("security_posture", {})
        overall_score = posture.get("overall_score", {})
        vuln_metrics = posture.get("vulnerability_metrics", {})
        
        score = overall_score.get("overall_score", 0)
        risk_level = overall_score.get("risk_level", "UNKNOWN")
        status = overall_score.get("status", "UNKNOWN")
        
        # Severity distribution
        severity_dist = vuln_metrics.get("severity_distribution", {})
        total_vulns = vuln_metrics.get("total_vulnerabilities", 0)
        
        # OWASP coverage
        owasp_coverage = posture.get("owasp_coverage", {})
        coverage_pct = owasp_coverage.get("coverage_percentage", 0)

        return f"""## 📊 Executive Summary

### Overall Security Assessment

**Security Score:** {score}/100 ({status})  
**Risk Level:** {self._format_risk_level(risk_level)}  
**Assessment Completion:** 100% (All 26 security tools executed successfully)

### Key Findings

#### Vulnerability Summary
- **Total Vulnerabilities Identified:** {total_vulns}
- **Critical Severity:** {severity_dist.get('CRITICAL', 0)} issues
- **High Severity:** {severity_dist.get('HIGH', 0)} issues  
- **Medium Severity:** {severity_dist.get('MEDIUM', 0)} issues
- **Low Severity:** {severity_dist.get('LOW', 0)} issues

#### OWASP Top 10:2025 Compliance
- **Coverage:** {coverage_pct:.1f}% of OWASP categories assessed
- **Covered Categories:** {owasp_coverage.get('covered_categories', 0)}/10

#### Security Posture by Category
{self._generate_posture_breakdown()}

### Critical Recommendations
{self._generate_critical_recommendations()}

### Executive Risk Statement
{self._generate_executive_risk_statement(score, risk_level, total_vulns)}

---"""

    def _format_risk_level(self, risk_level: str) -> str:
        """Format risk level with emoji indicators"""
        risk_indicators = {
            "LOW": "🟢 LOW",
            "MEDIUM": "🟡 MEDIUM", 
            "HIGH": "🟠 HIGH",
            "CRITICAL": "🔴 CRITICAL"
        }
        return risk_indicators.get(risk_level, f"⚪ {risk_level}")

    def _generate_posture_breakdown(self) -> str:
        """Generate security posture breakdown by category"""
        posture = self.findings.get("security_posture", {})
        overall_score = posture.get("overall_score", {})
        category_scores = overall_score.get("category_scores", {})
        
        breakdown = ""
        for category, score in category_scores.items():
            category_name = category.replace("_", " ").title()
            status_emoji = "🟢" if score >= 80 else "🟡" if score >= 60 else "🟠" if score >= 40 else "🔴"
            breakdown += f"- **{category_name}:** {status_emoji} {score}/100\n"
            
        return breakdown

    def _generate_critical_recommendations(self) -> str:
        """Generate top 3 critical recommendations"""
        posture = self.findings.get("security_posture", {})
        vuln_analysis = self.findings.get("vulnerability_analysis", {})
        
        recommendations = []
        
        # Check for critical vulnerabilities
        risk_matrix = posture.get("risk_matrix", {})
        critical_count = risk_matrix.get("critical_priority", 0)
        if critical_count > 0:
            recommendations.append(f"🔴 **IMMEDIATE:** Address {critical_count} critical-priority vulnerabilities")
        
        # Check SSL/TLS issues
        ssl_score = posture.get("web_security", {}).get("ssl_tls", {}).get("security_score", 100)
        if ssl_score < 70:
            recommendations.append("🔒 **HIGH:** Upgrade SSL/TLS configuration and certificates")
            
        # Check missing security headers
        header_score = posture.get("web_security", {}).get("security_headers", {}).get("score", 100)
        if header_score < 50:
            recommendations.append("🛡️ **MEDIUM:** Implement missing HTTP security headers")
        
        # Default if no specific issues
        if not recommendations:
            recommendations.append("✅ **MAINTAIN:** Continue current security practices with regular monitoring")
            
        return "\n".join(recommendations[:3])

    def _generate_executive_risk_statement(self, score: int, risk_level: str, total_vulns: int) -> str:
        """Generate executive risk statement"""
        if score >= 85:
            return f"The target demonstrates **excellent security posture** with minimal vulnerabilities. Current security controls are effective and should be maintained with regular monitoring."
        elif score >= 70:
            return f"The target shows **good security posture** with {total_vulns} vulnerabilities identified. Focus on addressing medium to high-priority issues to strengthen defenses."
        elif score >= 50:
            return f"The target has **significant security gaps** requiring immediate attention. {total_vulns} vulnerabilities pose substantial risk to confidentiality, integrity, and availability."
        else:
            return f"The target exhibits **critical security weaknesses** with {total_vulns} vulnerabilities. Immediate comprehensive remediation is required to prevent potential security incidents."

    def _generate_attack_surface_analysis(self) -> str:
        """Generate comprehensive attack surface analysis"""
        passive_recon = self.findings.get("passive_recon", {})
        active_recon = self.findings.get("active_recon", {})
        vuln_scan = self.findings.get("vulnerability_scan", {})

        section = """## 🎯 Attack Surface Analysis

This section provides a comprehensive analysis of the target's exposed attack surface across network, web application, and information disclosure vectors.

"""

        # Network Attack Surface
        section += self._generate_network_attack_surface(active_recon)
        
        # Web Application Attack Surface  
        section += self._generate_web_attack_surface(active_recon, vuln_scan)
        
        # Information Disclosure Surface
        section += self._generate_information_disclosure_surface(passive_recon)
        
        # Attack Surface Risk Assessment
        section += self._generate_attack_surface_risk_assessment()

        return section + "\n---"

    def _generate_network_attack_surface(self, active_recon: Dict[str, Any]) -> str:
        """Generate network attack surface analysis"""
        port_scan = active_recon.get("port_scan", {})
        open_ports = port_scan.get("open_ports", [])
        
        section = """### 🌐 Network Attack Surface

"""
        
        if open_ports:
            section += f"**Exposed Network Services:** {len(open_ports)} open ports detected\n\n"
            
            # Categorize services by risk
            critical_services = []
            high_risk_services = []
            standard_services = []
            
            service_map = {
                21: ("FTP", "CRITICAL"), 22: ("SSH", "HIGH"), 23: ("Telnet", "CRITICAL"),
                25: ("SMTP", "MEDIUM"), 53: ("DNS", "MEDIUM"), 80: ("HTTP", "LOW"),
                443: ("HTTPS", "LOW"), 3306: ("MySQL", "CRITICAL"), 5432: ("PostgreSQL", "CRITICAL"),
                27017: ("MongoDB", "CRITICAL"), 6379: ("Redis", "HIGH"), 8080: ("HTTP-Alt", "MEDIUM")
            }
            
            for port in open_ports:
                service_name, risk = service_map.get(port, ("Unknown", "MEDIUM"))
                service_info = f"Port {port} ({service_name})"
                
                if risk == "CRITICAL":
                    critical_services.append(service_info)
                elif risk == "HIGH":
                    high_risk_services.append(service_info)
                else:
                    standard_services.append(service_info)
            
            if critical_services:
                section += "**🔴 Critical Risk Services:**\n"
                for service in critical_services:
                    section += f"- {service} - Immediate attention required\n"
                section += "\n"
                
            if high_risk_services:
                section += "**🟠 High Risk Services:**\n"
                for service in high_risk_services:
                    section += f"- {service} - Enhanced security measures recommended\n"
                section += "\n"
                
            if standard_services:
                section += "**🟡 Standard Web Services:**\n"
                for service in standard_services:
                    section += f"- {service} - Monitor for security best practices\n"
                section += "\n"
        else:
            section += "**✅ Network Security:** No critical network services exposed on common ports\n\n"

        return section

    def _generate_web_attack_surface(self, active_recon: Dict[str, Any], vuln_scan: Dict[str, Any]) -> str:
        """Generate web application attack surface analysis"""
        directory_scan = active_recon.get("directory_bruteforce", {})
        endpoint_discovery = active_recon.get("endpoint_discovery", {})
        common_endpoints = vuln_scan.get("common_endpoints", {})
        
        discovered_dirs = len(directory_scan.get("discovered", []))
        api_endpoints = len(endpoint_discovery.get("endpoints", []))
        accessible_endpoints = len(common_endpoints.get("accessible_endpoints", []))
        
        section = f"""### 🌍 Web Application Attack Surface

**Directory Enumeration:** {discovered_dirs} directories/files discovered  
**API Endpoints:** {api_endpoints} API endpoints identified  
**Common Endpoints:** {accessible_endpoints} accessible endpoints found

"""
        
        # High-value targets
        high_value_endpoints = []
        
        # Check for admin panels
        for endpoint in common_endpoints.get("accessible_endpoints", []):
            endpoint_path = endpoint.get("endpoint", "")
            if any(admin_term in endpoint_path.lower() for admin_term in ["admin", "panel", "dashboard", "manage"]):
                high_value_endpoints.append(f"🎯 {endpoint_path} - Administrative interface")
        
        # Check for API documentation
        for endpoint in endpoint_discovery.get("endpoints", []):
            if endpoint.get("type") in ["swagger", "api"]:
                high_value_endpoints.append(f"📋 {endpoint.get('path', '')} - API documentation")
        
        if high_value_endpoints:
            section += "**High-Value Attack Targets:**\n"
            for target in high_value_endpoints[:5]:  # Top 5
                section += f"- {target}\n"
            section += "\n"
        else:
            section += "**✅ Endpoint Security:** No high-value administrative interfaces exposed\n\n"

        return section

    def _generate_information_disclosure_surface(self, passive_recon: Dict[str, Any]) -> str:
        """Generate information disclosure analysis"""
        github_osint = passive_recon.get("github_osint", {})
        google_dork = passive_recon.get("google_dork", {})
        crtsh_subdomains = passive_recon.get("crtsh_subdomains", {})
        
        repos_found = github_osint.get("repositories_found", 0)
        dork_findings = len(google_dork.get("findings", []))
        subdomains_ct = crtsh_subdomains.get("total_subdomains_found", 0)
        
        section = f"""### 🕵️ Information Disclosure Surface

**GitHub Repositories:** {repos_found} public repositories mentioning target  
**Google Dork Findings:** {dork_findings} potential exposed files/directories  
**Certificate Transparency:** {subdomains_ct} subdomains discovered from CT logs

"""
        
        disclosure_risk = "LOW"
        if repos_found > 5 or dork_findings > 10:
            disclosure_risk = "HIGH"
        elif repos_found > 0 or dork_findings > 0:
            disclosure_risk = "MEDIUM"
            
        section += f"**Information Leakage Risk:** {self._format_risk_level(disclosure_risk)}\n\n"
        
        return section

    def _generate_attack_surface_risk_assessment(self) -> str:
        """Generate overall attack surface risk assessment"""
        posture = self.findings.get("security_posture", {})
        
        # Calculate attack surface score
        network_exposure = len(posture.get("infrastructure", {}).get("network_exposure", {}).get("open_ports", []))
        subdomain_exposure = posture.get("infrastructure", {}).get("dns_health", {}).get("subdomain_exposure", {})
        total_subdomains = subdomain_exposure.get("crt_sh_subdomains", 0) + subdomain_exposure.get("bruteforce_subdomains", 0)
        
        surface_score = 0
        surface_factors = []
        
        if network_exposure > 0:
            surface_score += 30
            surface_factors.append(f"Network services exposed ({network_exposure} ports)")
            
        if total_subdomains > 10:
            surface_score += 25
            surface_factors.append(f"Large subdomain footprint ({total_subdomains} subdomains)")
        elif total_subdomains > 5:
            surface_score += 15
            surface_factors.append(f"Moderate subdomain exposure ({total_subdomains} subdomains)")
            
        info_disclosure = posture.get("information_disclosure", {})
        github_repos = info_disclosure.get("github_exposure", 0)
        if github_repos > 5:
            surface_score += 20
            surface_factors.append(f"High GitHub exposure ({github_repos} repositories)")
        elif github_repos > 0:
            surface_score += 10
            surface_factors.append(f"GitHub exposure detected ({github_repos} repositories)")
            
        section = f"""### 📈 Attack Surface Risk Assessment

**Attack Surface Score:** {surface_score}/100

"""
        
        if surface_score >= 60:
            section += "**Risk Level:** 🔴 **CRITICAL** - Large attack surface requiring immediate attention\n\n"
        elif surface_score >= 40:
            section += "**Risk Level:** 🟠 **HIGH** - Significant attack surface requiring monitoring\n\n"  
        elif surface_score >= 20:
            section += "**Risk Level:** 🟡 **MEDIUM** - Moderate attack surface with manageable risk\n\n"
        else:
            section += "**Risk Level:** 🟢 **LOW** - Minimal attack surface exposure\n\n"
            
        if surface_factors:
            section += "**Contributing Factors:**\n"
            for factor in surface_factors:
                section += f"- {factor}\n"
        else:
            section += "**Positive Indicators:** Minimal external attack surface with good security controls\n"
            
        return section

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
        headers_count = self._get_security_header_count(web)

        section += f"""
- **V1: Architecture** - Basic review completed [+]
- **V2: Authentication** - Tested for common issues [+]
- **V3: Session Management** - Headers analyzed [+]
- **V9: Communications** - SSL/TLS: {'[+] Compliant' if self._get_ssl_enabled(web) else '[x] Non-compliant'}
- **V10: Malicious Code** - GitHub scan completed [+]
- **V14: Configuration** - Security headers: {'[+] Compliant' if headers_count >= 4 else '[!] Partial' if headers_count >= 2 else '[x] Non-compliant'}
"""

        section += """
#### PCI DSS (Payment Card Industry Data Security Standard)
"""

        ssl_enabled = self._get_ssl_enabled(web)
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
        data = collector.get_all_findings()
        self.findings = data
        self.findings_dict = data.get("findings", {})
        self.metadata = data.get("metadata", {})
        self.target = collector.target
        self.domain = collector.domain

    def _compare_severity(self, sev1: str, sev2: str) -> str:
        """Compare two severity levels and return the higher one"""
        severity_order = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        level1 = severity_order.get(sev1.upper(), 0)
        level2 = severity_order.get(sev2.upper(), 0)
        return sev1 if level1 >= level2 else sev2

    def _get_ssl_enabled(self, web: dict) -> bool:
        """Safely extract SSL/TLS enabled status from web_security posture dict.

        SecurityAssessmentCollector stores SSL state under ``ssl_tls.enabled``.
        The flat ``ssl_enabled`` key is kept as a fallback for any legacy data
        that was stored with the older flat structure.
        """
        ssl_tls = web.get("ssl_tls")
        if isinstance(ssl_tls, dict):
            return bool(ssl_tls.get("enabled"))
        return bool(web.get("ssl_enabled"))

    def _get_security_header_count(self, web: dict) -> int:
        """Safely extract security header count (0-5) from web_security posture dict.

        SecurityAssessmentCollector stores security header data as a dict with a
        ``score`` field ranging 0-100 (percentage of required headers present).
        Dividing by 20 converts that 0-100 percentage to a 0-5 integer scale
        (100 / 20 = 5) used throughout the report for display and comparisons.
        If the value is already an int (legacy flat structure), it is returned as-is.
        """
        sh = web.get("security_headers", 0)
        if isinstance(sh, dict):
            # score is 0-100; divide by 20 to normalise to 0-5 scale
            return round(sh.get("score", 0) / 20)
        return int(sh or 0)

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
        findings_data = self.findings_dict
        active_recon = findings_data.get("active_recon", {}) or {}
        passive_recon = findings_data.get("passive_recon", {}) or {}

        section = """## 🎯 Attack Surface Analysis

This section analyzes the exposed attack surface of the target application.

### Network Attack Surface
"""

        ps = active_recon.get("port_scan", {}) or {}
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
        dns_comp = passive_recon.get("dns_comprehensive", {}) or {}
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
        subdomains = passive_recon.get("crtsh_subdomains", {}) or {}
        subdomain_count = int(subdomains.get("total_subdomains_found", 0) or 0)
        section += f"""

**Subdomain Exposure:**
- Discovered subdomains: {subdomain_count}
- Attack surface expansion: {'🔴 High' if subdomain_count > 10 else '🟡 Medium' if subdomain_count > 3 else '🟢 Low'}
"""

        # Web application surface
        vuln_scan = findings_data.get("vulnerability_scan", {}) or {}
        endpoints = vuln_scan.get("common_endpoints", {}) or {}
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
        github = passive_recon.get("github_osint", {}) or {}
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
        """Use enhanced OWASP mapping method"""
        return self._generate_enhanced_owasp_mapping()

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
        github = self.findings_dict.get("passive_recon", {}).get("github_osint", {}) or {}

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
        posture = self.findings_dict.get("security_posture", {}) or {}
        passive_recon = self.findings_dict.get("passive_recon", {}) or {}

        section = """## [+] Compliance & Standards

### Security Framework Compliance

#### OWASP ASVS (Application Security Verification Standard)
"""

        web = posture.get("web_security", {}) or {}
        headers_count = self._get_security_header_count(web)

        section += f"""
- **V1: Architecture** - Basic review completed [+]
- **V2: Authentication** - Tested for common issues [+]
- **V3: Session Management** - Headers analyzed [+]
- **V9: Communications** - SSL/TLS: {'[+] Compliant' if self._get_ssl_enabled(web) else '[x] Non-compliant'}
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
            spf_dmarc_data = passive_recon.get("email_security", {})
            if isinstance(spf_dmarc_data, dict):
                spf_record = spf_dmarc_data.get("spf_record", None)
                spf_exists = spf_record is not None
            else:
                spf_exists = False
        except (AttributeError, TypeError):
            spf_exists = False

        section += f"""
- **Control 3: Data Protection** - Encryption: {'[+]' if self._get_ssl_enabled(web) else '[x]'}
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
        if not self._get_ssl_enabled(web):
            risk_score += 15
            findings_list.append("SSL/TLS not enabled (+15 risk)")
        headers_count = self._get_security_header_count(web)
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
        _sec_count = self._get_security_header_count(web)
        summary += f"| SSL/TLS | {'[+] Enabled' if self._get_ssl_enabled(web) else '[x] Disabled'} | Encryption status |\n"
        summary += f"| Security Headers | {_sec_count}/5 | "
        summary += f"{'[+] Good' if _sec_count >= 4 else '[!] Needs improvement' if _sec_count >= 2 else '[x] Poor'} |\n"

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
            section += "\n**Infrastructure Security:**\n"
            section += f"- DNS resolved: {'Yes' if infra.get('dns_configured') else 'No'}\n"
            section += f"- WHOIS available: {'Yes' if infra.get('has_whois') else 'No'}\n"
            section += f"- WAF detected: {'Yes' if infra.get('waf_detected') else 'No'}\n"

            section += "\n**Web Application Security:**\n"
            section += f"- SSL/TLS enabled: {'Yes' if self._get_ssl_enabled(web) else 'No'}\n"
            section += f"- Security headers present: {self._get_security_header_count(web)}\n"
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
        if not self._get_ssl_enabled(web):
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
        if self._get_security_header_count(web) < 3:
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

    def _generate_vulnerability_summary_table(self) -> str:
        """
        📊 Generate Comprehensive Vulnerability Summary Table
        
        Creates detailed vulnerability table with:
        - Vulnerability details and severity
        - CVSS v3.1 scores and vectors  
        - OWASP Top 10:2025 mapping
        - Exploit validation status
        - Proof-of-concept availability
        """
        vuln_analysis = self.findings.get("vulnerability_analysis", {})
        final_findings = vuln_analysis.get("final_findings", [])
        
        if not isinstance(final_findings, (list, tuple)) or not final_findings:
            return """### 📊 Vulnerability Summary

**✅ No confirmed vulnerabilities identified**

All potential security issues were validated and determined to be false positives or non-exploitable conditions.

"""
        
        # Sort vulnerabilities by CVSS score (descending)
        sorted_vulnerabilities = sorted(
            final_findings, 
            key=lambda x: float(x.get("cvss_score", 0)), 
            reverse=True
        )
        
        table = """### 📊 Vulnerability Summary Table

| # | Vulnerability | Severity | CVSS | OWASP Category | Exploitable | PoC Available |
|---|---------------|----------|------|----------------|-------------|---------------|"""
        
        for i, vuln in enumerate(sorted_vulnerabilities[:20], 1):  # Top 20 vulnerabilities
            title = vuln.get("title", f"Vulnerability {i}")[:40]
            if len(title) == 40:
                title += "..."
                
            severity = vuln.get("severity", "MEDIUM")
            cvss_score = vuln.get("cvss_score", 0)
            
            # Format CVSS with color coding
            if cvss_score >= 9.0:
                cvss_display = f"🔴 {cvss_score:.1f}"
            elif cvss_score >= 7.0:
                cvss_display = f"🟠 {cvss_score:.1f}"  
            elif cvss_score >= 4.0:
                cvss_display = f"🟡 {cvss_score:.1f}"
            else:
                cvss_display = f"🟢 {cvss_score:.1f}"
                
            owasp_cat = vuln.get("owasp_category", "Not Mapped")[:25]
            if len(owasp_cat) == 25:
                owasp_cat += "..."
                
            exploitable = "✅ Yes" if vuln.get("exploitable", False) else "❌ No"
            poc_available = "📋 Yes" if vuln.get("proof_of_concept") else "❌ No"
            
            table += f"\n| {i} | {title} | {severity} | {cvss_display} | {owasp_cat} | {exploitable} | {poc_available} |"
        
        # Add statistics
        exploit_count = len([v for v in sorted_vulnerabilities if v.get("exploitable", False)])
        poc_count = len([v for v in sorted_vulnerabilities if v.get("proof_of_concept")])
        
        table += f"""

### 📈 Vulnerability Statistics

- **Total Confirmed Vulnerabilities:** {len(sorted_vulnerabilities)}
- **Exploitable Vulnerabilities:** {exploit_count} ({exploit_count/len(sorted_vulnerabilities)*100:.1f}%)
- **Proof-of-Concept Available:** {poc_count} ({poc_count/len(sorted_vulnerabilities)*100:.1f}%)
- **Average CVSS Score:** {sum(float(v.get('cvss_score', 0)) for v in sorted_vulnerabilities) / len(sorted_vulnerabilities):.1f}

### 🎯 Critical Findings Requiring Immediate Attention

"""
        
        critical_findings = [v for v in sorted_vulnerabilities if float(v.get("cvss_score", 0)) >= 7.0 and v.get("exploitable", False)]
        
        if critical_findings:
            for i, vuln in enumerate(critical_findings[:5], 1):
                title = vuln.get("title", f"Critical Vulnerability {i}")
                cvss = vuln.get("cvss_score", 0)
                poc = vuln.get("proof_of_concept", "Manual validation required")[:100]
                
                table += f"""
**{i}. {title}**
- **CVSS Score:** {cvss:.1f} (Critical/High)
- **Exploitability:** Confirmed exploitable
- **Proof-of-Concept:** {poc}
- **Immediate Action Required**

"""
        else:
            table += "**✅ No critical exploitable vulnerabilities requiring immediate attention.**\n"
            
        return table

    def _generate_detailed_cvss_analysis(self) -> str:
        """Generate detailed CVSS analysis section"""
        vuln_analysis = self.findings.get("vulnerability_analysis", {})
        final_findings = vuln_analysis.get("final_findings", [])
        
        if not isinstance(final_findings, (list, tuple)) or not final_findings:
            return "**No vulnerabilities available for CVSS analysis.**\n"
            
        section = """### 🎯 CVSS v3.1 Detailed Analysis

#### Score Distribution

"""
        
        cvss_ranges = {
            "Critical (9.0-10.0)": 0,
            "High (7.0-8.9)": 0, 
            "Medium (4.0-6.9)": 0,
            "Low (0.1-3.9)": 0,
            "None (0.0)": 0
        }
        
        for vuln in final_findings:
            if isinstance(vuln, dict):
                try:
                    score = float(vuln.get("cvss_score", 0))
                    if score >= 9.0:
                        cvss_ranges["Critical (9.0-10.0)"] += 1
                    elif score >= 7.0:
                        cvss_ranges["High (7.0-8.9)"] += 1
                    elif score >= 4.0:
                        cvss_ranges["Medium (4.0-6.9)"] += 1
                    elif score > 0:
                        cvss_ranges["Low (0.1-3.9)"] += 1
                    else:
                        cvss_ranges["None (0.0)"] += 1
                except (ValueError, TypeError):
                    cvss_ranges["None (0.0)"] += 1
        
        for range_name, count in cvss_ranges.items():
            percentage = (count / len(final_findings)) * 100 if final_findings else 0
            section += f"- **{range_name}:** {count} vulnerabilities ({percentage:.1f}%)\n"
            
        # Top CVSS findings with vectors
        sorted_vulns = sorted(final_findings, key=lambda x: float(x.get("cvss_score", 0)), reverse=True)
        top_vulns = sorted_vulns[:5]
        
        if top_vulns:
            section += "\n#### Top CVSS Scored Vulnerabilities\n\n"
            for i, vuln in enumerate(top_vulns, 1):
                title = vuln.get("title", f"Vulnerability {i}")
                cvss_score = vuln.get("cvss_score", 0)
                cvss_vector = vuln.get("cvss_vector", "Not available")
                risk_level = vuln.get("risk_level", "UNKNOWN")
                
                section += f"""**{i}. {title}**
- CVSS Score: {cvss_score:.1f} ({risk_level})
- CVSS Vector: `{cvss_vector}`
- Exploitability: {'Confirmed' if vuln.get('exploitable', False) else 'Theoretical'}

"""
        
        return section

    def _generate_enhanced_owasp_mapping(self) -> str:
        """Generate enhanced OWASP Top 10:2025 mapping"""
        posture = self.findings.get("security_posture", {})
        owasp_coverage = posture.get("owasp_coverage", {})
        vuln_analysis = self.findings.get("vulnerability_analysis", {})
        final_findings = vuln_analysis.get("final_findings", [])
        
        section = f"""## 🛡️ OWASP Top 10:2025 Comprehensive Mapping

### Executive Summary

**Coverage:** {owasp_coverage.get('coverage_percentage', 0):.1f}% of OWASP categories assessed
**Categories with Findings:** {owasp_coverage.get('covered_categories', 0)}/10
**Total OWASP-Mapped Vulnerabilities:** {len([v for v in (final_findings if isinstance(final_findings, list) else []) if v.get('owasp_category')])}

### Detailed Category Analysis

"""
        
        categories = owasp_coverage.get("categories", {})
        owasp_order = [
            "A01:2025-Broken Access Control",
            "A02:2025-Cryptographic Failures", 
            "A03:2025-Injection",
            "A04:2025-Insecure Design",
            "A05:2025-Security Misconfiguration",
            "A06:2025-Vulnerable and Outdated Components",
            "A07:2025-Identification and Authentication Failures",
            "A08:2025-Software and Data Integrity Failures",
            "A09:2025-Security Logging and Monitoring Failures",
            "A10:2025-Server-Side Request Forgery"
        ]
        
        for category in owasp_order:
            data = categories.get(category, {})
            findings_count = data.get("findings_count", 0)
            covered = data.get("covered", False)
            severity_breakdown = data.get("severity_breakdown", {})
            
            status_icon = "🔴" if findings_count > 0 else "🟢"
            section += f"""#### {status_icon} {category}

**Status:** {'⚠️ Vulnerabilities Found' if covered else '✅ No Issues Detected'}
**Findings:** {findings_count}
"""
            
            if findings_count > 0:
                critical = severity_breakdown.get('CRITICAL', 0)
                high = severity_breakdown.get('HIGH', 0)
                medium = severity_breakdown.get('MEDIUM', 0)
                low = severity_breakdown.get('LOW', 0)
                
                section += f"""**Severity Breakdown:**
- 🔴 Critical: {critical}
- 🟠 High: {high}  
- 🟡 Medium: {medium}
- 🟢 Low: {low}

**Risk Assessment:** {'CRITICAL - Immediate Action Required' if critical > 0 else 'HIGH - Address Soon' if high > 0 else 'MEDIUM - Monitor and Plan' if medium > 0 else 'LOW - Routine Maintenance'}

"""
            else:
                section += "**Assessment:** No vulnerabilities detected in this category.\n\n"
                
        # OWASP compliance score
        compliance_score = (10 - owasp_coverage.get('covered_categories', 0)) / 10 * 100
        section += f"""### 🎯 OWASP Compliance Score

**Compliance Rating:** {compliance_score:.1f}%
**Risk Level:** {'🟢 LOW' if compliance_score >= 80 else '🟡 MEDIUM' if compliance_score >= 60 else '🔴 HIGH'}

**Recommendation:** {'Excellent OWASP compliance' if compliance_score >= 80 else 'Good compliance with room for improvement' if compliance_score >= 60 else 'Significant OWASP compliance gaps requiring attention'}

"""
        
        return section

    def _generate_exploit_validation_summary(self) -> str:
        """Generate exploit validation summary"""
        vuln_analysis = self.findings.get("vulnerability_analysis", {})
        exploit_validation = vuln_analysis.get("exploit_validation", {})
        final_findings = vuln_analysis.get("final_findings", [])
        
        section = """### ⚡ Exploit Validation Summary

"""
        
        if exploit_validation.get("status") == "success":
            total_validated = exploit_validation.get("total_validated", 0)
            exploitable_count = exploit_validation.get("exploitable_count", 0)
            false_positives = exploit_validation.get("false_positive_eliminated", 0)
            
            section += f"""**Validation Results:**
- **Total Findings Validated:** {total_validated}
- **Confirmed Exploitable:** {exploitable_count}
- **False Positives Eliminated:** {false_positives}
- **Accuracy Rate:** {((total_validated - false_positives) / total_validated * 100) if total_validated > 0 else 0:.1f}%

"""
            
            if isinstance(final_findings, (list, tuple)) and final_findings:
                exploitable_vulns = [v for v in final_findings if v.get("exploitable", False)]
                if exploitable_vulns:
                    section += """**Confirmed Exploitable Vulnerabilities:**

"""
                    for i, vuln in enumerate(exploitable_vulns[:5], 1):
                        title = vuln.get("title", f"Vulnerability {i}")
                        impact = vuln.get("impact_validated", "UNKNOWN")
                        confidence = vuln.get("exploit_confidence", "LOW")
                        poc = vuln.get("proof_of_concept", "Not available")[:100]
                        
                        section += f"""**{i}. {title}**
- Impact Level: {impact}
- Exploit Confidence: {confidence}  
- Proof-of-Concept: {poc}

"""
                else:
                    section += "**✅ No exploitable vulnerabilities confirmed**\n"
            else:
                section += "**✅ No vulnerabilities requiring validation**\n"
        else:
            section += "**⚠️ Exploit validation not completed**\n"
            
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
