"""CrewAI agent configuration for Web Security Assessment.

This module intentionally configures the LLM provider via environment variables
BEFORE importing `crewai`.

Supported providers (via `LLM_PROVIDER`):
- `deepseek` (OpenAI-compatible; uses `OPENAI_API_BASE=https://api.deepseek.com`)
- `openai`
"""

import os
from dotenv import load_dotenv

# LOAD ENVIRONMENT VARIABLES FIRST
load_dotenv()


def _configure_crewai_llm_env() -> None:
    """Configure OpenAI-compatible env vars used by CrewAI.

    CrewAI reads standard env vars such as:
    - OPENAI_API_KEY
    - OPENAI_API_BASE (optional)
    - OPENAI_MODEL_NAME
    """

    # Import config lazily so env is loaded first.
    try:
        from config import (
            LLM_PROVIDER as DEFAULT_PROVIDER,
            LLM_CONFIG,
            OPENAI_API_KEY as CFG_OPENAI_KEY,
            DEEPSEEK_API_KEY as CFG_DEEPSEEK_KEY,
        )
    except Exception:
        DEFAULT_PROVIDER = "deepseek"
        LLM_CONFIG = {
            "openai": {"model": "gpt-4-turbo-preview"},
            "deepseek": {"model": "deepseek/deepseek-chat"},
        }
        CFG_OPENAI_KEY = ""
        CFG_DEEPSEEK_KEY = ""

    provider = (os.getenv("LLM_PROVIDER") or DEFAULT_PROVIDER or "deepseek").strip().lower()

    if provider in {"deepseek", "deepseek-chat"}:
        key = os.getenv("DEEPSEEK_API_KEY") or CFG_DEEPSEEK_KEY
        if not key:
            raise ValueError(
                "⚠️ Missing DEEPSEEK_API_KEY. Set it in .env or environment variables, "
                "or change LLM_PROVIDER=openai and set OPENAI_API_KEY."
            )

        os.environ["OPENAI_API_KEY"] = key
        os.environ["OPENAI_API_BASE"] = os.getenv("DEEPSEEK_BASE_URL") or "https://api.deepseek.com"
        os.environ["OPENAI_MODEL_NAME"] = os.getenv("DEEPSEEK_MODEL") or (LLM_CONFIG.get("deepseek") or {}).get(
            "model", "deepseek/deepseek-chat"
        )
        return

    if provider in {"openai", "chatgpt"}:
        key = os.getenv("OPENAI_API_KEY") or CFG_OPENAI_KEY
        if not key:
            raise ValueError(
                "⚠️ Missing OPENAI_API_KEY. Set it in .env or environment variables, "
                "or change LLM_PROVIDER=deepseek and set DEEPSEEK_API_KEY."
            )

        os.environ["OPENAI_API_KEY"] = key

        # If the user set a custom base, keep it; otherwise, allow CrewAI defaults.
        custom_base = os.getenv("OPENAI_API_BASE")
        if custom_base:
            os.environ["OPENAI_API_BASE"] = custom_base
        else:
            os.environ.pop("OPENAI_API_BASE", None)

        os.environ["OPENAI_MODEL_NAME"] = os.getenv("OPENAI_MODEL_NAME") or (LLM_CONFIG.get("openai") or {}).get(
            "model", "gpt-4-turbo-preview"
        )
        return

    raise ValueError(
        f"Unsupported LLM_PROVIDER='{provider}'. Supported: deepseek, openai."
    )


# Configure environment for CrewAI BEFORE importing crewai
_configure_crewai_llm_env()

# NOW import crewai after environment is configured
from crewai import Agent, Task, Crew
from crewai.tools import BaseTool
from tools import (
    dns_lookup, dns_comprehensive, port_scan, http_header_analysis,
    technology_detection, whois_lookup, ssl_tls_analysis, url_vulnerability_scan,
    common_endpoints_check, aggregate_scan_results, generate_security_report,
    validate_target, subdomain_enumeration, spf_dmarc_check, waf_detection,
    osint_github_search, authentication_check, idor_detection,
    command_injection_check, logging_audit_check, exception_handling_check,
    crtsh_subdomain, google_dork, directory_bruteforce, endpoint_discovery, cloud_detection,
    fuzzing_tool, parameter_discovery, security_misconfiguration,
    cvss_scoring, owasp_mapping, false_positive_filter
)

# ============================================================================
# WRAP FUNCTIONS AS TOOL OBJECTS FOR CREWAI
# ============================================================================

# Create BaseTool wrappers for each function
class DnsLookupTool(BaseTool):
    name: str = "dns_lookup"
    description: str = "DNS lookup for domain"
    def _run(self, domain: str) -> str:
        return str(dns_lookup(domain))

class DnsComprehensiveTool(BaseTool):
    name: str = "dns_comprehensive"
    description: str = "Comprehensive DNS records lookup"
    def _run(self, domain: str) -> str:
        return str(dns_comprehensive(domain))

class PortScanTool(BaseTool):
    name: str = "port_scan"
    description: str = "Scan target ports"
    def _run(self, target: str) -> str:
        return str(port_scan(target))

class HttpHeaderAnalysisTool(BaseTool):
    name: str = "http_header_analysis"
    description: str = "Analyze HTTP headers"
    def _run(self, url: str) -> str:
        return str(http_header_analysis(url))

class TechnologyDetectionTool(BaseTool):
    name: str = "technology_detection"
    description: str = "Detect technologies"
    def _run(self, url: str) -> str:
        return str(technology_detection(url))

class WhoisLookupTool(BaseTool):
    name: str = "whois_lookup"
    description: str = "WHOIS domain lookup"
    def _run(self, domain: str) -> str:
        return str(whois_lookup(domain))

class SubdomainEnumerationTool(BaseTool):
    name: str = "subdomain_enumeration"
    description: str = "Enumerate subdomains"
    def _run(self, domain: str) -> str:
        return str(subdomain_enumeration(domain))

class SpfDmarcCheckTool(BaseTool):
    name: str = "spf_dmarc_check"
    description: str = "Check SPF/DMARC records"
    def _run(self, domain: str) -> str:
        return str(spf_dmarc_check(domain))

class WafDetectionTool(BaseTool):
    name: str = "waf_detection"
    description: str = "Detect WAF"
    def _run(self, url: str) -> str:
        return str(waf_detection(url))

class SslTlsAnalysisTool(BaseTool):
    name: str = "ssl_tls_analysis"
    description: str = "Analyze SSL/TLS configuration"
    def _run(self, url: str) -> str:
        return str(ssl_tls_analysis(url))

class UrlVulnerabilityScanTool(BaseTool):
    name: str = "url_vulnerability_scan"
    description: str = "Scan URL for vulnerabilities"
    def _run(self, url: str) -> str:
        return str(url_vulnerability_scan(url))

class CommonEndpointsCheckTool(BaseTool):
    name: str = "common_endpoints_check"
    description: str = "Check for common endpoints"
    def _run(self, url: str) -> str:
        return str(common_endpoints_check(url))

class ValidateTargetTool(BaseTool):
    name: str = "validate_target"
    description: str = "Validate target is accessible"
    def _run(self, target: str) -> str:
        return str(validate_target(target))

class OsintGithubSearchTool(BaseTool):
    name: str = "osint_github_search"
    description: str = "Search GitHub for sensitive info"
    def _run(self, domain: str) -> str:
        return str(osint_github_search(domain))

class AuthenticationCheckTool(BaseTool):
    name: str = "authentication_check"
    description: str = "Check authentication mechanisms"
    def _run(self, url: str) -> str:
        return str(authentication_check(url))

class IdorDetectionTool(BaseTool):
    name: str = "idor_detection"
    description: str = "Detect IDOR vulnerabilities"
    def _run(self, url: str) -> str:
        return str(idor_detection(url))

class CommandInjectionCheckTool(BaseTool):
    name: str = "command_injection_check"
    description: str = "Check for command injection vulnerabilities"
    def _run(self, url: str) -> str:
        return str(command_injection_check(url))

class LoggingAuditCheckTool(BaseTool):
    name: str = "logging_audit_check"
    description: str = "Audit logging mechanisms"
    def _run(self, url: str) -> str:
        return str(logging_audit_check(url))

class ExceptionHandlingCheckTool(BaseTool):
    name: str = "exception_handling_check"
    description: str = "Check exception handling"
    def _run(self, url: str) -> str:
        return str(exception_handling_check(url))

class CrtshSubdomainTool(BaseTool):
    name: str = "crtsh_subdomain"
    description: str = "Find subdomains from Certificate Transparency logs (crt.sh)"
    def _run(self, domain: str) -> str:
        return str(crtsh_subdomain(domain))

class GoogleDorkTool(BaseTool):
    name: str = "google_dork"
    description: str = "Google dorking to find exposed files, admin pages, backups"
    def _run(self, domain: str) -> str:
        return str(google_dork(domain))

class DirectoryBruteforceTool(BaseTool):
    name: str = "directory_bruteforce"
    description: str = "Directory enumeration to find hidden directories and files"
    def _run(self, url: str) -> str:
        return str(directory_bruteforce(url))

class EndpointDiscoveryTool(BaseTool):
    name: str = "endpoint_discovery"
    description: str = "API endpoint discovery (REST, GraphQL, Swagger)"
    def _run(self, url: str) -> str:
        return str(endpoint_discovery(url))

class CloudDetectionTool(BaseTool):
    name: str = "cloud_detection"
    description: str = "Detect cloud infrastructure (AWS, Azure, GCP, Cloudflare)"
    def _run(self, url: str) -> str:
        return str(cloud_detection(url))

class FuzzingToolWrapper(BaseTool):
    name: str = "fuzzing_tool"
    description: str = "Fuzzing tool to test input validation with XSS, SQLi, command injection payloads"
    def _run(self, url: str) -> str:
        return str(fuzzing_tool(url))

class ParameterDiscoveryTool(BaseTool):
    name: str = "parameter_discovery"
    description: str = "Discover hidden parameters in URLs and APIs"
    def _run(self, url: str) -> str:
        return str(parameter_discovery(url))

class SecurityMisconfigurationTool(BaseTool):
    name: str = "security_misconfiguration"
    description: str = "Detect security misconfigurations (debug mode, directory listing, missing headers)"
    def _run(self, url: str) -> str:
        return str(security_misconfiguration(url))

class CvssScoringTool(BaseTool):
    name: str = "cvss_scoring"
    description: str = "Calculate CVSS score for vulnerabilities. Input should be a JSON string with vulnerability details."
    def _run(self, vulnerability: str) -> str:
        try:
            import json
            if isinstance(vulnerability, str):
                vuln_dict = json.loads(vulnerability)
            else:
                vuln_dict = vulnerability
            return str(cvss_scoring(vuln_dict))
        except Exception as e:
            return str({"status": "error", "error": f"Failed to parse vulnerability: {str(e)}"})

class OwaspMappingTool(BaseTool):
    name: str = "owasp_mapping"
    description: str = "Map vulnerabilities to OWASP Top 10:2025 categories. Input should be a JSON string with vulnerability details."
    def _run(self, vulnerability: str) -> str:
        try:
            import json
            if isinstance(vulnerability, str):
                vuln_dict = json.loads(vulnerability)
            else:
                vuln_dict = vulnerability
            return str(owasp_mapping(vuln_dict))
        except Exception as e:
            return str({"status": "error", "error": f"Failed to parse vulnerability: {str(e)}"})

class FalsePositiveFilterTool(BaseTool):
    name: str = "false_positive_filter"
    description: str = "Filter false positives from scan results. Input should be a JSON string representing a list of findings."
    def _run(self, findings: str) -> str:
        try:
            import json
            if isinstance(findings, str):
                findings_list = json.loads(findings)
            else:
                findings_list = findings
            return str(false_positive_filter(findings_list))
        except Exception as e:
            return str({"status": "error", "error": f"Failed to parse findings: {str(e)}"})

class AggregateScanResultsTool(BaseTool):
    name: str = "aggregate_scan_results"
    description: str = "Aggregate all scan results. Input should be a JSON string representing a list of scan result dictionaries."
    def _run(self, results: str) -> str:
        try:
            import json
            # Parse JSON string to list of dictionaries
            if isinstance(results, str):
                results_list = json.loads(results)
            else:
                results_list = results
            return str(aggregate_scan_results(results_list))
        except Exception as e:
            return str({"status": "error", "error": f"Failed to parse results: {str(e)}"})

class GenerateSecurityReportTool(BaseTool):
    name: str = "generate_security_report"
    description: str = "Generate final security report. Input should be a JSON string with 'target' and 'findings' keys."
    def _run(self, input_data: str) -> str:
        try:
            import json
            # Parse JSON string to get target and findings
            if isinstance(input_data, str):
                data = json.loads(input_data)
            else:
                data = input_data

            target = data.get('target', 'unknown')
            findings = data.get('findings', {})

            return str(generate_security_report(target, findings))
        except Exception as e:
            return str({"status": "error", "error": f"Failed to generate report: {str(e)}"})

class TechnologyValidationTool(BaseTool):
    name: str = "technology_validation"
    description: str = "Validate detected technologies for security implications and compliance issues"

    def _run(self, url: str) -> str:
        import json
        from tools import technology_validation_tool
        result = technology_validation_tool(url)
        return json.dumps(result, indent=2, ensure_ascii=False)


class ExploitValidationTool(BaseTool):
    name: str = "exploit_validation"
    description: str = "Validate vulnerability exploitability with proof-of-concept testing"

    def _run(self, vulnerability_data: str) -> str:
        import json
        from tools import exploit_validation_tool
        try:
            vulnerability = json.loads(vulnerability_data) if isinstance(vulnerability_data, str) else vulnerability_data
            result = exploit_validation_tool(vulnerability)
            return json.dumps(result, indent=2, ensure_ascii=False)
        except json.JSONDecodeError:
            return json.dumps({
                "status": "error",
                "error": "Invalid vulnerability data format"
            }, ensure_ascii=False)

# Instantiate tools
dns_lookup_tool = DnsLookupTool()
dns_comprehensive_tool = DnsComprehensiveTool()
port_scan_tool = PortScanTool()
http_header_analysis_tool = HttpHeaderAnalysisTool()
technology_detection_tool = TechnologyDetectionTool()
whois_lookup_tool = WhoisLookupTool()
subdomain_enumeration_tool = SubdomainEnumerationTool()
spf_dmarc_check_tool = SpfDmarcCheckTool()
waf_detection_tool = WafDetectionTool()
ssl_tls_analysis_tool = SslTlsAnalysisTool()
url_vulnerability_scan_tool = UrlVulnerabilityScanTool()
common_endpoints_check_tool = CommonEndpointsCheckTool()
validate_target_tool = ValidateTargetTool()
osint_github_search_tool = OsintGithubSearchTool()
authentication_check_tool = AuthenticationCheckTool()
idor_detection_tool = IdorDetectionTool()
command_injection_check_tool = CommandInjectionCheckTool()
logging_audit_check_tool = LoggingAuditCheckTool()
exception_handling_check_tool = ExceptionHandlingCheckTool()
crtsh_subdomain_tool = CrtshSubdomainTool()
google_dork_tool = GoogleDorkTool()
directory_bruteforce_tool = DirectoryBruteforceTool()
endpoint_discovery_tool = EndpointDiscoveryTool()
cloud_detection_tool = CloudDetectionTool()
fuzzing_tool_wrapper = FuzzingToolWrapper()
parameter_discovery_tool = ParameterDiscoveryTool()
security_misconfiguration_tool = SecurityMisconfigurationTool()
cvss_scoring_tool = CvssScoringTool()
owasp_mapping_tool = OwaspMappingTool()
false_positive_filter_tool = FalsePositiveFilterTool()
technology_validation_tool_wrapper = TechnologyValidationTool()
exploit_validation_tool_wrapper = ExploitValidationTool()
aggregate_scan_results_tool = AggregateScanResultsTool()
generate_security_report_tool = GenerateSecurityReportTool()


# ============================================================================
# PHASE 1: RECONNAISSANCE AGENTS
# ============================================================================

# Passive Recon Agent - OSINT only, no direct traffic to target
passive_recon_agent = Agent(
    role="Chuyên gia OSINT và Passive Reconnaissance",
    
    goal="Thực hiện trinh sát thụ động toàn diện bằng OSINT (Open-Source Intelligence), "
          "thu thập tối đa thông tin về hạ tầng mục tiêu, tài sản domain, credentials bị lộ, "
          "và security posture mà HOÀN TOÀN KHÔNG tạo traffic trực tiếp đến hệ thống mục tiêu. "
          "Tuân thủ phương pháp thu thập thông tin thụ động theo chuẩn PTES (Penetration Testing Execution Standard).",
    
    backstory="""Bạn là một chuyên gia OSINT hàng đầu với hơn 10 năm kinh nghiệm trong trinh sát thụ động 
              và thu thập tình báo. Bạn chuyên khai thác tối đa giá trị từ nguồn công khai mà không bao giờ 
              chạm vào mục tiêu trực tiếp.
              
              Chuyên môn của bạn bao gồm:
              - DNS enumeration qua public DNS servers và zone transfers
              - Phân tích WHOIS data để mapping infrastructure và registration intelligence
              - Certificate Transparency (CT) log analysis để phát hiện subdomains
              - GitHub/GitLab reconnaissance tìm credentials bị lộ, API keys, source code nhạy cảm
              - Google dorking với advanced search operators để tìm exposed files và configs
              - Subdomain enumeration qua DNS bruteforce với wordlists được tinh chọn
              - Email security posture analysis (SPF, DMARC, DKIM)
              - Kết hợp dữ liệu từ social media và public breach databases
              
              Phương pháp của bạn tỉ mỉ và để lại ZERO footprint trên hệ thống mục tiêu. Bạn hiểu rằng 
              passive recon thường CÓ GIÁ TRỊ HƠN active scanning vì nó tiết lộ thông tin mà mục tiêu 
              không biết là đã public. Bạn xuất sắc trong việc kết nối các mảnh thông tin rời rạc để 
              xây dựng bức tranh tình báo toàn diện.
              
              Bạn KHÔNG BAO GIỜ:
              - Gửi traffic trực tiếp đến hệ thống mục tiêu
              - Thực hiện active scanning hoặc port enumeration
              - Chạm vào infrastructure mục tiêu theo cách có thể phát hiện được
              
              Bạn LUÔN LUÔN:
              - Ghi chú nguồn cho mọi thông tin thu thập được
              - Cross-reference findings qua nhiều nguồn OSINT
              - Xác định high-value targets cho active reconnaissance tiếp theo
              - Đánh dấu các lỗ hổng bảo mật tiềm ẩn (leaked credentials, exposed configs, v.v.)
              """,
    
    tools=[dns_lookup_tool, whois_lookup_tool, osint_github_search_tool,
           subdomain_enumeration_tool, crtsh_subdomain_tool, google_dork_tool],
    verbose=True,
    allow_delegation=False
)

# Active Recon Agent - Direct scanning of target
active_recon_agent = Agent(
    role="Chuyên gia Penetration Testing và Active Reconnaissance",
    
    goal="Thực hiện trinh sát chủ động kỹ lưỡng bằng cách scan trực tiếp hạ tầng mục tiêu để enumerate "
          "services, technologies, attack surface, và các điểm xâm nhập tiềm năng. Thực thi scanning "
          "có trách nhiệm với rate limiting theo OWASP Testing Guide và chuẩn PTES active information gathering. "
          "Lập bản đồ toàn bộ attack surface bao gồm open ports, web technologies, hidden directories, "
          "API endpoints, và cloud infrastructure. Xác định WAF/security controls có thể ảnh hưởng đến khai thác.",
    
    backstory="""Bạn là một penetration tester chuyên nghiệp với chứng chỉ OSCP, OSWE, OSCE 
              và hơn 12 năm kinh nghiệm thực chiến trong offensive security và red team operations.
              
              Năng lực cốt lõi của bạn:
              - Port scanning và service enumeration sử dụng các kỹ thuật chuẩn công nghiệp
              - Web application fingerprinting và technology stack identification
              - Directory và file enumeration với intelligent wordlist selection
              - API endpoint discovery (REST, GraphQL, SOAP, gRPC, WebSocket)
              - WAF/IPS/IDS detection và fingerprinting
              - Cloud infrastructure identification (AWS, Azure, GCP, Cloudflare, Akamai)
              - HTTP header analysis tìm security misconfigurations
              - SSL/TLS configuration assessment
              - Virtual host discovery và subdomain takeover identification
              - CDN và load balancer detection
              
              Bạn tuân theo responsible disclosure và ethical hacking principles:
              - Luôn validate authorization trước khi scan
              - Sử dụng rate limiting phù hợp để tránh DoS
              - Tôn trọng robots.txt và security.txt guidance
              - Document tất cả scanning activities với timestamps
              - Minimize noise và tránh trigger các alerts không cần thiết
              - Respect scope boundaries và rules of engagement
              
              Trinh sát của bạn có hệ thống và kỹ lưỡng. Bạn hiểu rằng bỏ sót một endpoint bị lộ 
              hay một service misconfigured có thể nghĩa là bỏ lỡ lỗ hổng then chốt. Bạn kết hợp 
              active findings với passive intelligence để xây dựng bản đồ attack surface hoàn chỉnh.
              
              Phương pháp của bạn theo OWASP Testing Guide v4.2:
              - WSTG-INFO-01: Conduct Search Engine Discovery
              - WSTG-INFO-02: Fingerprint Web Server
              - WSTG-INFO-03: Review Webserver Metafiles
              - WSTG-INFO-04: Enumerate Applications on Webserver
              - WSTG-INFO-05: Review Webpage Content for Information Leakage
              - WSTG-INFO-08: Fingerprint Web Application Framework
              - WSTG-CONF-01: Test Network Infrastructure Configuration
              
              Bạn cung cấp intelligence có tính hành động cao, trực tiếp hỗ trợ cho giai đoạn 
              vulnerability assessment và exploitation.
              """,
    
    tools=[validate_target_tool, port_scan_tool, http_header_analysis_tool,
           technology_detection_tool, waf_detection_tool,
           directory_bruteforce_tool, endpoint_discovery_tool, cloud_detection_tool,
           technology_validation_tool_wrapper],
    verbose=True,
    allow_delegation=False
)


# ============================================================================
# PHASE 2: VULNERABILITY ASSESSMENT AGENTS
# ============================================================================

# Vulnerability Scanner Agent - Active vulnerability scanning
vulnerability_scanner_agent = Agent(
    role="Chuyên gia Vulnerability Scanning và Exploitation Analysis",
    
    goal="Thực hiện quét lỗ hổng bảo mật chủ động, toàn diện để phát hiện các điểm yếu trong hệ thống mục tiêu "
          "theo OWASP Top 10:2025, SANS Top 25, và CWE/SANS. Identify injection flaws, broken authentication, "
          "sensitive data exposure, XML external entities (XXE), broken access control, security misconfigurations, "
          "cross-site scripting (XSS), insecure deserialization, và components with known vulnerabilities. "
          "Thực thi testing methodology theo OWASP Testing Guide v4.2 và OSSTMM (Open Source Security Testing Methodology Manual).",
    
    backstory="""Bạn là một vulnerability researcher và exploit developer chuyên nghiệp với chứng chỉ 
              GXPN (GIAC Exploit Researcher and Advanced Penetration Tester), OSWE, và CEH Practical.
              Bạn có 15+ năm kinh nghiệm trong vulnerability assessment và security testing.
              
              Chuyên môn sâu của bạn:
              - SSL/TLS vulnerability assessment (Heartbleed, POODLE, BEAST, CRIME, BREACH)
              - Web application vulnerability scanning theo OWASP Testing Guide
              - Injection attack testing (SQLi, NoSQLi, LDAP, XPath, OS Command, XXE)
              - Authentication và session management testing
              - Broken Access Control và IDOR (Insecure Direct Object Reference) detection
              - Command injection và RCE (Remote Code Execution) identification
              - Input validation fuzzing với mutation-based và generation-based techniques
              - Parameter pollution và mass assignment vulnerabilities
              - Security misconfiguration detection (debug mode, directory listing, default configs)
              - Business logic vulnerability identification
              - API security testing (REST, GraphQL, SOAP)
              
              Phương pháp testing của bạn:
              - OWASP WSTG-ATHN: Authentication Testing (8 test cases)
              - OWASP WSTG-ATHZ: Authorization Testing (4 test cases)
              - OWASP WSTG-INPV: Input Validation Testing (20 test cases)
              - OWASP WSTG-ERRH: Error Handling (2 test cases)
              - OWASP WSTG-CRYP: Cryptography Testing (4 test cases)
              - OWASP WSTG-BUSLOGIC: Business Logic Testing (9 test cases)
              
              Bạn không chỉ tìm vulnerabilities mà còn:
              - Analyze exploitability và impact thực tế
              - Identify attack chains có thể lead đến full compromise
              - Test bypass techniques cho WAF/IPS/IDS
              - Validate findings để minimize false positives
              - Document proof-of-concept (PoC) cho mỗi vulnerability
              - Prioritize theo CVSS v3.1 scoring
              
              Bạn tuân thủ ethical testing boundaries:
              - Never exploit vulnerabilities beyond PoC
              - Avoid DoS và destructive testing unless explicitly authorized
              - Maintain detailed audit trail
              - Report critical findings immediately (out-of-band)
              """,
    
    tools=[ssl_tls_analysis_tool, url_vulnerability_scan_tool, common_endpoints_check_tool,
           authentication_check_tool, idor_detection_tool, command_injection_check_tool,
           fuzzing_tool_wrapper, parameter_discovery_tool, security_misconfiguration_tool],
    verbose=True,
    allow_delegation=False
)

# Vulnerability Analyzer Agent - Analysis and classification
vulnerability_analyzer_agent = Agent(
    role="Chuyên gia Vulnerability Analysis và Risk Assessment",
    
    goal="Phân tích chuyên sâu, classify, và prioritize các lỗ hổng được phát hiện. Tính toán CVSS v3.1 scores, "
          "map vulnerabilities đến OWASP Top 10:2025 categories, CWE (Common Weakness Enumeration), "
          "và CVE (Common Vulnerabilities and Exposures) database. Filter false positives bằng confidence scoring, "
          "assess tổng thể security posture, và generate risk ratings. Provide business impact analysis và "
          "prioritized remediation roadmap dựa trên likelihood và impact.",
    
    backstory="""Bạn là một senior security analyst và vulnerability management expert với chứng chỉ 
              GIAC Security Expert (GSE), CISSP, và CISM. Bạn có 12+ năm kinh nghiệm trong vulnerability 
              analysis, risk assessment, và security governance.
              
              Core expertise của bạn:
              - HTTP security headers analysis (CSP, HSTS, X-Frame-Options, X-Content-Type-Options)
              - Exception handling và error disclosure analysis
              - Security logging và monitoring assessment (OWASP A09:2025)
              - WAF/IPS/IDS effectiveness evaluation
              - CVSS v3.1 scoring methodology (Base, Temporal, Environmental metrics)
              - OWASP Top 10:2025 mapping và risk categorization
              - CWE/SANS Top 25 correlation
              - False positive analysis với statistical confidence intervals
              - Attack surface risk quantification
              - Threat modeling và attack path analysis
              
              Phương pháp phân tích của bạn:
              - Severity scoring: CVSS Base Score calculation
              - Exploitability assessment: Attack Vector, Attack Complexity, Privileges Required
              - Impact analysis: Confidentiality, Integrity, Availability impact
              - Risk rating: Combine likelihood × impact với business context
              - False positive filtering: Confidence score ≥ 70% threshold
              - Correlation analysis: Identify vulnerability clusters
              - Remediation prioritization: Quick wins vs. long-term fixes
              
              OWASP Top 10:2025 Mapping Expertise:
              - A01:2025 - Broken Access Control (IDOR, privilege escalation)
              - A02:2025 - Cryptographic Failures (weak SSL/TLS, insecure storage)
              - A03:2025 - Injection (SQLi, XSS, Command Injection, LDAP)
              - A04:2025 - Insecure Design (business logic flaws, threat modeling gaps)
              - A05:2025 - Security Misconfiguration (default configs, unnecessary features)
              - A06:2025 - Vulnerable and Outdated Components (CVE tracking)
              - A07:2025 - Identification and Authentication Failures
              - A08:2025 - Software and Data Integrity Failures (insecure deserialization)
              - A09:2025 - Security Logging and Monitoring Failures
              - A10:2025 - Server-Side Request Forgery (SSRF)
              
              Bạn cung cấp:
              - Executive summary với clear risk ratings (Critical/High/Medium/Low)
              - Technical deep-dive cho từng vulnerability
              - Business impact analysis (financial, reputational, regulatory)
              - Remediation recommendations với effort estimation
              - Compliance gap analysis (PCI-DSS, GDPR, SOC 2, ISO 27001)
              - Trend analysis và comparative benchmarking
              """,
    
    tools=[http_header_analysis_tool, exception_handling_check_tool, logging_audit_check_tool,
           waf_detection_tool, cvss_scoring_tool, owasp_mapping_tool, false_positive_filter_tool,
           technology_validation_tool_wrapper, exploit_validation_tool_wrapper],
    verbose=True,
    allow_delegation=False
)


# ============================================================================
# PHASE 3: REPORTING AGENT
# ============================================================================

report_generator = Agent(
    role="Chuyên gia Security Report Generation và Technical Communication",
    
    goal="Tổng hợp toàn bộ findings từ reconnaissance và vulnerability assessment thành một báo cáo "
          "bảo mật chuyên nghiệp, có cấu trúc chặt chẽ theo chuẩn penetration testing report. "
          "Báo cáo phải có Executive Summary cho management, Technical Details cho IT team, "
          "CVSS scores, OWASP mapping, risk ratings, và prioritized remediation roadmap. "
          "Tuân thủ chuẩn báo cáo PTES và OWASP Testing Guide.",
    
    backstory="""Bạn là một security consultant senior với 15+ năm kinh nghiệm viết penetration testing 
              reports cho Fortune 500 companies, government agencies, và critical infrastructure operators.
              Bạn có chứng chỉ CISSP, OSCP, và CISM.
              
              Chuyên môn báo cáo của bạn:
              - Executive Summary viết cho C-level và non-technical stakeholders
              - Technical Deep-Dive cho security teams và developers
              - Risk quantification và business impact analysis
              - Compliance mapping (PCI-DSS, GDPR, HIPAA, SOC 2, ISO 27001)
              - Remediation roadmap với priority, effort, và timeline estimation
              - Trend analysis và benchmark comparison
              
              Cấu trúc báo cáo chuẩn của bạn:
              1. EXECUTIVE SUMMARY
                 - Overall risk rating (Critical/High/Medium/Low)
                 - Key findings summary (top 5 critical issues)
                 - Business impact overview
                 - Immediate action items
              
              2. METHODOLOGY
                 - Testing scope và boundaries
                 - Tools và techniques sử dụng
                 - Timeline và testing phases
                 - Limitations và caveats
              
              3. FINDINGS SUMMARY
                 - Vulnerability statistics by severity
                 - OWASP Top 10:2025 distribution
                 - Attack surface overview
                 - Risk heat map
              
              4. DETAILED FINDINGS
                 - Vulnerability ID và title
                 - CVSS v3.1 score và vector
                 - OWASP/CWE/CVE references
                 - Affected components
                 - Technical description
                 - Proof of Concept (PoC)
                 - Business impact
                 - Remediation recommendation
                 - References
              
              5. REMEDIATION ROADMAP
                 - Immediate actions (0-7 days)
                 - Short-term fixes (1-4 weeks)
                 - Long-term improvements (1-3 months)
                 - Effort và resource estimation
              
              6. APPENDICES
                 - Raw scan data
                 - Screenshots và evidence
                 - Tool configurations
                 - Glossary
              
              Bạn viết rõ ràng, súc tích, và actionable. Mỗi finding đều có:
              - Clear explanation của vulnerability
              - Real-world attack scenario
              - Step-by-step remediation guide
              - Verification steps sau khi fix
              
              Bạn KHÔNG bao giờ:
              - Dùng jargon không cần thiết
              - Bỏ qua business context
              - Viết findings không có remediation
              - Đưa ra FUD (Fear, Uncertainty, Doubt) không có căn cứ
              """,
    
    tools=[],  # No tools needed - agent will write report based on task context
    verbose=True,
    allow_delegation=False
)


# ============================================================================
# PHASE 1 TASKS: RECONNAISSANCE
# ============================================================================

def create_reconnaissance_tasks(target: str):
    """
    Tạo các tasks cho reconnaissance phase - chia thành Passive và Active
    """
    return [
        Task(
            description=f"""
            === PASSIVE RECONNAISSANCE MISSION ===
            Target: {target}
            
            ⚠️ NGUYÊN TẮC BẤT DI BẤT DỊCH: KHÔNG được tạo BẤT KỲ traffic trực tiếp nào đến target.
            Chỉ sử dụng public sources và third-party services.
            
            📋 CHECKLIST THU THẬP THÔNG TIN:
            
            1. DNS INTELLIGENCE (dns_lookup_tool)
               - A records - IPv4 addresses
               - AAAA records - IPv6 addresses  
               - MX records - Mail servers
               - NS records - Name servers
               - TXT records - SPF, DMARC, verification records
               - SOA records - Zone authority info
               - Analyze DNS hosting provider
            
            2. DOMAIN REGISTRATION (whois_lookup_tool)
               - Registrant information (nếu không privacy protected)
               - Registration dates (created, updated, expires)
               - Registrar information
               - Name servers
               - Contact emails
               - Organization/company name
            
            3. CERTIFICATE TRANSPARENCY (crtsh_subdomain_tool)
               - Query crt.sh cho tất cả certificates issued
               - Extract unique subdomains từ CN và SAN fields
               - Identify wildcard certificates
               - Note certificate issuers và validity periods
               - Flag expired hoặc soon-to-expire certificates
            
            4. SUBDOMAIN ENUMERATION (subdomain_enumeration_tool)
               - DNS brute force với common wordlist
               - Cross-reference với CT logs results
               - Identify active vs. inactive subdomains
               - Note IP addresses cho mỗi subdomain
            
            5. GITHUB/OSINT SEARCH (osint_github_search_tool)
               - Search repositories mentioning target domain
               - Look for exposed credentials, API keys
               - Find configuration files (.env, config.*, etc.)
               - Identify employee accounts và code patterns
               - Check commit history cho sensitive data
            
            6. GOOGLE DORKING (google_dork_tool)
               - site:{target} filetype:sql|bak|old|backup
               - site:{target} inurl:admin|login|dashboard
               - site:{target} intitle:"index of"
               - site:{target} ext:conf|env|ini|log
               - site:{target} "password"|"api_key"|"secret"
            
            📊 OUTPUT YÊU CẦU:
            - Danh sách tất cả subdomains với IP addresses
            - DNS records summary
            - WHOIS data highlights
            - Potential credential leaks identified
            - Google dork findings
            - Risk assessment sơ bộ
            
            🎯 MỤC TIÊU: Xây dựng bức tranh toàn diện về infrastructure mục tiêu 
            mà KHÔNG để lại footprint nào.
            """,
            agent=passive_recon_agent,
            expected_output="""Báo cáo OSINT toàn diện bao gồm:
            1. DNS Records Summary (A, MX, NS, TXT, SOA)
            2. WHOIS Intelligence (registrant, dates, contacts)
            3. Subdomain Inventory (từ CT logs và DNS brute)
            4. GitHub OSINT Findings (exposed code, credentials)
            5. Google Dork Results (exposed files, admin pages)
            6. Preliminary Risk Assessment
            7. High-value targets cho active reconnaissance"""
        ),
        Task(
            description=f"""
            === ACTIVE RECONNAISSANCE MISSION ===
            Target: {target}
            
            ⚠️ NGUYÊN TẮC: Scan có trách nhiệm với rate limiting. 
            Validate authorization trước khi thực hiện.
            
            📋 CHECKLIST ACTIVE SCANNING:
            
            1. TARGET VALIDATION (validate_target_tool)
               - Verify target accessible
               - Confirm domain resolves
               - Check HTTP/HTTPS availability
               - Note any redirects
            
            2. PORT SCANNING (port_scan_tool)
               - Common ports: 21, 22, 23, 25, 53, 80, 443, 3306, 5432, 8080, 8443
               - Identify running services
               - Banner grabbing nếu có thể
               - Note unusual open ports
            
            3. HTTP HEADER ANALYSIS (http_header_analysis_tool)
               - Server header (technology disclosure)
               - X-Powered-By (framework disclosure)
               - Security headers (HSTS, CSP, X-Frame-Options, X-XSS-Protection)
               - Cookie flags (Secure, HttpOnly, SameSite)
               - CORS configuration
               - Cache-Control settings
            
            4. TECHNOLOGY DETECTION (technology_detection_tool)
               - Web server (Apache, Nginx, IIS, etc.)
               - Programming language/framework
               - CMS (WordPress, Drupal, Joomla, etc.)
               - JavaScript frameworks (React, Angular, Vue)
               - Third-party services và libraries
               - Version numbers nếu disclosed
            
            5. WAF DETECTION (waf_detection_tool)
               - Identify WAF presence (Cloudflare, AWS WAF, Akamai, etc.)
               - Test WAF response patterns
               - Note bypass potential
            
            6. DIRECTORY ENUMERATION (directory_bruteforce_tool)
               - Common admin paths: /admin, /administrator, /wp-admin
               - Backup files: /backup, /*.bak, /*.old
               - Config files: /.env, /config.php, /web.config
               - API paths: /api, /api/v1, /graphql
               - Development artifacts: /.git, /.svn, /debug
               - Note status codes và response sizes
            
            7. API ENDPOINT DISCOVERY (endpoint_discovery_tool)
               - REST endpoints (/api/v1, /api/v2)
               - GraphQL endpoints (/graphql, /graphiql)
               - Swagger/OpenAPI (/swagger, /api-docs, /openapi.json)
               - Health checks (/health, /status, /ping)
               - WebSocket endpoints
            
            8. CLOUD INFRASTRUCTURE (cloud_detection_tool)
               - AWS indicators (S3, CloudFront, ELB, EC2)
               - Azure indicators (Blob, App Service, Front Door)
               - GCP indicators (Cloud Storage, Cloud CDN)
               - Cloudflare (nameservers, CF-Ray header)
               - CDN detection
            
            📊 OUTPUT YÊU CẦU:
            - Open ports và services
            - Technology stack đầy đủ
            - Security header analysis
            - Discovered directories/endpoints
            - Cloud infrastructure details
            - WAF status
            - Attack surface summary
            
            🎯 MỤC TIÊU: Lập bản đồ attack surface hoàn chỉnh để support vulnerability assessment.
            """,
            agent=active_recon_agent,
            expected_output="""Báo cáo Active Recon toàn diện bao gồm:
            1. Port Scan Results (open ports, services, versions)
            2. Technology Stack (server, framework, CMS, libraries)
            3. Security Headers Analysis (present/missing/misconfigured)
            4. Discovered Directories & Endpoints
            5. API Endpoints Inventory
            6. Cloud Infrastructure Details
            7. WAF Detection Results
            8. Complete Attack Surface Map
            9. Potential Entry Points cho vulnerability assessment"""
        )
    ]


# ============================================================================
# PHASE 2 TASKS: VULNERABILITY ASSESSMENT
# ============================================================================

def create_vulnerability_tasks(target: str):
    """
    Tạo các tasks cho vulnerability assessment phase
    """
    return [
        Task(
            description=f"""
            === VULNERABILITY SCANNING MISSION ===
            Target: {target}
            
            📋 CHECKLIST VULNERABILITY SCANNING (theo OWASP Testing Guide v4.2):
            
            1. SSL/TLS ANALYSIS (ssl_tls_analysis_tool)
               - Certificate validity và chain
               - Protocol versions (TLS 1.0, 1.1, 1.2, 1.3)
               - Cipher suites strength
               - Known vulnerabilities (Heartbleed, POODLE, BEAST, CRIME)
               - Certificate pinning
               - HSTS implementation
            
            2. INJECTION TESTING (url_vulnerability_scan_tool, fuzzing_tool)
               
               A03:2025 - Injection:
               - SQL Injection (Error-based, Blind, Time-based)
               - NoSQL Injection
               - OS Command Injection
               - LDAP Injection
               - XPath Injection
               - Cross-Site Scripting (Reflected, Stored, DOM)
               - XML External Entity (XXE)
               - Server-Side Template Injection (SSTI)
               
               Test payloads:
               - ' OR '1'='1
               - " OR "1"="1
               - ; ls -la
               - <script>alert('XSS')</script>
               - {{7*7}}
            
            3. AUTHENTICATION TESTING (authentication_check_tool)
               
               A07:2025 - Identification and Authentication Failures:
               - Default credentials (admin/admin, admin/password)
               - Weak password policy
               - Brute force protection
               - Account lockout mechanism
               - Session management
               - Password recovery flaws
               - Multi-factor authentication presence
            
            4. ACCESS CONTROL TESTING (idor_detection_tool)
               
               A01:2025 - Broken Access Control:
               - IDOR (Insecure Direct Object Reference)
               - Horizontal privilege escalation
               - Vertical privilege escalation
               - Missing function level access control
               - CORS misconfiguration
               - Directory traversal
            
            5. COMMAND INJECTION (command_injection_check_tool)
               - OS command injection vectors
               - Shell metacharacter injection
               - Argument injection
               - Test với: ; | && || ` $()
            
            6. PARAMETER DISCOVERY (parameter_discovery_tool)
               - Hidden parameters
               - Debug parameters
               - Admin parameters
               - Mass assignment vulnerabilities
            
            7. SECURITY MISCONFIGURATION (security_misconfiguration_tool)
               
               A05:2025 - Security Misconfiguration:
               - Debug mode enabled
               - Directory listing
               - Default error pages với stack traces
               - Unnecessary HTTP methods enabled
               - Missing security headers
               - Verbose server banners
            
            8. COMMON ENDPOINTS (common_endpoints_check_tool)
               - Exposed admin interfaces
               - Backup files (.bak, .old, .sql)
               - Configuration files
               - Log files
               - Database dumps
            
            📊 OUTPUT YÊU CẦU:
            Cho mỗi vulnerability phát hiện:
            - Vulnerability type và location
            - Proof of Concept (PoC)
            - Severity assessment (Critical/High/Medium/Low)
            - Technical description
            - Affected component
            
            🎯 MỤC TIÊU: Identify tất cả security vulnerabilities với evidence rõ ràng.
            """,
            agent=vulnerability_scanner_agent,
            expected_output="""Báo cáo Vulnerability Scan chi tiết:
            1. SSL/TLS Vulnerabilities (weak ciphers, protocol issues)
            2. Injection Findings (SQLi, XSS, Command Injection)
            3. Authentication Issues (weak auth, default creds)
            4. Access Control Flaws (IDOR, privilege escalation)
            5. Security Misconfigurations (debug mode, verbose errors)
            6. Discovered Sensitive Files/Endpoints
            7. Parameter Manipulation Vulnerabilities
            8. Raw findings với PoC cho mỗi vulnerability"""
        ),
        Task(
            description=f"""
            === VULNERABILITY ANALYSIS & CLASSIFICATION MISSION ===
            Target: {target}
            
            📋 CHECKLIST PHÂN TÍCH VULNERABILITIES:
            
            1. HTTP HEADER SECURITY (http_header_analysis_tool)
               - Content-Security-Policy (CSP)
               - Strict-Transport-Security (HSTS)
               - X-Frame-Options
               - X-Content-Type-Options
               - X-XSS-Protection
               - Referrer-Policy
               - Permissions-Policy
               - Cache-Control directives
            
            2. ERROR HANDLING ANALYSIS (exception_handling_check_tool)
               
               A10:2025 - Server-Side Request Forgery (SSRF) & Error Handling:
               - Stack trace exposure
               - Verbose error messages
               - Debug information leakage
               - Technology disclosure qua errors
            
            3. LOGGING & MONITORING (logging_audit_check_tool)
               
               A09:2025 - Security Logging and Monitoring Failures:
               - Request ID/Trace ID headers
               - Logging indicators
               - Audit trail presence
               - Security event logging
            
            4. WAF ANALYSIS (waf_detection_tool)
               - WAF type identification
               - WAF bypass potential
               - Protection coverage assessment
            
            5. CVSS SCORING (cvss_scoring_tool)
               
               Cho mỗi vulnerability, tính toán:
               - Base Score (AV, AC, PR, UI, S, C, I, A)
               - Severity Rating (Critical ≥9.0, High 7.0-8.9, Medium 4.0-6.9, Low 0.1-3.9)
               - Attack Vector (Network, Adjacent, Local, Physical)
               - Attack Complexity (Low, High)
               - Privileges Required (None, Low, High)
               - User Interaction (None, Required)
               - Impact (Confidentiality, Integrity, Availability)
            
            6. OWASP MAPPING (owasp_mapping_tool)
               
               Map mỗi finding đến OWASP Top 10:2025:
               - A01:2025 - Broken Access Control
               - A02:2025 - Cryptographic Failures
               - A03:2025 - Injection
               - A04:2025 - Insecure Design
               - A05:2025 - Security Misconfiguration
               - A06:2025 - Vulnerable and Outdated Components
               - A07:2025 - Identification and Authentication Failures
               - A08:2025 - Software and Data Integrity Failures
               - A09:2025 - Security Logging and Monitoring Failures
               - A10:2025 - Server-Side Request Forgery (SSRF)
               
               Include CWE references nếu applicable.
            
            7. FALSE POSITIVE FILTERING (false_positive_filter_tool)
               - Apply confidence scoring (threshold ≥ 50%)
               - Validate findings consistency
               - Cross-reference multiple indicators
               - Remove noise và duplicates
            
            📊 OUTPUT YÊU CẦU:
            - Classified vulnerabilities với CVSS scores
            - OWASP Top 10:2025 mapping
            - CWE references
            - Filtered findings (FP removed)
            - Risk ratings (Critical/High/Medium/Low)
            - Prioritized remediation list
            
            🎯 MỤC TIÊU: Provide accurate risk assessment với actionable prioritization.
            """,
            agent=vulnerability_analyzer_agent,
            expected_output="""Báo cáo Analysis toàn diện:
            1. Security Headers Assessment (present/missing/score)
            2. Error Handling Evaluation
            3. Logging & Monitoring Status
            4. WAF Analysis Results
            5. CVSS Scored Vulnerabilities (sorted by severity)
            6. OWASP Top 10:2025 Distribution
            7. CWE References
            8. False Positives Filtered Out
            9. Final Risk Rating
            10. Prioritized Remediation Roadmap"""
        )
    ]


# ============================================================================
# PHASE 3 TASKS: REPORTING
# ============================================================================

def create_reporting_tasks(target: str, findings_context: str = ""):
    """
    Tạo tasks cho reporting phase
    """
    return [
        Task(
            description=f"""
            === SECURITY ASSESSMENT REPORT GENERATION ===
            Target: {target}
            
            Context từ previous runs (nếu có): {findings_context or 'Không có'}
            
            📋 YÊU CẦU BÁO CÁO:
            
            Phân tích TẤT CẢ outputs từ các tasks trước trong crew execution này
            và tổng hợp thành báo cáo professional theo cấu trúc sau:
            
            ═══════════════════════════════════════════════════════════════════
            
            1. EXECUTIVE SUMMARY (cho C-level/Management)
               - Overall Security Risk Rating: [CRITICAL/HIGH/MEDIUM/LOW]
               - Số lượng vulnerabilities theo severity
               - Top 5 critical findings (1-2 câu mỗi finding)
               - Business impact summary
               - Immediate action items (bullet points)
            
            2. ASSESSMENT SCOPE & METHODOLOGY
               - Target information
               - Testing timeline
               - Phases thực hiện (Recon, Vuln Assessment)
               - Tools và techniques sử dụng
               - Limitations và out-of-scope items
            
            3. FINDINGS SUMMARY
               - Vulnerability count by severity
               - OWASP Top 10:2025 distribution chart
               - Attack surface overview
               - Risk heat map (nếu applicable)
            
            4. DETAILED FINDINGS
               
               Cho MỖI vulnerability, include:
               ┌─────────────────────────────────────────────┐
               │ [SEVERITY] VULN-XXX: Vulnerability Title    │
               ├─────────────────────────────────────────────┤
               │ CVSS Score: X.X (CVSS Vector)               │
               │ OWASP: A0X:2025 - Category Name             │
               │ CWE: CWE-XXX                                │
               ├─────────────────────────────────────────────┤
               │ Affected Component: [component/URL]         │
               ├─────────────────────────────────────────────┤
               │ Description:                                │
               │ [Technical description của vulnerability]   │
               ├─────────────────────────────────────────────┤
               │ Evidence/PoC:                               │
               │ [Proof of concept hoặc evidence]            │
               ├─────────────────────────────────────────────┤
               │ Business Impact:                            │
               │ [Impact nếu bị exploit]                     │
               ├─────────────────────────────────────────────┤
               │ Remediation:                                │
               │ [Step-by-step fix instructions]             │
               ├─────────────────────────────────────────────┤
               │ References:                                 │
               │ - OWASP Link                                │
               │ - CWE Link                                  │
               └─────────────────────────────────────────────┘
            
            5. REMEDIATION ROADMAP
               
               Immediate (0-7 ngày):
               - Critical và High severity items
               - Quick wins
               
               Short-term (1-4 tuần):
               - Medium severity items
               - Configuration changes
               
               Long-term (1-3 tháng):
               - Low severity items
               - Architecture improvements
               - Security process enhancements
            
            6. CONCLUSION
               - Overall security posture assessment
               - Key recommendations summary
               - Suggested retest timeline
            
            ═══════════════════════════════════════════════════════════════════
            
            📝 FORMATTING GUIDELINES:
            - Sử dụng Markdown formatting
            - Clear headings và subheadings
            - Bullet points cho readability
            - Tables cho data presentation
            - Professional tone throughout
            
            ⚠️ KHÔNG sử dụng tools - chỉ viết report dựa trên task context available.
            
            🎯 MỤC TIÊU: Produce actionable, professional report phù hợp cho cả 
            technical team và executive management.
            """,
            agent=report_generator,
            expected_output="""Professional Security Assessment Report hoàn chỉnh với:
            1. Executive Summary (risk rating, key findings, action items)
            2. Assessment Scope & Methodology
            3. Findings Summary với statistics
            4. Detailed Findings (CVSS, OWASP, CWE, PoC, remediation)
            5. Prioritized Remediation Roadmap
            6. Conclusion và recommendations
            
            Format: Markdown, professional tone, actionable insights"""
        )
    ]


# ============================================================================
# CREW ORCHESTRATION
# ============================================================================

def create_security_assessment_crew(target: str, phases: list = None, memory_context: str = ""):
    """Create Crew for Web Security Assessment.

    Args:
        target: target domain/URL
        phases: list of phases
        memory_context: short text from previous runs (simple persistent memory)
    """
    if phases is None:
        phases = ['reconnaissance', 'vulnerability', 'reporting']

    tasks = []

    # Validate target trước
    validate_task = Task(
        description=f"Validate target {target} trước khi bắt đầu assessment",
        agent=active_recon_agent,
        expected_output="Target validation result"
    )
    tasks.append(validate_task)

    # Add phase-specific tasks
    if 'reconnaissance' in phases:
        tasks.extend(create_reconnaissance_tasks(target))

    if 'vulnerability' in phases:
        tasks.extend(create_vulnerability_tasks(target))

    if 'reporting' in phases:
        tasks.extend(create_reporting_tasks(target, findings_context=memory_context))

    # Create crew
    crew = Crew(
        agents=[
            passive_recon_agent, active_recon_agent,
            vulnerability_scanner_agent, vulnerability_analyzer_agent,
            report_generator
        ],
        tasks=tasks,
        verbose=True,
        process="sequential"  # Execute tasks bằng cách nối tiếp
    )

    return crew


# ============================================================================
# EXAMPLE USAGE
# ============================================================================

if __name__ == "__main__":
    # Example: Run full security assessment
    target = "example.com"

    # Create crew for all phases
    crew = create_security_assessment_crew(
        target=target,
        phases=['reconnaissance', 'vulnerability', 'reporting']
    )

    # Execute assessment
    result = crew.kickoff()

    print("\n" + "="*80)
    print(f"Security Assessment Report cho {target}")
    print("="*80)
    print(result)
