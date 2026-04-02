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
        deepseek_base = os.getenv("DEEPSEEK_BASE_URL") or "https://api.deepseek.com"
        # Some clients read OPENAI_API_BASE while others read OPENAI_BASE_URL.
        os.environ["OPENAI_API_BASE"] = deepseek_base
        os.environ["OPENAI_BASE_URL"] = deepseek_base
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
            os.environ["OPENAI_BASE_URL"] = custom_base
        else:
            os.environ.pop("OPENAI_API_BASE", None)
            os.environ.pop("OPENAI_BASE_URL", None)

        os.environ["OPENAI_MODEL_NAME"] = os.getenv("OPENAI_MODEL_NAME") or (LLM_CONFIG.get("openai") or {}).get(
            "model", "gpt-4-turbo-preview"
        )
        return

    raise ValueError(
        f"Unsupported LLM_PROVIDER='{provider}'. Supported: deepseek, openai."
    )


def _should_enable_crewai_memory() -> bool:
    """Decide whether Crew memory should be enabled for current runtime.

    CrewAI memory often triggers embedding calls via OpenAI-compatible clients.
    If credentials/provider are not fully configured for embeddings, keeping
    memory on can spam runtime with 401/memory-path errors.
    """
    raw = (os.getenv("CREW_MEMORY_ENABLED") or "").strip().lower()
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False

    # Safe default: disabled unless explicitly enabled.
    return False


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
    crtsh_subdomain, security_misconfiguration_tool as security_misconfiguration_fn, cvss_scoring_tool,
    owasp_mapping_tool, false_positive_filter_tool, fuzzing_tool,
    parameter_discovery_tool, payload_testing_tool, risk_prioritization_tool,
    report_formatting_tool, attack_chain_builder_tool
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
    description: str = "Enumerate subdomains from crt.sh certificate transparency logs"
    def _run(self, domain: str) -> str:
        return str(crtsh_subdomain(domain))

class SecurityMisconfigurationTool(BaseTool):
    name: str = "security_misconfiguration_tool"
    description: str = "Detect security misconfiguration issues"
    def _run(self, url: str) -> str:
        return str(security_misconfiguration_fn(url))

class CvssScoringTool(BaseTool):
    name: str = "cvss_scoring_tool"
    description: str = "Estimate CVSS-like scores from findings"
    def _run(self, findings: str) -> str:
        return str(cvss_scoring_tool(findings))

class OwaspMappingTool(BaseTool):
    name: str = "owasp_mapping_tool"
    description: str = "Map findings to OWASP Top 10 categories"
    def _run(self, findings: str) -> str:
        return str(owasp_mapping_tool(findings))

class FalsePositiveFilterTool(BaseTool):
    name: str = "false_positive_filter_tool"
    description: str = "Filter duplicated and low-confidence findings"
    def _run(self, findings: str) -> str:
        return str(false_positive_filter_tool(findings))

class FuzzingTool(BaseTool):
    name: str = "fuzzing_tool"
    description: str = "Perform safe endpoint fuzzing"
    def _run(self, url: str) -> str:
        return str(fuzzing_tool(url))

class ParameterDiscoveryTool(BaseTool):
    name: str = "parameter_discovery_tool"
    description: str = "Discover web parameters from URL and forms"
    def _run(self, url: str) -> str:
        return str(parameter_discovery_tool(url))

class PayloadTestingTool(BaseTool):
    name: str = "payload_testing_tool"
    description: str = "Validate potential exploitability with non-destructive payloads"
    def _run(self, url: str) -> str:
        return str(payload_testing_tool(url))

class RiskPrioritizationTool(BaseTool):
    name: str = "risk_prioritization_tool"
    description: str = "Prioritize findings by severity and impact"
    def _run(self, findings: str) -> str:
        return str(risk_prioritization_tool(findings))

class AttackChainBuilderTool(BaseTool):
    name: str = "attack_chain_builder_tool"
    description: str = "Build attack chains from findings"
    def _run(self, findings: str) -> str:
        return str(attack_chain_builder_tool(findings))

class ReportFormattingTool(BaseTool):
    name: str = "report_formatting_tool"
    description: str = "Format prioritized findings into markdown report"
    def _run(self, input_data: str) -> str:
        return str(report_formatting_tool(input_data))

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
aggregate_scan_results_tool = AggregateScanResultsTool()
generate_security_report_tool = GenerateSecurityReportTool()
crtsh_subdomain_tool = CrtshSubdomainTool()
security_misconfiguration_tool_obj = SecurityMisconfigurationTool()
cvss_scoring_tool_obj = CvssScoringTool()
owasp_mapping_tool_obj = OwaspMappingTool()
false_positive_filter_tool_obj = FalsePositiveFilterTool()
fuzzing_tool_obj = FuzzingTool()
parameter_discovery_tool_obj = ParameterDiscoveryTool()
payload_testing_tool_obj = PayloadTestingTool()
risk_prioritization_tool_obj = RiskPrioritizationTool()
attack_chain_builder_tool_obj = AttackChainBuilderTool()
report_formatting_tool_obj = ReportFormattingTool()


# ============================================================================
# PHASE 1: RECONNAISSANCE AGENTS
# ============================================================================

reconnaissance_agent = Agent(
    role="Reconnaissance Specialist",
    goal="Thực hiện active reconnaissance toàn diện trên target, bao gồm "
          "port scanning, technology detection, subdomain enumeration, và thu thập "
          "thông tin để xác định attack surface.",
    backstory="Bạn là một security researcher có kinh nghiệm trong reconnaissance. "
              "Tâm điểm của bạn là thu thập thông tin một cách toàn diện về target "
              "mà không gây nhiễu hoặc tấn công trực tiếp. Bạn sử dụng các kỹ thuật "
              "passive và active reconnaissance để map out infrastructure.",
    tools=[
        validate_target_tool,
        port_scan_tool,
        technology_detection_tool,
        waf_detection_tool,
        subdomain_enumeration_tool,
    ],
    verbose=True,
    allow_delegation=False
)

passive_recon_agent = Agent(
    role="Passive Reconnaissance Specialist",
    goal="Thực hiện passive reconnaissance - thu thập thông tin công khai "
          "về target mà không tạo network traffic trực tiếp đến target. "
          "Bao gồm DNS, OSINT, GitHub search, email security checks.",
    backstory="Bạn là một OSINT expert chuyên sâu vào gathering public information. "
              "Bạn biết cách sử dụng DNS, WHOIS, public APIs, GitHub search để xác định "
              "infrastructure và exposed source code.",
    tools=[
        whois_lookup_tool,
        dns_comprehensive_tool,
        spf_dmarc_check_tool,
        osint_github_search_tool,
        crtsh_subdomain_tool,
    ],
    verbose=True,
    allow_delegation=False
)


# ============================================================================
# PHASE 2: VULNERABILITY ASSESSMENT AGENTS
# ============================================================================

vulnerability_analyst = Agent(
    role="Vulnerability Scanner Agent",
    goal="Thực hiện vulnerability discovery trên target theo OWASP Top 10:2025 và chuẩn hóa "
          "các tín hiệu lỗ hổng để chuyển sang phase phân tích.",
    backstory="Bạn là một vulnerability researcher có deep knowledge về "
              "OWASP Top 10:2025 và common web vulnerabilities. Bạn có khả năng "
              "xác định cả obvious vulnerabilities lẫn subtle security issues. "
              "Bạn cũng biết cách detect WAF, check authentication, identify IDOR, "
              "và phát hiện injection attacks.",
    tools=[
        ssl_tls_analysis_tool,
        url_vulnerability_scan_tool,
        common_endpoints_check_tool,
        authentication_check_tool,
        idor_detection_tool,
        command_injection_check_tool,
    ],
    verbose=True,
    allow_delegation=False
)

web_app_security_agent = Agent(
    role="Vulnerability Analyzer Agent",
    goal="Phân tích, chuẩn hóa severity, gán OWASP mapping, lọc false positives, "
          "và tạo danh sách findings có thể hành động.",
    backstory="Bạn là một webapp security expert với years of experience "
              "penetration testing web applications. Bạn understand OWASP Top 10:2025 attack vectors "
              "và biết cách identify vulnerabilities thông qua automated scanning. "
              "Bạn chuyên về authentication issues, access control, injection attacks.",
    tools=[
        http_header_analysis_tool,
        logging_audit_check_tool,
        exception_handling_check_tool,
        cvss_scoring_tool_obj,
        owasp_mapping_tool_obj,
        false_positive_filter_tool_obj,
    ],
    verbose=True,
    allow_delegation=False
)

exploit_validation_agent = Agent(
    role="Exploit Validation Agent",
    goal="Xác nhận tín hiệu lỗ hổng bằng kỹ thuật an toàn, không phá hoại, để giảm false positives.",
    backstory="Bạn là pentester chuyên validation. Bạn chỉ dùng safe probing và payload thử nghiệm "
              "không gây gián đoạn dịch vụ.",
    tools=[
        fuzzing_tool_obj,
        parameter_discovery_tool_obj,
        payload_testing_tool_obj,
    ],
    verbose=True,
    allow_delegation=False,
)


# ============================================================================
# PHASE 3: REPORTING AGENT
# ============================================================================

report_generator = Agent(
    role="Security Report Generator",
    goal="Tổng hợp tất cả findings từ reconnaissance và vulnerability assessment "
          "thành một comprehensive, well-structured security report.",
    backstory="Bạn là một security consultant chuyên soạn professional reports "
              "cho clients. Bạn biết cách communicate technical findings một cách "
              "clear, actionable, và có prioritized recommendations. "
              "Bạn analyze outputs from previous tasks để tạo comprehensive report.",
    tools=[
        aggregate_scan_results_tool,
        generate_security_report_tool,
        cvss_scoring_tool_obj,
        risk_prioritization_tool_obj,
        report_formatting_tool_obj,
        attack_chain_builder_tool_obj,
    ],
    verbose=True,
    allow_delegation=False
)


# ============================================================================
# PHASE 1 TASKS: RECONNAISSANCE
# ============================================================================

def create_reconnaissance_tasks(target: str):
    """
    Tạo các tasks cho reconnaissance phase
    """
    return [
        Task(
            description=f"""
            Thực hiện ACTIVE reconnaissance trên target: {target}

            Chỉ sử dụng các active recon tools sau:
            1. validate_target
            2. port_scan
            3. technology_detection
            4. waf_detection
            5. subdomain_enumeration

            Tóm tắt attack surface và infrastructure components được phát hiện.
            """,
            agent=reconnaissance_agent,
            expected_output="Chi tiết reconnaissance findings bao gồm IP addresses, "
                          "open ports, technologies, subdomains, WAF info."
        ),
        Task(
            description=f"""
            Thực hiện passive reconnaissance trên {target} sử dụng công khai sources.

            Không thực hiện active scanning hoặc network attacks.
            Chỉ sử dụng các passive recon tools sau:
            1. whois_lookup
            2. dns_comprehensive
            3. spf_dmarc_check
            4. osint_github_search
            5. crtsh_subdomain

            Report các findings không gây noise đến target.
            """,
            agent=passive_recon_agent,
            expected_output="Comprehensive OSINT findings bao gồm DNS records, "
                          "subdomains, email security status, GitHub repositories, "
                          "và public information về target"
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
            Thực hiện vulnerability discovery trên {target}

            Objectives:
            1. SSL/TLS analysis - check certificate validity, cipher strength, protocol version
            2. Common endpoints check - tìm exposed admin panels, backup files, config files
            3. Web application scanning - detect SQL injection, XSS, CSRF vulnerabilities
            4. Authentication/IDOR/command-injection checks

            Hướng dẫn thực thi quan trọng:
            - Trích xuất danh sách endpoint cụ thể từ common_endpoints_check.
            - Với idor_detection: ưu tiên endpoint có numeric ID (ví dụ: /user/123, /order/1001).
            - Với command_injection_check: ưu tiên URL có query parameters (ví dụ: ?q=..., ?cmd=...).
            - Nếu target ban đầu là base URL, phải tạo candidate URLs phù hợp trước khi chạy IDOR/command injection.

            Prioritize findings theo severity (CRITICAL, HIGH, MEDIUM, LOW)
            """,
            agent=vulnerability_analyst,
            expected_output="Danh sách vulnerabilities đã discovery với severity sơ bộ"
        ),
        Task(
            description=f"""
            Phân tích findings đã discovery từ task trước cho {target}

            Yêu cầu:
            1. Chuẩn hóa severity theo CVSS-style scoring
            2. Mapping findings vào OWASP Top 10:2025
            3. Lọc false positives và duplicate findings
            4. Trả ra danh sách findings có thể action được

            Provide actionable remediation recommendations.
            """,
            agent=web_app_security_agent,
            expected_output="Findings đã phân tích với CVSS scoring, OWASP mapping, false-positive filtering"
        ),
        Task(
            description=f"""
            Validate exploitability một cách an toàn cho {target}

            Objectives:
            1. Parameter discovery cho các endpoint quan trọng
            2. Safe endpoint fuzzing để xác nhận attack surface thực tế
            3. Payload testing không phá hoại để xác nhận tín hiệu lỗ hổng

            Lưu ý: Chỉ dùng non-destructive checks, không thực hiện khai thác gây hại.
            """,
            agent=exploit_validation_agent,
            expected_output="Kết quả exploit validation với evidence cho từng finding"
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
            based on the reconnaissance và vulnerability assessment findings from previous tasks,
            generate a comprehensive security assessment report for {target}

            Context from previous runs (if any):
            {findings_context or 'No previous run context'}

            Analyze ALL outputs from previous tasks in this crew execution and synthesize them into a report that includes:

            1. Executive Summary với overall risk rating
            2. Vulnerability listing với severity classification (CRITICAL, HIGH, MEDIUM, LOW)
            3. Technical findings chi tiết from reconnaissance và vulnerability scans
            4. Security recommendations prioritized by impact
            5. Remediation roadmap với implementation priority
            6. Compliance considerations (OWASP Top 10:2025, CWE, CVE references nếu có)

            Use reporting tools để aggregate findings, score risk, build attack chains,
            và format output thành báo cáo markdown chuẩn.
            Format report professionally cho both C-level và technical audiences.
            Include specific findings, evidence, and actionable recommendations.
            """,
            agent=report_generator,
            expected_output="Professional security assessment report với "
                          "executive summary, detailed findings, và prioritized recommendations"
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
        agent=reconnaissance_agent,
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
            reconnaissance_agent, passive_recon_agent,
            vulnerability_analyst, web_app_security_agent,
            exploit_validation_agent,
            report_generator
        ],
        tasks=tasks,
        memory=_should_enable_crewai_memory(),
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


__all__ = [
    "reconnaissance_agent",
    "passive_recon_agent",
    "vulnerability_analyst",
    "web_app_security_agent",
    "exploit_validation_agent",
    "report_generator",
    "create_reconnaissance_tasks",
    "create_vulnerability_tasks",
    "create_reporting_tasks",
    "create_security_assessment_crew",
]
