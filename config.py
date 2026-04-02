"""
Configuration File - Web Security Assessment System
Centralized settings cho Multi-Agent System
"""

import os
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# ===========================================================================
# LLM CONFIGURATION
# ===========================================================================

# Chọn LLM provider
# NOTE: agents.py currently supports OpenAI-compatible providers: deepseek, openai.
LLM_PROVIDER = os.getenv('LLM_PROVIDER', 'deepseek')  # 'deepseek', 'openai'

# API Keys
ANTHROPIC_API_KEY = os.getenv('ANTHROPIC_API_KEY', '')
OPENAI_API_KEY = os.getenv('OPENAI_API_KEY', '')
GOOGLE_API_KEY = os.getenv('GOOGLE_API_KEY', '')
DEEPSEEK_API_KEY = os.getenv('DEEPSEEK_API_KEY', '')

# Model configuration
LLM_CONFIG = {
    'anthropic': {
        'model': 'claude-3-5-sonnet-20241022',
        'temperature': 0.7,
        'max_tokens': 2048
    },
    'openai': {
        'model': 'gpt-4-turbo-preview',
        'temperature': 0.7,
        'max_tokens': 2048
    },
    'google': {
        'model': 'gemini-pro',
        'temperature': 0.7,
        'max_tokens': 2048
    },
    'deepseek': {
        'model': 'deepseek-chat',
        'temperature': 0.7,
        'max_tokens': 2048
    }
}

# ===========================================================================
# RECONNAISSANCE SETTINGS
# ===========================================================================

RECONNAISSANCE_CONFIG = {
    # Port scanning
    'ports_to_scan': [20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587,
                      993, 995, 1433, 3306, 3389, 5432, 5984, 6379, 8080, 8443,
                      9000, 9200, 27017, 50070],
    'port_scan_timeout': 2,  # seconds
    'port_scan_threads': 5,  # concurrent threads

    # DNS configuration
    'dns_timeout': 5,  # seconds
    'enable_mx_lookup': True,
    'enable_ns_lookup': True,
    'enable_txt_lookup': True,
    'enable_soa_lookup': True,
    'enable_dkim_lookup': True,

    # Subdomain enumeration
    'subdomain_wordlist_size': 'medium',  # 'small', 'medium', 'large'
    'subdomain_enumeration_threads': 10,
    'max_subdomains': 100,  # Limit results

    # WHOIS configuration
    'whois_timeout': 10,  # seconds

    # Technology detection
    'max_response_size': 1024 * 1024,  # 1MB

    # HTTP headers
    'http_timeout': 5,  # seconds
    'follow_redirects': True,
    'max_redirects': 5,

    # SPF/DMARC check
    'check_spf': True,
    'check_dmarc': True,
    'check_dkim': True,

    # WAF detection
    'waf_detection_timeout': 5,

    # OSINT GitHub search
    'github_max_results': 10,
    'github_search_timeout': 10,
}

# ===========================================================================
# VULNERABILITY ASSESSMENT SETTINGS
# ===========================================================================

VULNERABILITY_CONFIG = {
    # SSL/TLS analysis
    'ssl_timeout': 5,  # seconds
    'check_certificate_expiry': True,
    'check_weak_tls': True,
    'check_cipher_strength': True,

    # URL scanning
    'url_scan_timeout': 10,  # seconds
    'check_sql_injection': True,
    'check_xss': True,
    'check_csrf': True,
    'check_open_redirect': False,  # More aggressive

    # Common endpoints
    'max_endpoint_checks': 50,
    'endpoint_check_timeout': 3,

    # Security headers to check
    'required_security_headers': [
        'X-Content-Type-Options',
        'X-Frame-Options',
        'Strict-Transport-Security',
        'Content-Security-Policy',
        'X-XSS-Protection'
    ],

    # OWASP Top 10:2025 specific checks
    'authentication_check_timeout': 5,
    'check_default_credentials': True,
    'check_weak_passwords': True,

    'idor_check_timeout': 5,
    'idor_test_depth': 5,  # Number of IDs to test

    'command_injection_timeout': 5,
    'command_injection_payloads': 3,  # Number of payloads to test

    'logging_check_timeout': 5,
    'check_request_tracing': True,
    'check_debug_mode': True,

    'exception_handling_timeout': 5,
    'check_stack_traces': True,
    'check_error_disclosure': True
}

# ===========================================================================
# REPORTING SETTINGS
# ===========================================================================

REPORTING_CONFIG = {
    'include_raw_data': False,  # Include raw tool outputs
    'include_remediation': True,  # Include remediation steps
    'severity_levels': {
        'CRITICAL': {'score': 9.0, 'color': 'red'},
        'HIGH': {'score': 7.0, 'color': 'orange'},
        'MEDIUM': {'score': 5.0, 'color': 'yellow'},
        'LOW': {'score': 3.0, 'color': 'blue'},
        'INFO': {'score': 1.0, 'color': 'gray'}
    },
    'default_output_format': 'json',  # 'json', 'html', 'pdf', 'markdown'
}

# ===========================================================================
# AGENT SETTINGS
# ===========================================================================

AGENT_CONFIG = {
    'verbose': True,  # Show agent reasoning
    'allow_delegation': False,  # Agents can delegate to other agents
    'memory_enabled': True,  # Enable agent memory
    'tools_per_agent': 'optimized',  # 'all', 'specific', 'optimized'

    # Agent specialization (which tools each agent can access)
    'agent_tools': {
        'reconnaissance_agent': [
            'dns_lookup', 'dns_comprehensive', 'port_scan', 'http_header_analysis',
            'technology_detection', 'whois_lookup', 'validate_target',
            'subdomain_enumeration', 'spf_dmarc_check', 'waf_detection',
            'common_endpoints_check'
        ],
        'passive_recon_agent': [
            'dns_lookup', 'dns_comprehensive', 'whois_lookup', 'http_header_analysis',
            'technology_detection', 'spf_dmarc_check', 'osint_github_search'
        ],
        'vulnerability_analyst': [
            'ssl_tls_analysis', 'url_vulnerability_scan', 'common_endpoints_check',
            'http_header_analysis', 'waf_detection', 'authentication_check',
            'idor_detection', 'command_injection_check', 'logging_audit_check',
            'exception_handling_check'
        ],
        'web_app_security_agent': [
            'url_vulnerability_scan', 'common_endpoints_check', 'http_header_analysis',
            'authentication_check', 'idor_detection', 'command_injection_check',
            'exception_handling_check', 'waf_detection'
        ],
        'report_generator': [
            'aggregate_scan_results', 'generate_security_report'
        ]
    }
}

# ===========================================================================
# CREW SETTINGS
# ===========================================================================

CREW_CONFIG = {
    'process': 'sequential',  # 'sequential', 'hierarchical'
    'verbose': True,  # Show crew operations
    'memory_enabled': True,  # Shared crew memory
    'cache_enabled': True,  # Cache results

    # Process settings
    'sequential_settings': {
        'timeout': 3600,  # 1 hour max execution time
        'max_retries': 2  # Retry failed tasks
    }
}

# ===========================================================================
# SECURITY SETTINGS
# ===========================================================================

SECURITY_CONFIG = {
    # Rate limiting
    'rate_limit_requests_per_second': 5,
    'rate_limit_wait_seconds': 60,

    # User agents
    'user_agents': [
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36'
    ],

    # Respect robots.txt
    'respect_robots_txt': True,

    # Logging and auditing
    'log_all_requests': True,
    'log_all_findings': True,
    'audit_trail_enabled': True
}

# ===========================================================================
# OUTPUT SETTINGS
# ===========================================================================

OUTPUT_CONFIG = {
    'results_dir': 'results',
    'scans_dir': 'results/scans',
    'reports_dir': 'results/reports',

    # File naming
    'timestamp_format': '%Y%m%d_%H%M%S',
    'include_timestamp': True,

    # Report formatting
    'report_format': 'markdown',  # 'markdown', 'html', 'json'
    'include_toc': True,
    'include_appendix': True
}

# ===========================================================================
# LOGGING SETTINGS
# ===========================================================================

LOGGING_CONFIG = {
    'level': 'INFO',  # 'DEBUG', 'INFO', 'WARNING', 'ERROR'
    'format': '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    'log_file': 'logs/assessment.log',
    'max_log_size': 10 * 1024 * 1024,  # 10MB
    'backup_count': 5
}

# ===========================================================================
# HELPER FUNCTIONS
# ===========================================================================

def get_llm_config(provider=None):
    """Get LLM configuration for specified provider"""
    if provider is None:
        provider = LLM_PROVIDER
    return LLM_CONFIG.get(provider, LLM_CONFIG['deepseek'])


def get_agent_tools(agent_name):
    """Get tools assigned to specific agent"""
    return AGENT_CONFIG['agent_tools'].get(agent_name, [])


def validate_config():
    """Validate configuration settings"""
    errors = []
    supported_providers = {'deepseek', 'openai'}

    if LLM_PROVIDER not in supported_providers:
        errors.append(
            f"Unsupported LLM_PROVIDER='{LLM_PROVIDER}'. Supported: deepseek, openai"
        )
    else:
        # Check API keys for supported providers
        if LLM_PROVIDER == 'openai' and not OPENAI_API_KEY:
            errors.append("OPENAI_API_KEY not set")
        elif LLM_PROVIDER == 'deepseek' and not DEEPSEEK_API_KEY:
            errors.append("DEEPSEEK_API_KEY not set")

    # Check directories exist
    os.makedirs(OUTPUT_CONFIG['results_dir'], exist_ok=True)
    os.makedirs(OUTPUT_CONFIG['scans_dir'], exist_ok=True)
    os.makedirs(OUTPUT_CONFIG['reports_dir'], exist_ok=True)

    if errors:
        print("Configuration validation errors:")
        for error in errors:
            print(f"  - {error}")
        return False

    return True


# ===========================================================================
# ENVIRONMENT INITIALIZATION
# ===========================================================================

if __name__ == "__main__":
    print("Configuration loaded:")
    print(f"  LLM Provider: {LLM_PROVIDER}")
    print(f"  Model: {get_llm_config()['model']}")
    print(f"  Results Directory: {OUTPUT_CONFIG['results_dir']}")
    print(f"  Logging Level: {LOGGING_CONFIG['level']}")

    if validate_config():
        print("\n[+] Configuration is valid")
    else:
        print("\n✗ Configuration validation failed")
