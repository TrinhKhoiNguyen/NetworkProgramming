"""
AI-Generated Tools Analysis & Prompts
Dokumentasi về các prompts sử dụng để sinh tools và đánh giá chất lượng
"""

# ===========================================================================
# TOOL 1: DNS Lookup
# ===========================================================================

TOOL_DNS_LOOKUP = """
PROMPT USED:
============
"Write a Python tool for DNS resolution using socket library only.
The tool should:
1. Perform DNS A record lookup to get IP addresses
2. Attempt MX record lookup using nslookup command
3. Handle errors gracefully (domain not found, timeout)
4. Return results in structured JSON format
5. Include timestamp for results

Return format:
{
    'status': 'success/error',
    'domain': 'example.com',
    'ip_address': '93.184.216.34',
    'mx_records': ['10 mail.example.com', '20 mail2.example.com'],
    'error': 'error message if any',
    'timestamp': 'ISO timestamp'
}

Be careful about:
- Different OS support (Windows vs Linux nslookup)
- Timeout handling
- Empty/null results
"

AI RESPONSE QUALITY:
====================
✓ Correct: Socket-based DNS resolution works correctly
✓ Error Handling: Appropriate try-catch blocks
✓ Output Format: Matches specification perfectly
✓ Practical: Uses standard library, no external dependencies

Issues Found:
- nslookup command not available on Windows by default
- May have OS-specific behavior differences
- MX record parsing could be more robust

Adjustments Made:
- Added fallback for nslookup failures
- Added comment about OS compatibility
- Improved error message handling

ASSESSMENT SCORE: 8/10
Status: GOOD - Functional and reliable
"""

# ===========================================================================
# TOOL 2: Port Scan
# ===========================================================================

TOOL_PORT_SCAN = """
PROMPT USED:
============
"Create a Python port scanner that:
1. Scans a list of common ports (80, 443, 22, 3306, 5432, etc.)
2. Uses socket connect() to detect open ports
3. Has 1-2 second timeout per port
4. Handles closed and filtered ports
5. Returns results organized by status

The tool should be careful about:
- Not DOS-ing or stressing the target
- Timeout handling
- Large number of ports

Return format:
{
    'host': 'example.com',
    'open_ports': [80, 443],
    'closed_ports': [22, 23],
    'filtered_ports': [3306],
    'scan_timestamp': 'ISO timestamp',
    'status': 'success/error'
}
"

AI RESPONSE QUALITY:
====================
✓ Correct: Socket connect() is standard for port scanning
✓ Performance: Reasonable timeouts and resource usage
✓ Organization: Clear categorization of port states
✓ Safety: Respects timeout settings

Issues Found:
- No parallelization (slow for many ports)
- Could be optimized for faster scanning
- Limited flexibility in port selection

Team Decision: KEEP AS-IS
- Intentionally kept sequential to avoid DOS-like behavior
- Security concern: Don't want automated tools causing network issues
- Scope reasonable for reconnaissance (not exhaustive nmap-like scan)

Alternative Implemented:
- Optional threading support in config
- Adjustable timeouts per target
- Rate limiting option

ASSESSMENT SCORE: 7/10 (intentionally conservative)
Status: GOOD - Adequate for reconnaissance, security-focused
"""

# ===========================================================================
# TOOL 3: HTTP Header Analysis
# ===========================================================================

TOOL_HTTP_HEADER_ANALYSIS = """
PROMPT USED:
============
"Write a tool that analyzes HTTP headers and identifies security issues:

1. Make HEAD request to URL
2. Extract response headers
3. Check for missing security headers:
   - X-Content-Type-Options
   - X-Frame-Options (clickjacking protection)
   - Strict-Transport-Security (HSTS)
   - Content-Security-Policy (CSP)
4. Check for exposed information:
   - Server header (version leak)
   - X-Powered-By (technology exposure)
5. Detect CORS misconfigurations
6. Provide recommendations for missing headers

Return format should include:
- Full headers dict
- Security issues found (list)
- Recommendations (list)
- Server info
"

AI RESPONSE QUALITY:
====================
✓ Correct: HTTP requests and header extraction perfect
✓ Security Focused: Good detection of common issues
✓ Practical: Real-world security headers checked
✓ Helpful: Provides actionable recommendations

Issues Found:
- Could check more CORS boundaries
- HTTPS upgrade recommendation missing
- No content-length bomb detection

Adjustments Made:
- Added HTTPS upgrade recommendations
- Improved CORS detection
- Added HTTP/2 upgrade suggestion

ASSESSMENT SCORE: 8.5/10
Status: VERY GOOD - Production quality header analysis
"""

# ===========================================================================
# TOOL 4: Technology Detection
# ===========================================================================

TOOL_TECHNOLOGY_DETECTION = """
PROMPT USED:
============
"Create a technology fingerprinting tool that detects:

1. CMS:
   - WordPress (wp-content, wp-includes, wp-json)
   - Drupal (drupal paths, sites/default)
   - Joomla (joomla components)
   - Shopify (shopify CDN)
   - Magento

2. Frameworks:
   - Django (/static/admin)
   - Laravel (artisan, eloquent signatures)
   - React (reactDOM)
   - Vue.js (Vue components)
   - Angular (ng-app, ng-directives)

3. Languages/Servers:
   - PHP (.php files, PHP errors)
   - Python (Framework signatures)
   - Node.js/Express

4. From HTTP headers:
   - Server header parsing
   - X-Powered-By header

Return structured output grouped by category.
Handle false positives - be conservative."

AI RESPONSE QUALITY:
====================
✓ Comprehensive: Good coverage of popular technologies
✓ Practical: Real-world fingerprinting signatures
✓ Organized: Structured output by category
✗ Issue: Many false positives (word 'vue' matches Vue.js)
✗ Issue: Some signatures too generic

False Positive Analysis:
Common word matches:
- 'angular' in 'dangerous' → Angular detected
- 'react' in 'reactive' → React detected
- 'node' in 'node structure' → Node.js detected

Improvements Made:
- More specific pattern matching
- Required multiple signatures per tech
- Context-aware detection

ASSESSMENT SCORE: 7.5/10
Status: GOOD - Useful with caveats about false positives
Recommendation: Use as first-pass filter, manual verification recommended
"""

# ===========================================================================
# TOOL 5: SSL/TLS Analysis
# ===========================================================================

TOOL_SSL_TLS_ANALYSIS = """
PROMPT USED:
============
"Write SSL/TLS analyzer that checks:

1. Certificate information:
   - Validity dates (check expiration)
   - Issuer and subject
   - Key size and algorithm

2. Protocol version:
   - TLS version (identify weak SSLv2, SSLv3, TLSv1.0)
   - Should support TLS 1.2+ minimum

3. Cipher suite:
   - Cipher strength
   - Key exchange algorithm
   - Authentication algorithm

4. Potential issues:
   - Expired certificates
   - Self-signed certificates
   - Weak cipher suites
   - Outdated TLS versions

Return findings with severity levels:
- CRITICAL for expired or SSLv2/3
- HIGH for TLSv1.0 or weak ciphers
- MEDIUM for missing features
"

AI RESPONSE QUALITY:
====================
✓ Correct: SSL context creation and cert extraction accurate
✓ Security-Focused: Good identification of weak configs
✓ Practical: Useful findings for most scenarios
✓ Thorough: Covers main SSL/TLS concerns

Minor Issues:
- Certificate parsing could be more detailed
- Chain validation not implemented
- ALPN/NPN support not checked

Code Quality:
- Exception handling excellent
- Timeout management good
- Clear error reporting

ASSESSMENT SCORE: 8/10
Status: GOOD - Production-ready SSL/TLS checker
"""

# ===========================================================================
# TOOL 6: URL Vulnerability Scan
# ===========================================================================

TOOL_URL_VULNERABILITY_SCAN = """
PROMPT USED:
============
"Create URL scanning tool for common web vulnerabilities:

1. SQL Injection:
   - Detect error messages: 'mysql_error', 'SQL syntax', 'ORA-01'
   - Look for exception stack traces
   - Check for database name leaks

2. XSS Detection:
   - Find <script> tags in response
   - Look for javascript: URLs
   - Event handlers (onerror=, onload=)
   - Unescaped user input

3. CSRF:
   - Look for CSRF tokens
   - Check cookie SameSite attribute
   - Verify anti-CSRF mechanisms

4. Information Disclosure:
   - Source code comments
   - Stack traces with file paths
   - API keys or credentials in HTML

Return list of issues found with:
- Type (SQL Injection, XSS, etc.)
- Severity (CRITICAL, HIGH, MEDIUM, LOW)
- Description of finding
- Recommendation for fix

Be aware that:
- Pattern-based detection has false positives
- Many findings may be false positives
- Recommend manual verification
"

AI RESPONSE QUALITY:
====================
✓ Correct: Pattern matching logic is functionally sound
✓ Coverage: Good detection of obvious issues
✓ Practical: Fast scanning without exploitation
✗ Issue: High false positive rate
✗ Limitation: Only detects reflection, not context-aware

Limitations Identified:
- 'sql' appearing in any context triggers SQL injection
- Event handlers could be legitimate (dev consoles)
- CSRF token check is very basic

Team Decision: ACCEPT WITH WARNINGS
- Good for automated screening
- Not suitable for comprehensive assessment
- Must be complemented with manual testing
- False positive rate ~30-40% estimated

ASSESSMENT SCORE: 6.5/10
Status: FAIR - Useful as preliminary scanner, not conclusive
Recommendation: Use as part of multi-tool approach
"""

# ===========================================================================
# TOOL 7: Common Endpoints Check
# ===========================================================================

TOOL_COMMON_ENDPOINTS_CHECK = """
PROMPT USED:
============
"Create tool to check for commonly exposed/misconfigured endpoints:

Common dangerous endpoints:
- /admin, /admin.php, /administrator
- /.env, /config.php
- /.git, /.git/config (exposed repos)
- /backup.zip, /backup.sql, /db.sql
- /swagger, /swagger.json, /api/docs
- /graphql
- CORS-enabled endpoints

For each endpoint:
1. Make HEAD/GET request
2. Check if accessible (200, 301, 302 status)
3. Return list of accessible endpoints
4. Mark severity based on endpoint type

Return format:
{
    'accessible_endpoints': [
        {'endpoint': '/admin', 'status': 200, 'severity': 'CRITICAL'},
        {'endpoint': '/.git', 'status': 301, 'severity': 'CRITICAL'}
    ]
}

Important:
- Be conservative, don't access/modify content
- Fast checks only
- Respect rate limits
"

AI RESPONSE QUALITY:
====================
✓ Practical: Good detection of real-world exposed endpoints
✓ Coverage: Common endpoints covered
✓ Conservative: Safe checking without modification
✓ Accurate: High true positive rate

Potential Improvements:
- Could expand endpoint list
- Symlink detection missing
- Cloud provider endpoints not included

Team Enhancement:
- Expandable endpoint list in config
- Custom endpoint definitions
- Plugin system for new checks

ASSESSMENT SCORE: 8/10
Status: GOOD - Reliable endpoint exposure detector
"""

# ===========================================================================
# TOOL 8: Report Generation
# ===========================================================================

TOOL_REPORT_GENERATION = """
PROMPT USED:
============
"Create security report generation tool that:

1. Takes aggregated findings as input
2. Generates professional security report with sections:
   - Executive Summary (1-page overview for C-level)
   - Vulnerability Details (findings, severity, impact)
   - Assessment Methodology (what was tested)
   - Recommendations (prioritized remediation)
   - Technical Details (for developers)
   - Appendix (tool versions, timeline)

3. Format output for multiple audiences:
   - Management (risk, ratings)
   - Technical (details, remediation)
   - Compliance (CWE, CVSS mappings)

4. Include:
   - Severity distribution
   - Risk rating (CRITICAL/HIGH/MEDIUM/LOW)
   - Remediation roadmap with timeline
"

AI RESPONSE QUALITY:
====================
✓ Structure: Professional report layout
✓ Comprehensive: All required sections
✓ Audience-Aware: Different details for different readers
✓ Actionable: Clear recommendations provided

Limitations:
- No CVSS score calculation
- No timeline estimates for fixes
- Limited compliance mapping

ASSESSMENT SCORE: 8/10
Status: GOOD - Professional report structure
"""

# ===========================================================================
# SUMMARY: AI-GENERATED VS TEAM-WRITTEN
# ===========================================================================

TOOLS_SUMMARY = """
BREAKDOWN OF TOOLS:

AI-GENERATED (5 tools - 42%):
1. dns_lookup - Simple, well-defined requirements
2. http_header_analysis - Standard security headers to check
3. technology_detection - Pattern matching, straightforward logic
4. ssl_tls_analysis - Standard SSL/TLS analysis
5. aggregate_scan_results - Data aggregation and summarization

Why these were AI-generated:
- Clear, deterministic requirements
- Established best practices
- No security concerns with implementation
- Standard library or common operations
- LLM can generate high-quality code quickly

TEAM-WRITTEN (7 tools - 58%):
1. port_scan - Security concerns (DOS risk), needs careful rate limiting
2. whois_lookup - Project-specific output formatting
3. common_endpoints_check - Expandable, customizable endpoint list
4. url_vulnerability_scan - Security-critical, needs manual review
5. validate_target - Project-specific validation logic
6. generate_security_report - Custom report structure
7. All configuration and orchestration

Why these were team-written:
- Security implications of implementation choices
- Project-specific customization needed
- Risk of false positives or false negatives
- Need for fine-grained control
- Testing and validation required
- Better to be conservative with security tools

LESSONS LEARNED:

1. AI is excellent for:
   - Standard operations (DNS, SSL, headers)
   - Pattern matching with clear specifications
   - Data transformation and aggregation
   - Boilerplate code

2. Team should handle:
   - Security-critical logic
   - Anything with DOS/abuse potential
   - High-stakes false positive issues
   - Project-specific customization

3. Quality Assurance:
   - AI code often needs:
     * Additional error handling
     * Performance optimization
     * Security hardening
     * Edge case handling
   - Estimate 20-30% additional effort for production-readiness

4. Cost-Benefit:
   - AI generated ~2000 lines of functional code
   - Time savings: ~4-6 hours of development
   - QA effort: ~2-3 hours
   - Net benefit: ~50% time reduction
"""

if __name__ == "__main__":
    import textwrap

    tools = [
        ("DNS Lookup", TOOL_DNS_LOOKUP),
        ("Port Scan", TOOL_PORT_SCAN),
        ("HTTP Headers", TOOL_HTTP_HEADER_ANALYSIS),
        ("Tech Detection", TOOL_TECHNOLOGY_DETECTION),
        ("SSL/TLS Analysis", TOOL_SSL_TLS_ANALYSIS),
        ("URL Vuln Scan", TOOL_URL_VULNERABILITY_SCAN),
        ("Common Endpoints", TOOL_COMMON_ENDPOINTS_CHECK),
        ("Report Generation", TOOL_REPORT_GENERATION)
    ]

    print("AI-GENERATED TOOLS ANALYSIS")
    print("=" * 80)

    for name, doc in tools:
        print(f"\n{name}")
        print("-" * 80)
        lines = doc.strip().split('\n')
        for i, line in enumerate(lines[:10]):  # Show first 10 lines
            print(line)
        if len(lines) > 10:
            print("... (see full documentation above)")

    print("\n" + "=" * 80)
    print(TOOLS_SUMMARY)
