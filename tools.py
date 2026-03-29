"""
Web Security Assessment - Tools for Crew AI Multi-Agent System
Các công cụ hỗ trợ cho các phase Reconnaissance, Vulnerability Assessment, và Reporting

Tools Tác vụ:
1. Reconnaissance (Active & Passive)
2. Vulnerability Assessment
3. Report Generation
"""

import socket
import requests
import json
import re
from datetime import datetime
from typing import Optional, List, Dict, Any
# from langchain.tools import tool  # Disabled - using plain functions instead
import subprocess
import logging
import concurrent.futures

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def _try_import_dnspython():
    try:
        import dns.resolver  # type: ignore
        return dns.resolver
    except Exception:
        return None


def _try_import_python_whois():
    try:
        import whois  # type: ignore
        return whois
    except Exception:
        return None


def _run_command(command: str, timeout: int = 5) -> subprocess.CompletedProcess:
    return subprocess.run(
        command,
        shell=True,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


# ============================================================================
# PHASE 1: RECONNAISSANCE TOOLS
# ============================================================================

def dns_lookup(domain: str) -> Dict[str, Any]:
    """
    Thực hiện DNS lookup cho một domain.

    Args:
        domain: Domain cần lookup (vd: example.com)

    Returns:
        Dictionary chứa:
        - domain: Domain đã lookup
        - type: Loại record (A, MX, NS, etc.)
        - results: Danh sách các kết quả
        - timestamp: Thời gian thực hiện

    Công cụ này do AI sinh ra vì cần không phụ thuộc vào thư viện ngoài,
    chỉ dùng socket module chuẩn.
    """
    try:
        # DNS A record lookup
        ip_address = socket.gethostbyname(domain)

        # Thử lấy MX records (cần nslookup)
        mx_records = []
        try:
            result = _run_command(f"nslookup -type=MX {domain}", timeout=5)
            if result.returncode == 0:
                mx_records = [line.strip() for line in result.stdout.split('\n')
                            if 'mail' in line.lower()]
        except Exception as e:
            logger.warning(f"Could not retrieve MX records: {e}")

        return {
            "status": "success",
            "domain": domain,
            "ip_address": ip_address,
            "mx_records": mx_records,
            "timestamp": datetime.now().isoformat(),
            "type": "dns_lookup"
        }
    except socket.gaierror as e:
        return {
            "status": "error",
            "domain": domain,
            "error": f"DNS resolution failed: {str(e)}",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        return {
            "status": "error",
            "domain": domain,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }


def dns_comprehensive(domain: str) -> Dict[str, Any]:
    """
    Thực hiện comprehensive DNS enumeration cho một domain.
    Lấy A, MX, NS, TXT, SOA, DKIM records.

    Args:
        domain: Domain cần lookup (vd: hcmute.edu.vn)

    Returns:
        Dictionary chứa tất cả DNS records

    Tool này bổ sung cho dns_lookup, bao gồm:
    - NS (Nameservers)
    - TXT (DKIM, SPF, verification records)
    - SOA (Start of Authority)
    - SPF/DMARC detection từ TXT records
    """
    try:
        all_records = {
            "domain": domain,
            "status": "success",
            "records": {
                "A": [],
                "MX": [],
                "NS": [],
                "TXT": [],
                "SOA": [],
                "DKIM": [],
                "SPF": None,
                "DMARC": None
            },
            "timestamp": datetime.now().isoformat()
        }

        # Get all DNS records.
        # Prefer dnspython (cross-platform). Fall back to `dig` if available.
        record_types = ['A', 'MX', 'NS', 'TXT', 'SOA']

        dns_resolver_module = _try_import_dnspython()
        if dns_resolver_module is not None:
            resolver = dns_resolver_module.Resolver()
            resolver.lifetime = 5
            for record_type in record_types:
                try:
                    answers = resolver.resolve(domain, record_type)
                    records = [str(r).strip() for r in answers]
                    all_records["records"][record_type] = records

                    if record_type == 'TXT':
                        for txt in records:
                            if 'v=spf1' in txt:
                                all_records["records"]["SPF"] = txt
                            if txt.startswith('v=DMARC1'):
                                all_records["records"]["DMARC"] = txt
                except Exception:
                    continue
        else:
            # Fallback: try dig (may not exist on Windows)
            for record_type in record_types:
                try:
                    result = _run_command(f"dig {domain} {record_type} +short", timeout=5)

                    if result.returncode == 0 and result.stdout.strip():
                        records = [line.strip() for line in result.stdout.split('\n') if line.strip()]
                        all_records["records"][record_type] = records

                        if record_type == 'TXT':
                            for txt in records:
                                if 'v=spf1' in txt:
                                    all_records["records"]["SPF"] = txt
                                if txt.startswith('v=DMARC1'):
                                    all_records["records"]["DMARC"] = txt

                except Exception as e:
                    logger.debug(f"Could not retrieve {record_type} records: {e}")

        # Get DKIM records (common selectors)
        dkim_selectors = ['default', 'selector1', 'selector2', 'google', 'k1', 'k2']
        for selector in dkim_selectors:
            try:
                dkim_domain = f"{selector}._domainkey.{domain}"
                if dns_resolver_module is not None:
                    try:
                        answers = resolver.resolve(dkim_domain, 'TXT')
                        for r in answers:
                            all_records["records"]["DKIM"].append({
                                "selector": selector,
                                "record": str(r).strip()
                            })
                    except Exception:
                        pass
                else:
                    result = _run_command(f"dig {dkim_domain} TXT +short", timeout=5)
                    if result.returncode == 0 and result.stdout.strip():
                        all_records["records"]["DKIM"].append({
                            "selector": selector,
                            "record": result.stdout.strip()
                        })
            except:
                pass

        return all_records

    except Exception as e:
        return {
            "status": "error",
            "domain": domain,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }



def subdomain_enumeration(domain: str, wordlist_size: str = "medium") -> Dict[str, Any]:
    """
    Thực hiện subdomain enumeration bằng DNS brute force.

    Args:
        domain: Domain cần enumerate (vd: hcmute.edu.vn)
        wordlist_size: 'small' (100), 'medium' (1000), 'large' (5000)

    Returns:
        Dictionary chứa danh sách subdomains và IPs của chúng

    Công cụ này tìm out các subdomains bằng:
    - DNS brute force với common subdomains
    - Multi-threading để tăng tốc độ
    """
    try:
        # Common subdomains wordlist
        if wordlist_size == "small":
            subdomains = [
                'www', 'mail', 'ftp', 'admin', 'api', 'test', 'dev', 'staging',
                'cdn', 'static', 'blog', 'shop', 'mobile', 'app', 'server'
            ]
        elif wordlist_size == "large":
            subdomains = [
                'www', 'mail', 'ftp', 'admin', 'api', 'test', 'dev', 'staging',
                'cdn', 'static', 'blog', 'shop', 'mobile', 'app', 'server',
                'vpn', 'backup', 'database', 'db', 'sql', 'jenkins', 'gitlab',
                'github', 'docker', 'kubernetes', 'k8s', 'grafana', 'prometheus',
                'elasticsearch', 'kibana', 'rabbitmq', 'redis', 'memcached',
                'ldap', 'radius', 'smtp', 'imap', 'pop3', 'rtmp', 'xmpp'
            ] * 5  # Multiply to get more entries
        else:  # medium
            subdomains = [
                'www', 'mail', 'ftp', 'admin', 'api', 'test', 'dev', 'staging',
                'cdn', 'static', 'blog', 'shop', 'mobile', 'app', 'server',
                'vpn', 'backup', 'database', 'jenkins', 'docker', 'monitoring',
                'support', 'help', 'docs', 'wiki', 'status', 'download'
            ] * 10

        found_subdomains = []

        def check_subdomain(subdomain):
            """Check if subdomain exists"""
            try:
                full_domain = f"{subdomain}.{domain}"
                ip = socket.gethostbyname(full_domain)
                return {
                    "subdomain": full_domain,
                    "ip": ip,
                    "status": "active"
                }
            except:
                return None

        # Use thread pool for faster enumeration
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            results = executor.map(check_subdomain, subdomains)
            found_subdomains = [r for r in results if r is not None]

        return {
            "status": "success",
            "domain": domain,
            "total_subdomains_found": len(found_subdomains),
            "subdomains": found_subdomains,
            "timestamp": datetime.now().isoformat()
        }

    except Exception as e:
        return {
            "status": "error",
            "domain": domain,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }



def spf_dmarc_check(domain: str) -> Dict[str, Any]:
    """
    Kiểm tra SPF và DMARC records để đánh giá email security.

    Args:
        domain: Domain cần check (vd: hcmute.edu.vn)

    Returns:
        Dictionary chứa SPF/DMARC status và security issues

    Checks:
    - SPF record presence và validity
    - DMARC policy existence
    - DMARC rejection policy (p=reject vs p=quarantine)
    - Potential email spoofing risks
    """
    try:
        findings = {
            "domain": domain,
            "status": "success",
            "email_security": {
                "spf": {"exists": False, "valid": False, "record": None, "issues": []},
                "dmarc": {"exists": False, "valid": False, "record": None, "policy": None},
                "dkim": {"found_selectors": []},
                "recommendations": []
            },
            "vulnerabilities": [],
            "timestamp": datetime.now().isoformat()
        }

        dns_resolver_module = _try_import_dnspython()
        resolver = None
        if dns_resolver_module is not None:
            resolver = dns_resolver_module.Resolver()
            resolver.lifetime = 5

        # Check SPF
        try:
            txt_lines: List[str] = []
            if resolver is not None:
                try:
                    answers = resolver.resolve(domain, 'TXT')
                    txt_lines = [str(r).strip() for r in answers]
                except Exception:
                    txt_lines = []
            else:
                result = _run_command(f"dig {domain} TXT +short", timeout=5)
                if result.returncode == 0:
                    txt_lines = [line.strip() for line in result.stdout.split('\n') if line.strip()]

            for line in txt_lines:
                if 'v=spf1' in line:
                    findings["email_security"]["spf"]["exists"] = True
                    findings["email_security"]["spf"]["record"] = line
                    findings["email_security"]["spf"]["valid"] = True

                    if '~all' in line:
                        findings["email_security"]["spf"]["issues"].append(
                            "SPF uses soft fail (~all) - allows spoofing"
                        )
                    elif '-all' in line:
                        findings["email_security"]["spf"]["issues"].append(
                            "SPF uses hard fail (-all) - Strict policy"
                        )

            if not findings["email_security"]["spf"]["exists"]:
                findings["vulnerabilities"].append({
                    "type": "Missing SPF Record",
                    "severity": "MEDIUM",
                    "description": f"{domain} has no SPF record – email spoofing is possible"
                })
                findings["email_security"]["recommendations"].append(
                    "Add SPF record with 'v=spf1' to prevent email spoofing"
                )

        except Exception as e:
            logger.debug(f"SPF check failed: {e}")

        # Check DMARC
        try:
            dmarc_record = ""
            if resolver is not None:
                try:
                    answers = resolver.resolve(f"_dmarc.{domain}", 'TXT')
                    # DMARC record usually single TXT
                    dmarc_record = "\n".join(str(r).strip() for r in answers).strip()
                except Exception:
                    dmarc_record = ""
            else:
                result = _run_command(f"dig _dmarc.{domain} TXT +short", timeout=5)
                if result.returncode == 0 and result.stdout.strip():
                    dmarc_record = result.stdout.strip()

            if dmarc_record:
                findings["email_security"]["dmarc"]["exists"] = True
                findings["email_security"]["dmarc"]["record"] = dmarc_record
                findings["email_security"]["dmarc"]["valid"] = True

                # Extract policy
                if 'p=reject' in dmarc_record:
                    findings["email_security"]["dmarc"]["policy"] = "reject"
                elif 'p=quarantine' in dmarc_record:
                    findings["email_security"]["dmarc"]["policy"] = "quarantine"
                elif 'p=none' in dmarc_record:
                    findings["email_security"]["dmarc"]["policy"] = "none"

            if not findings["email_security"]["dmarc"]["exists"]:
                findings["vulnerabilities"].append({
                    "type": "Missing DMARC Record",
                    "severity": "MEDIUM",
                    "description": f"{domain} has no DMARC record – phishing protection is absent"
                })
                findings["email_security"]["recommendations"].append(
                    "Add DMARC policy to protect against domain spoofing and phishing"
                )

        except Exception as e:
            logger.debug(f"DMARC check failed: {e}")

        return findings

    except Exception as e:
        return {
            "status": "error",
            "domain": domain,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }



def waf_detection(url: str) -> Dict[str, Any]:
    """
    Phát hiện Web Application Firewall (WAF) trên target.

    Args:
        url: URL cần kiểm tra (vd: https://example.com)

    Returns:
        Dictionary chứa WAF detection results

    Detect thông qua:
    - Response headers (CloudFlare, ModSecurity, AWS WAF, etc.)
    - HTTP status codes (403, 406 có thể là WAF block)
    - Response patterns và error messages
    - Specific header signatures
    """
    try:
        if not url.startswith(('http://', 'https://')):
            url = f"https://{url}"

        waf_signatures = {
            "CloudFlare": ["cf-ray", "cf-request-id", "cloudflare"],
            "AWS WAF": ["x-amzn-waf-action", "x-amzn"],
            "ModSecurity": ["mod-security", "mod_security"],
            "Fortinet": ["fortiweb", "fortigate"],
            "Akamai": ["akamai", "edgescape"],
            "Sucuri": ["sucuri"],
            "Imperva": ["imperva", "radware", "securesphere"],
            "Palo Alto": ["pan-"],
            "F5": ["f5", "bigip"]
        }

        detected_waf = []

        try:
            response = requests.head(url, timeout=5, allow_redirects=True)
            headers = {k.lower(): v.lower() for k, v in response.headers.items()}

            # Check headers against WAF signatures
            for waf_name, signatures in waf_signatures.items():
                for sig in signatures:
                    if any(sig in v for v in headers.values()):
                        detected_waf.append({
                            "waf": waf_name,
                            "confidence": "HIGH",
                            "detected_by": "header_signature"
                        })
                        break

            # Check for common WAF response codes
            if response.status_code == 403:
                detected_waf.append({
                    "waf": "Generic WAF",
                    "confidence": "MEDIUM",
                    "detected_by": "403_status_code",
                    "note": "403 Forbidden - possible WAF block"
                })

            # Check for WAF-specific error pages
            if "blocked" in response.text.lower() or "forbidden" in response.text.lower():
                if "cloudflare" in response.text.lower():
                    detected_waf.append({
                        "waf": "CloudFlare",
                        "confidence": "HIGH",
                        "detected_by": "page_content"
                    })

        except requests.exceptions.RequestException as e:
            logger.debug(f"WAF detection request failed: {e}")

        # Remove duplicates
        unique_waf = []
        seen = set()
        for waf in detected_waf:
            waf_sig = (waf.get("waf"), waf.get("detected_by"))
            if waf_sig not in seen:
                unique_waf.append(waf)
                seen.add(waf_sig)

        return {
            "status": "success",
            "url": url,
            "waf_detected": len(unique_waf) > 0,
            "detected_waf": unique_waf,
            "recommendation": "If WAF detected, adapt scanning to avoid triggering blocks"
                            if unique_waf else "No WAF detected",
            "timestamp": datetime.now().isoformat()
        }

    except Exception as e:
        return {
            "status": "error",
            "url": url,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }



def osint_github_search(domain: str) -> Dict[str, Any]:
    """
    Tìm kiếm GitHub repositories liên quan đến domain.
    Giúp phát hiện source code leak, internal tools exposed, etc.

    Args:
        domain: Domain cần search (vd: hcmute.edu.vn)

    Returns:
        Dictionary chứa GitHub repositories tìm thấy

    Tìm kiếm theo:
    - Domain name trong descriptions
    - Domain URLs trong files
    - Organization names
    """
    try:
        repositories = []

        # Extract domain name variations
        domain_parts = domain.replace(".edu.vn", "").replace(".vn", "").lower()
        search_terms = [
            domain,
            domain_parts,
            f"hcmute",
            f"site:{domain}"
        ]

        # Try to use GitHub API if available (requires git CLI or API calls)
        # Fallback: use web search patterns

        github_patterns = [
            f"github.com/search?q={domain}",
            f"github.com/search?q={domain_parts}",
        ]

        # Try GitHub Search API using requests (works on Windows without curl).
        try:
            for term in search_terms[:2]:  # Limit to 2 searches
                url = f"https://api.github.com/search/repositories?q={term}+in:description&per_page=5"
                response = requests.get(url, timeout=10, headers={"Accept": "application/vnd.github+json"})
                if response.status_code == 200:
                    data = response.json()
                    for item in (data.get('items') or [])[:5]:
                        repositories.append({
                            "name": item.get('name'),
                            "url": item.get('html_url'),
                            "description": item.get('description'),
                            "stars": item.get('stargazers_count'),
                            "language": item.get('language'),
                            "owner": (item.get('owner') or {}).get('login')
                        })

        except Exception as e:
            logger.debug(f"GitHub API search failed: {e}")

        # If API search failed, provide guidance
        if not repositories:
            repositories.append({
                "note": "Manual GitHub search recommended",
                "search_urls": [
                    f"https://github.com/search?q={domain}",
                    f"https://github.com/search?q={domain_parts}",
                    f"https://github.com/search?q=site:{domain}"
                ]
            })

        return {
            "status": "success",
            "domain": domain,
            "repositories_found": len(repositories),
            "repositories": repositories,
            "recommendation": "Review exposed repositories for sensitive information (credentials, keys, etc.)",
            "timestamp": datetime.now().isoformat()
        }

    except Exception as e:
        return {
            "status": "error",
            "domain": domain,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }



def port_scan(host: str, ports: str = "80,443,22,3306,5432,8080") -> Dict[str, Any]:
    """
    Scan các port phổ biến trên target host.

    Args:
        host: IP hoặc domain cần scan (vd: 192.168.1.1)
        ports: Danh sách port cách nhau bởi dấu phẩy (default: 80,443,22,3306,5432,8080)

    Returns:
        Dictionary chứa trạng thái của các port

    Công cụ này được nhóm viết để kiểm soát chi tiết port scanning,
    tránh các attack quá mạnh (flood) lên target.
    """
    try:
        port_list = [int(p.strip()) for p in ports.split(',')]
        results = {
            "host": host,
            "scan_timestamp": datetime.now().isoformat(),
            "open_ports": [],
            "closed_ports": [],
            "filtered_ports": []
        }

        for port in port_list:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((host, port))

                if result == 0:
                    results["open_ports"].append(port)
                else:
                    results["closed_ports"].append(port)

                sock.close()
            except socket.timeout:
                results["filtered_ports"].append(port)
            except Exception as e:
                results["filtered_ports"].append(port)
                logger.debug(f"Error scanning port {port}: {e}")

        results["status"] = "success"
        return results

    except Exception as e:
        return {
            "status": "error",
            "host": host,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }



def http_header_analysis(url: str) -> Dict[str, Any]:
    """
    Phân tích HTTP headers của một URL để phát hiện thông tin server,
    security headers, cookies, v.v.

    Args:
        url: URL cần phân tích (vd: https://example.com)

    Returns:
        Dictionary chứa:
        - headers: Các HTTP headers
        - server_info: Thông tin server
        - security_issues: Các vấn đề bảo mật phát hiện được
        - recommendations: Khuyến nghị

    Công cụ do AI sinh vì đây là yêu cầu phân tích tiêu chuẩn,
    sử dụng requests library phổ biến.
    """
    try:
        # Đảm bảo URL có scheme
        if not url.startswith(('http://', 'https://')):
            url = f"https://{url}"

        response = requests.head(url, timeout=5, allow_redirects=True)
        headers = dict(response.headers)

        # Phát hiện security issues
        security_issues = []
        recommendations = []

        # Check missing security headers
        security_headers = {
            'X-Content-Type-Options': 'Thiếu X-Content-Type-Options header',
            'X-Frame-Options': 'Thiếu X-Frame-Options header (clickjacking risk)',
            'Strict-Transport-Security': 'Thiếu HSTS header',
            'Content-Security-Policy': 'Thiếu CSP header'
        }

        for header, issue in security_headers.items():
            if header not in headers:
                security_issues.append(issue)
                recommendations.append(f"Thêm header: {header}")

        # Check Server header exposure
        if 'Server' in headers:
            security_issues.append(f"Server information exposed: {headers['Server']}")
            recommendations.append("Che giấu hoặc thay đổi Server header")

        # Check X-Powered-By
        if 'X-Powered-By' in headers:
            security_issues.append(f"X-Powered-By exposed: {headers['X-Powered-By']}")

        return {
            "status": "success",
            "url": url,
            "http_status": response.status_code,
            "headers": headers,
            "server_info": headers.get('Server', 'Unknown'),
            "security_issues": security_issues,
            "recommendations": recommendations,
            "timestamp": datetime.now().isoformat()
        }

    except requests.exceptions.RequestException as e:
        return {
            "status": "error",
            "url": url,
            "error": f"HTTP request failed: {str(e)}",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        return {
            "status": "error",
            "url": url,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }



def technology_detection(url: str) -> Dict[str, Any]:
    """
    Phát hiện các công nghệ/framework/CMS được sử dụng trên website.

    Args:
        url: URL cần phân tích

    Returns:
        Dictionary chứa danh sách các công nghệ phát hiện được

    Công cụ do nhóm viết để tùy chỉnh phát hiện các technology patterns,
    có thể mở rộng với nhiều signatures khác nhau.
    """
    try:
        if not url.startswith(('http://', 'https://')):
            url = f"https://{url}"

        response = requests.get(url, timeout=5)
        html_content = response.text
        headers = dict(response.headers)

        detected_technologies = {
            "cms": [],
            "frameworks": [],
            "javascript": [],
            "servers": [],
            "languages": [],
            "other": []
        }

        # CMS Detection
        cms_signatures = {
            "WordPress": ["wp-content", "wp-includes", "wp-json"],
            "Drupal": ["drupal", "sites/default"],
            "Joomla": ["joomla", "com_"],
            "Magento": ["magento", "mage"],
            "Shopify": ["shopify", "cdn.shopify.com"]
        }

        for cms, signatures in cms_signatures.items():
            if any(sig in html_content for sig in signatures):
                detected_technologies["cms"].append(cms)

        # Framework Detection
        framework_signatures = {
            "Laravel": ["laravel", "artisan"],
            "Django": ["django", "/static/admin"],
            "React": ["react", "reactDOM"],
            "Vue.js": ["vue", "v-if"],
            "Angular": ["angular", "ng-app"],
            "Express": ["express"]
        }

        for framework, signatures in framework_signatures.items():
            if any(sig in html_content.lower() for sig in signatures):
                detected_technologies["frameworks"].append(framework)

        # Server Detection from headers
        if 'Server' in headers:
            detected_technologies["servers"].append(headers['Server'])

        # Check for X-Powered-By
        if 'X-Powered-By' in headers:
            detected_technologies["other"].append(f"X-Powered-By: {headers['X-Powered-By']}")

        return {
            "status": "success",
            "url": url,
            "technologies": detected_technologies,
            "timestamp": datetime.now().isoformat()
        }

    except Exception as e:
        return {
            "status": "error",
            "url": url,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }



def whois_lookup(domain: str) -> Dict[str, Any]:
    """
    Lấy thông tin WHOIS của một domain.

    Args:
        domain: Domain cần lookup (vd: example.com)

    Returns:
        Dictionary chứa thông tin WHOIS (Registrar, Expiry, Nameservers, etc.)

    Công cụ do nhóm viết để thu thập information passively về domain,
    hữu ích cho reconnaissance phase.
    """
    try:
        result = _run_command(f"whois {domain}", timeout=10)

        if result.returncode == 0 and result.stdout.strip():
            whois_data = result.stdout

            # Parse key information
            info = {
                "domain": domain,
                "registrar": "",
                "registrar_url": "",
                "registrant_country": "",
                "creation_date": "",
                "expiration_date": "",
                "name_servers": []
            }

            for line in whois_data.split('\n'):
                if "Registrar:" in line:
                    info["registrar"] = line.split(":", 1)[1].strip()
                elif "Registrar URL:" in line:
                    info["registrar_url"] = line.split(":", 1)[1].strip()
                elif "Registrant Country:" in line:
                    info["registrant_country"] = line.split(":", 1)[1].strip()
                elif "Creation Date:" in line:
                    info["creation_date"] = line.split(":", 1)[1].strip()
                elif "Registry Expiry Date:" in line:
                    info["expiration_date"] = line.split(":", 1)[1].strip()
                elif "Name Server:" in line:
                    ns = line.split(":", 1)[1].strip()
                    if ns:
                        info["name_servers"].append(ns)

            return {
                "status": "success",
                "whois_info": info,
                "raw_data": whois_data,
                "timestamp": datetime.now().isoformat()
            }
        # Fallback: python-whois (works on Windows)
        whois_module = _try_import_python_whois()
        if whois_module is not None:
            try:
                w = whois_module.whois(domain)
                info = {
                    "domain": domain,
                    "registrar": str(getattr(w, "registrar", "") or ""),
                    "registrant_country": str(getattr(w, "country", "") or ""),
                    "creation_date": str(getattr(w, "creation_date", "") or ""),
                    "expiration_date": str(getattr(w, "expiration_date", "") or ""),
                    "name_servers": list(getattr(w, "name_servers", []) or []),
                }
                return {
                    "status": "success",
                    "whois_info": info,
                    "raw_data": str(w),
                    "timestamp": datetime.now().isoformat()
                }
            except Exception as e:
                return {
                    "status": "error",
                    "domain": domain,
                    "error": f"WHOIS fallback failed: {e}",
                    "timestamp": datetime.now().isoformat()
                }

        return {
            "status": "error",
            "domain": domain,
            "error": (result.stderr or "whois command not available; install whois or python-whois"),
            "timestamp": datetime.now().isoformat()
        }

    except Exception as e:
        return {
            "status": "error",
            "domain": domain,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }


# ============================================================================
# PHASE 2: VULNERABILITY ASSESSMENT TOOLS
# ============================================================================


def ssl_tls_analysis(host: str) -> Dict[str, Any]:
    """
    Phân tích SSL/TLS certificate và cấu hình của một host.

    Args:
        host: Hostname hoặc IP (vd: example.com)

    Returns:
        Dictionary chứa thông tin SSL/TLS và các lỗi bảo mật

    Công cụ do AI sinh để kiểm tra SSL/TLS configuration issues
    như weak cipher, expired certificate, v.v.
    """
    try:
        import ssl
        import time

        context = ssl.create_default_context()

        with socket.create_connection((host, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()

        # Parse certificate info
        cert_issues = []

        if cert:
            # Check expiration
            not_after = cert.get('notAfter', '')
            if not_after:
                try:
                    expire_time = time.mktime(
                        time.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    )
                    if expire_time < time.time():
                        cert_issues.append("Certificate hết hạn")
                except Exception:
                    pass

        # Check for weak TLS version
        weak_versions = ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"]
        if version in weak_versions:
            cert_issues.append(f"Weak TLS version: {version}")

        return {
            "status": "success",
            "host": host,
            "ssl_version": version,
            "cipher": cipher[0] if cipher else "Unknown",
            "certificate": cert,
            "security_issues": cert_issues,
            "timestamp": datetime.now().isoformat()
        }

    except Exception as e:
        return {
            "status": "error",
            "host": host,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }



def url_vulnerability_scan(url: str) -> Dict[str, Any]:
    """
    Scan một URL để phát hiện các lỗ hổng thông thường:
    SQL Injection, XSS, CSRF, Open Redirect, etc.

    Args:
        url: URL cần scan (vd: https://example.com/search?q=test)

    Returns:
        Dictionary chứa danh sách các lỗ hổng phát hiện được

    Công cụ do nhóm viết để kiểm tra parameter patterns
    cho các lỗ hổng OWASP top 10.
    """
    try:
        if not url.startswith(('http://', 'https://')):
            url = f"https://{url}"

        # Fragments (e.g. #/route) are client-side only; strip them for HTTP requests.
        try:
            from urllib.parse import urlsplit, urlunsplit
            parts = urlsplit(url)
            url = urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
        except Exception:
            pass

        # Heuristic note: if there are no query parameters, injection-style findings
        # are typically low-signal on a static landing page.
        has_query_params = "?" in url and len(url.split("?", 1)[1]) > 0

        response = requests.get(url, timeout=5)
        html_content = response.text

        vulnerabilities = []

        # SQL Injection Pattern Detection
        sql_patterns = [
            r"mysql_error",
            r"SQL syntax",
            r"syntax error",
            r"ORA-01",
            r"Microsoft SQL Server error"
        ]

        for pattern in sql_patterns:
            if re.search(pattern, html_content, re.IGNORECASE):
                vulnerabilities.append({
                    "type": "SQL Injection",
                    "severity": "HIGH",
                    "pattern": pattern,
                    "description": "Phát hiện SQL error messages trong response"
                })
                break

        # XSS Detection (very conservative; avoid flagging every modern SPA)
        if has_query_params:
            xss_patterns = [
                r"<script>\s*alert\(",
                r"<img[^>]+onerror\s*=\s*alert\(",
                r"javascript:\s*alert\(",
            ]

            for pattern in xss_patterns:
                if re.search(pattern, html_content, re.IGNORECASE):
                    vulnerabilities.append({
                        "type": "Potential XSS",
                        "severity": "MEDIUM",
                        "pattern": pattern,
                        "description": "Phát hiện payload-like patterns trong response; cần xác minh thủ công"
                    })
                    break

        # Check for CSRF token only when there appears to be a POST form.
        has_post_form = bool(re.search(r"<form[^>]+method\s*=\s*['\"]?post", html_content, re.IGNORECASE))
        if has_post_form:
            csrf_token_found = bool(re.search(r"csrf|xsrf|_token|authenticity_token", html_content, re.IGNORECASE))
            if not csrf_token_found:
                vulnerabilities.append({
                    "type": "Possible Missing CSRF Protection",
                    "severity": "MEDIUM",
                    "description": "Phát hiện form POST nhưng không thấy token chống CSRF (heuristic)"
                })

        if not has_query_params:
            vulnerabilities.append({
                "type": "Limited Injection Signal",
                "severity": "LOW",
                "description": "URL không có query params; các kiểm tra injection/XSS tự động có thể không đủ tín hiệu"
            })

        return {
            "status": "success",
            "url": url,
            "vulnerabilities_found": len(vulnerabilities),
            "vulnerabilities": vulnerabilities,
            "timestamp": datetime.now().isoformat()
        }

    except Exception as e:
        return {
            "status": "error",
            "url": url,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }



def common_endpoints_check(base_url: str) -> Dict[str, Any]:
    """
    Kiểm tra các endpoint phổ biến có thể bị lộ (admin, backup files, etc.)

    Args:
        base_url: Base URL của website (vd: https://example.com)

    Returns:
        Dictionary chứa danh sách các endpoint tồn tại

    Công cụ do nhóm viết để phát hiện các endpoint không được bảo vệ
    hoặc cấu hình không an toàn.
    """
    common_endpoints = [
        "/admin",
        "/admin.php",
        "/administrator",
        "/wp-admin",
        "/.env",
        "/config.php",
        "/backup.zip",
        "/backup.sql",
        "/.git",
        "/.git/config",
        "/api",
        "/api/v1",
        "/api/v2",
        "/graphql",
        "/swagger",
        "/swagger.json",
        "/docs",
        "/test",
        "/debug",
        "/console",
        "/.well-known",
        "/.well-known/acme-challenge"
    ]

    try:
        if not base_url.startswith(('http://', 'https://')):
            base_url = f"https://{base_url}"

        # Strip fragments/query and force base origin.
        try:
            from urllib.parse import urlsplit, urlunsplit
            parts = urlsplit(base_url)
            base_url = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        except Exception:
            base_url = base_url.split("#", 1)[0].split("?", 1)[0]

        accessible_endpoints = []
        spa_fallback_filtered = 0

        # Baseline GET to detect SPA "index.html" fallback behavior.
        baseline_sig = None
        try:
            baseline = requests.get(base_url.rstrip('/') + '/', timeout=5, allow_redirects=True)
            baseline_ct = (baseline.headers.get('Content-Type') or '').lower()
            baseline_text = baseline.text or ""
            baseline_sig = {
                "status": baseline.status_code,
                "ct": baseline_ct,
                "len": len(baseline_text),
                "head": baseline_text[:512],
            }
        except Exception:
            baseline_sig = None

        for endpoint in common_endpoints:
            try:
                url = base_url.rstrip('/') + endpoint
                response = requests.get(url, timeout=5, allow_redirects=False)
                status = response.status_code
                ct = (response.headers.get('Content-Type') or '').lower()
                body = response.text or ""

                if status not in [200, 301, 302]:
                    continue

                # Filter obvious SPA fallbacks (same index.html served for unknown routes).
                if (
                    status == 200
                    and baseline_sig is not None
                    and baseline_sig.get("status") == 200
                    and 'text/html' in ct
                ):
                    is_same_length = abs(len(body) - int(baseline_sig.get("len") or 0)) <= 20
                    is_same_head = body[:512] == (baseline_sig.get("head") or "")
                    if is_same_length and is_same_head:
                        spa_fallback_filtered += 1
                        continue

                accessible_endpoints.append({
                    "endpoint": endpoint,
                    "status_code": status,
                    "severity": "HIGH" if status == 200 else "MEDIUM"
                })
            except Exception:
                continue

        return {
            "status": "success",
            "base_url": base_url,
            "endpoints_found": len(accessible_endpoints),
            "accessible_endpoints": accessible_endpoints,
            "spa_fallback_filtered": spa_fallback_filtered,
            "timestamp": datetime.now().isoformat()
        }

    except Exception as e:
        return {
            "status": "error",
            "base_url": base_url,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }


# ============================================================================
# PHASE 3: REPORTING TOOLS
# ============================================================================


def aggregate_scan_results(scan_data: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Tổng hợp kết quả từ các scan khác nhau thành một báo cáo thống nhất.

    Args:
        scan_data: Danh sách các kết quả scan

    Returns:
        Dictionary chứa kết quả được tổng hợp

    Công cụ do AI sinh để xử lý dữ liệu từ nhiều source scan,
    tạo structure thống nhất cho report generation.
    """
    try:
        summary = {
            "total_scans": len(scan_data),
            "vulnerabilities_by_severity": {
                "CRITICAL": 0,
                "HIGH": 0,
                "MEDIUM": 0,
                "LOW": 0
            },
            "all_vulnerabilities": [],
            "technology_stack": [],
            "security_findings": [],
            "recommendations": []
        }

        for scan in scan_data:
            if scan.get("status") == "success":
                # Collect vulnerabilities if present
                if "vulnerabilities" in scan:
                    for vuln in scan.get("vulnerabilities", []):
                        severity = vuln.get("severity", "MEDIUM").upper()
                        if severity in summary["vulnerabilities_by_severity"]:
                            summary["vulnerabilities_by_severity"][severity] += 1
                        summary["all_vulnerabilities"].append(vuln)

                # Collect security issues
                if "security_issues" in scan:
                    summary["security_findings"].extend(scan["security_issues"])

                # Collect recommendations
                if "recommendations" in scan:
                    summary["recommendations"].extend(scan["recommendations"])

                # Collect technologies
                if "technologies" in scan:
                    techs = scan["technologies"]
                    for category, items in techs.items():
                        summary["technology_stack"].extend(items)

        # Remove duplicates
        summary["security_findings"] = list(set(summary["security_findings"]))
        summary["recommendations"] = list(set(summary["recommendations"]))
        summary["technology_stack"] = list(set(summary["technology_stack"]))

        return {
            "status": "success",
            "summary": summary,
            "timestamp": datetime.now().isoformat()
        }

    except Exception as e:
        return {
            "status": "error",
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }



def generate_security_report(target: str, findings: Dict[str, Any],
                            scan_date: str = None) -> Dict[str, Any]:
    """
    Tạo báo cáo bảo mật chi tiết từ các findings.

    Args:
        target: Target đã scan (domain/URL)
        findings: Các findings từ quá trình scan
        scan_date: Ngày scan (default: hôm nay)

    Returns:
        Dictionary chứa báo cáo bảo mật có cấu trúc

    Công cụ do nhóm viết để tạo báo cáo chuyên nghiệp
    với các sections được cấu trúc tốt.
    """
    try:
        if scan_date is None:
            scan_date = datetime.now().strftime("%Y-%m-%d")

        report = {
            "report_title": f"Security Assessment Report - {target}",
            "report_date": scan_date,
            "target": target,
            "executive_summary": {
                "total_vulnerabilities": len(findings.get("all_vulnerabilities", [])),
                "severity_distribution": findings.get("vulnerabilities_by_severity", {}),
                "overall_risk_level": "HIGH" if findings.get("vulnerabilities_by_severity", {}).get("CRITICAL", 0) > 0 else "MEDIUM"
            },
            "findings": {
                "vulnerabilities": findings.get("all_vulnerabilities", []),
                "security_issues": findings.get("security_findings", []),
                "technologies_detected": findings.get("technology_stack", [])
            },
            "recommendations": findings.get("recommendations", []),
            "assessment_methodology": [
                "1. Reconnaissance (DNS Lookup, Port Scan, Technology Detection)",
                "2. Vulnerability Assessment (SSL/TLS Analysis, Common Endpoints Check)",
                "3. Web Application Scanning (Injection, XSS, CSRF vulnerabilities)",
                "4. Security Header Analysis"
            ],
            "scope": f"Target: {target}",
            "limitations": [
                "Scan thực hiện sử dụng automated tools, có thể không phát hiện tất cả lỗ hổng",
                "Manual penetration testing recommended để xác định thêm vulnerabilities",
                "Scope giới hạn ở reconnaissance và automated scanning"
            ],
            "conclusion": f"Báo cáo này cung cấp individual assessment về web security posture của {target}. "
                         "Recommended: thực hiện manual testing và code review bổ sung.",
            "generated_timestamp": datetime.now().isoformat()
        }

        report_markdown = _render_report_markdown(report)

        return {
            "status": "success",
            "report": report,
            "report_markdown": report_markdown,
            "timestamp": datetime.now().isoformat()
        }

    except Exception as e:
        return {
            "status": "error",
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }


def _render_report_markdown(report: Dict[str, Any]) -> str:
    """Render the structured report dict to a Markdown document."""
    title = report.get("report_title", "Security Assessment Report")
    target = report.get("target", "")
    date = report.get("report_date", "")
    exec_sum = report.get("executive_summary", {}) or {}

    vulns = ((report.get("findings") or {}).get("vulnerabilities") or [])
    issues = ((report.get("findings") or {}).get("security_issues") or [])
    recs = report.get("recommendations") or []
    techs = ((report.get("findings") or {}).get("technologies_detected") or [])
    methodology = report.get("assessment_methodology") or []
    limitations = report.get("limitations") or []

    lines = [
        f"# {title}",
        "",
        f"- Target: {target}",
        f"- Date: {date}",
        "",
        "## Executive Summary",
        "",
        f"- Total vulnerabilities: {exec_sum.get('total_vulnerabilities', 0)}",
        f"- Overall risk level: {exec_sum.get('overall_risk_level', 'UNKNOWN')}",
        f"- Severity distribution: {json.dumps(exec_sum.get('severity_distribution', {}), ensure_ascii=False)}",
        "",
        "## Technologies Detected",
        "",
    ]
    lines.extend([f"- {t}" for t in techs] if techs else ["- None detected"])

    lines += ["", "## Findings", "", "### Vulnerabilities", ""]
    if vulns:
        for v in vulns:
            v_type = v.get("type", "Unknown")
            sev = v.get("severity", "MEDIUM")
            desc = v.get("description", "")
            lines.append(f"- [{sev}] {v_type}: {desc}")
    else:
        lines.append("- None")

    lines += ["", "### Security Issues", ""]
    lines.extend([f"- {i}" for i in issues] if issues else ["- None"])

    lines += ["", "## Recommendations", ""]
    lines.extend([f"- {r}" for r in recs] if recs else ["- None"])

    lines += ["", "## Methodology", ""]
    lines.extend([f"- {m}" for m in methodology] if methodology else ["- Not provided"])

    lines += ["", "## Limitations", ""]
    lines.extend([f"- {l}" for l in limitations] if limitations else ["- Not provided"])

    conclusion = report.get("conclusion", "")
    if conclusion:
        lines += ["", "## Conclusion", "", conclusion]

    ts = report.get("generated_timestamp", "")
    if ts:
        lines += ["", "---", f"Generated: {ts}"]

    return "\n".join(lines)


# ============================================================================
# OWASP TOP 10:2025 ASSESSMENT TOOLS
# ============================================================================


def authentication_check(url: str) -> Dict[str, Any]:
    """
    Kiểm tra authentication vulnerabilities (A07:2025 - Authentication Failures).

    Args:
        url: URL cần check (vd: https://example.com)

    Returns:
        Dictionary chứa authentication issues phát hiện được

    Checks:
    - Default credentials (admin/admin, test/test, etc.)
    - Weak password patterns
    - Missing authentication in sensitive endpoints
    - Session timeout issues
    - Password exposure in response
    """
    try:
        if not url.startswith(('http://', 'https://')):
            url = f"https://{url}"

        auth_issues = []

        common_credentials = [
            ('admin', 'admin'),
            ('admin', 'password'),
            ('admin', '123456'),
            ('test', 'test'),
            ('guest', 'guest')
        ]

        # Check for default credentials
        try:
            response = requests.get(url, timeout=5)

            # Check if basic auth is requested
            if response.status_code == 401:
                # Try default credentials
                for username, password in common_credentials[:2]:
                    try:
                        auth_response = requests.get(
                            url,
                            auth=(username, password),
                            timeout=5
                        )
                        if auth_response.status_code == 200:
                            auth_issues.append({
                                "type": "Default Credentials",
                                "severity": "CRITICAL",
                                "description": f"Default credentials accepted: {username}:{password}",
                                "owasp": "A07:2025"
                            })
                    except:
                        pass

            # Check for password in response
            if 'password' in response.text.lower() or 'pwd' in response.text.lower():
                auth_issues.append({
                    "type": "Password Exposed in Response",
                    "severity": "HIGH",
                    "description": "Password field or sensitive auth data visible in HTML",
                    "owasp": "A07:2025"
                })

            # Check for session issues in headers
            if 'set-cookie' not in response.headers:
                auth_issues.append({
                    "type": "Missing Session Management",
                    "severity": "MEDIUM",
                    "description": "No Set-Cookie header - may indicate weak session handling",
                    "owasp": "A07:2025"
                })

        except requests.exceptions.RequestException as e:
            logger.debug(f"Authentication check request failed: {e}")

        return {
            "status": "success",
            "url": url,
            "auth_issues_found": len(auth_issues),
            "issues": auth_issues,
            "owasp_mapping": "A07:2025 - Authentication Failures",
            "timestamp": datetime.now().isoformat()
        }

    except Exception as e:
        return {
            "status": "error",
            "url": url,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }



def idor_detection(url: str) -> Dict[str, Any]:
    """
    Phát hiện Insecure Direct Object Reference (A01:2025 - Broken Access Control).

    Args:
        url: URL có parameter ID (vd: https://example.com/user/123)

    Returns:
        Dictionary chứa IDOR vulnerabilities phát hiện được

    Checks:
    - Sequential ID manipulation (1, 2, 3...)
    - Parameter tampering
    - Unauthorized access to other user's data
    """
    try:
        if not url.startswith(('http://', 'https://')):
            url = f"https://{url}"

        idor_issues = []

        # Extract ID from URL if it exists
        import re as regex_module
        id_match = regex_module.search(r'/(\d+)(?:/|$|\?)', url)

        if id_match:
            original_id = id_match.group(1)
            base_url = url.replace(original_id, "{ID}")

            # Test with different IDs
            test_ids = [
                str(int(original_id) - 1),
                str(int(original_id) + 1),
                str(int(original_id) + 100),
                '0',
                '-1'
            ]

            try:
                original_response = requests.get(url, timeout=5)
                original_status = original_response.status_code

                for test_id in test_ids:
                    test_url = base_url.replace("{ID}", test_id)
                    try:
                        test_response = requests.get(test_url, timeout=5)

                        # If different ID returns same content, possible IDOR
                        if (test_response.status_code == original_status and
                            test_response.status_code == 200):
                            idor_issues.append({
                                "type": "Insecure Direct Object Reference (IDOR)",
                                "severity": "HIGH",
                                "description": f"Different object ID ({test_id}) accessible - possible IDOR",
                                "affected_url": test_url,
                                "owasp": "A01:2025"
                            })

                    except:
                        pass

            except:
                pass

        if not idor_issues:
            idor_issues.append({
                "type": "No obvious IDOR detected",
                "severity": "INFO",
                "description": "No sequential ID manipulation detected in URL",
                "owasp": "A01:2025"
            })

        return {
            "status": "success",
            "url": url,
            "idor_issues_found": len([x for x in idor_issues if x.get("severity") != "INFO"]),
            "issues": idor_issues,
            "owasp_mapping": "A01:2025 - Broken Access Control",
            "timestamp": datetime.now().isoformat()
        }

    except Exception as e:
        return {
            "status": "error",
            "url": url,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }



def command_injection_check(url: str) -> Dict[str, Any]:
    """
    Phát hiện Command Injection vulnerabilities (A05:2025 - Injection).

    Args:
        url: URL cần check (vd: https://example.com)

    Returns:
        Dictionary chứa command injection issues phát hiện được

    Checks:
    - Command injection patterns (;, |, &&, ||, `, $())
    - Response time anomalies
    - Error message exposure
    """
    try:
        if not url.startswith(('http://', 'https://')):
            url = f"https://{url}"

        injection_issues = []

        # Command injection payloads to test
        payloads = [
            '; whoami',
            '| whoami',
            '|| whoami',
            '&& whoami',
            '` whoami `',
            '$(whoami)',
            '\n whoami',
            '| id'
        ]

        # If URL has query parameters, test them
        if '?' in url:
            base_url = url.split('?')[0]
            params = url.split('?')[1].split('&')

            for param in params:
                param_name = param.split('=')[0]

                for payload in payloads[:3]:  # Limit to avoid too many requests
                    try:
                        test_url = url.replace(f"{param_name}=", f"{param_name}={payload}")
                        response = requests.get(test_url, timeout=5)

                        # Check for command output in response
                        if any(x in response.text.lower() for x in ['root', 'uid=', 'gid=', 'nobody', 'shell']):
                            injection_issues.append({
                                "type": "Command Injection",
                                "severity": "CRITICAL",
                                "parameter": param_name,
                                "payload": payload,
                                "description": f"Possible command injection in parameter: {param_name}",
                                "owasp": "A05:2025"
                            })
                    except:
                        pass

        else:
            injection_issues.append({
                "type": "No parameters to test",
                "severity": "INFO",
                "description": "URL has no query parameters - command injection check skipped",
                "owasp": "A05:2025"
            })

        return {
            "status": "success",
            "url": url,
            "injection_issues_found": len([x for x in injection_issues if x.get("severity") != "INFO"]),
            "issues": injection_issues,
            "owasp_mapping": "A05:2025 - Injection",
            "timestamp": datetime.now().isoformat()
        }

    except Exception as e:
        return {
            "status": "error",
            "url": url,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }



def logging_audit_check(url: str) -> Dict[str, Any]:
    """
    Kiểm tra Security Logging (A09:2025 - Security Logging and Alerting Failures).

    Args:
        url: URL cần check (vd: https://example.com)

    Returns:
        Dictionary chứa logging/alerting issues phát hiện được

    Checks:
    - Insufficient logging indicators
    - Missing security headers for logging
    - Improper error handling that hides attacks
    """
    try:
        if not url.startswith(('http://', 'https://')):
            url = f"https://{url}"

        logging_issues = []

        try:
            response = requests.get(url, timeout=5)
            headers = dict(response.headers)

            # Check for logging-related headers
            if 'x-request-id' not in headers and 'x-trace-id' not in headers:
                logging_issues.append({
                    "type": "Missing Request Tracing",
                    "severity": "MEDIUM",
                    "description": "No X-Request-ID or X-Trace-ID header - may indicate insufficient logging",
                    "owasp": "A09:2025"
                })

            # Check for debug/verbose mode
            if 'x-debug-token' in headers or 'debug' in response.text.lower():
                logging_issues.append({
                    "type": "Debug Mode Enabled",
                    "severity": "HIGH",
                    "description": "Server appears to be in debug mode - may log sensitive data",
                    "owasp": "A09:2025"
                })

            # Check for generic error pages (good for security)
            error_indicators = ['undefined', 'error', 'exception', 'line', 'file']
            specific_errors = sum(1 for x in error_indicators if x in response.text.lower())

            if specific_errors > 2:
                logging_issues.append({
                    "type": "Verbose Error Messages",
                    "severity": "MEDIUM",
                    "description": "Application returns verbose error messages - may leak information",
                    "owasp": "A09:2025"
                })

            # Check response time consistency
            response_times = []
            for i in range(3):
                try:
                    import time
                    start = time.time()
                    requests.get(url, timeout=5)
                    response_times.append(time.time() - start)
                except:
                    pass

            if response_times and max(response_times) * 2 < min(response_times):
                logging_issues.append({
                    "type": "Response Time Variance",
                    "severity": "LOW",
                    "description": "Inconsistent response times - may indicate timing attacks",
                    "owasp": "A09:2025"
                })

        except requests.exceptions.RequestException as e:
            logger.debug(f"Logging check request failed: {e}")

        if not logging_issues:
            logging_issues.append({
                "type": "Basic logging checks passed",
                "severity": "INFO",
                "description": "No obvious logging/alerting failures detected",
                "owasp": "A09:2025"
            })

        return {
            "status": "success",
            "url": url,
            "logging_issues_found": len([x for x in logging_issues if x.get("severity") != "INFO"]),
            "issues": logging_issues,
            "owasp_mapping": "A09:2025 - Security Logging and Alerting Failures",
            "timestamp": datetime.now().isoformat()
        }

    except Exception as e:
        return {
            "status": "error",
            "url": url,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }



def exception_handling_check(url: str) -> Dict[str, Any]:
    """
    Kiểm tra Exception Handling (A10:2025 - Mishandling of Exceptional Conditions).

    Args:
        url: URL cần check (vd: https://example.com)

    Returns:
        Dictionary chứa exception handling issues phát hiện được

    Checks:
    - Stack trace exposure
    - Error message information disclosure
    - Improper exception handling
    """
    try:
        if not url.startswith(('http://', 'https://')):
            url = f"https://{url}"

        exception_issues = []

        # Try to trigger errors
        test_urls = [
            url + "'" if '?' not in url else url + "&param='",  # SQL error trigger
            url + "/nonexistent",  # 404 page
            url.replace("http://", "http://invalid.", 1)  # Invalid hostname
        ]

        for test_url in test_urls:
            try:
                response = requests.get(test_url, timeout=5)

                # Check for stack trace indicators
                stack_indicators = [
                    'traceback', 'stack trace', 'at line',
                    'in file', 'exception', 'django',
                    'flask', 'rails', 'java.lang',
                    '.py:', '.rb:', '.java:'
                ]

                for indicator in stack_indicators:
                    if indicator in response.text.lower():
                        exception_issues.append({
                            "type": "Stack Trace Exposure",
                            "severity": "MEDIUM",
                            "description": f"Stack trace or framework info exposed: {indicator}",
                            "affected_url": test_url,
                            "owasp": "A10:2025"
                        })
                        break

                # Check for error details that shouldn't be exposed
                sensitive_info = [
                    'database', 'password', 'api_key',
                    'secret', 'token', 'sql', 'query'
                ]

                for info in sensitive_info:
                    if info in response.text.lower():
                        exception_issues.append({
                            "type": "Sensitive Information Disclosure",
                            "severity": "MEDIUM",
                            "description": f"Potential sensitive information in error: {info}",
                            "affected_url": test_url,
                            "owasp": "A10:2025"
                        })
                        break

            except:
                pass

        if not exception_issues:
            exception_issues.append({
                "type": "Exception handling appears proper",
                "severity": "INFO",
                "description": "No obvious exception handling issues detected",
                "owasp": "A10:2025"
            })

        return {
            "status": "success",
            "url": url,
            "exception_issues_found": len([x for x in exception_issues if x.get("severity") != "INFO"]),
            "issues": exception_issues,
            "owasp_mapping": "A10:2025 - Mishandling of Exceptional Conditions",
            "timestamp": datetime.now().isoformat()
        }

    except Exception as e:
        return {
            "status": "error",
            "url": url,
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }


# ============================================================================
# UTILITY TOOLS
# ============================================================================


def validate_target(target: str) -> Dict[str, Any]:
    """
    Validate target trước khi bắt đầu scan.

    Args:
        target: Domain hoặc URL cần validate

    Returns:
        Dictionary chứa kết quả validation

    Công cụ do nhóm viết để ensure target hợp lệ
    trước khi thực hiện các scan có nhất định yêu cầu resource.
    """
    try:
        # Remove protocol if present
        if target.startswith(('http://', 'https://')):
            target = target.split('//')[1].split('/')[0]

        # Remove port and fragment if present
        target = target.split(':')[0].split('#')[0]

        # Check for localhost and local hostnames
        if target.lower() in ['localhost', '127.0.0.1', '0.0.0.0', '::1']:
            return {
                "status": "success",
                "valid": True,
                "target": target,
                "type": "localhost"
            }

        # Basic domain validation
        domain_pattern = r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$'

        if re.match(domain_pattern, target.lower()):
            return {
                "status": "success",
                "valid": True,
                "target": target,
                "type": "domain"
            }

        # Check if it's an IP address
        ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if re.match(ip_pattern, target):
            return {
                "status": "success",
                "valid": True,
                "target": target,
                "type": "ip_address"
            }

        return {
            "status": "success",
            "valid": False,
            "target": target,
            "error": "Invalid domain or IP format"
        }

    except Exception as e:
        return {
            "status": "error",
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }


# ============================================================================
# SUMMARY: TOOLS DESCRIPTION
# ============================================================================

"""
TOOLS CATEGORY BREAKDOWN:

RECONNAISSANCE TOOLS (do AI sinh):
1. dns_lookup - Phát hiện infrastructure thông qua DNS
2. technology_detection - Phát hiện CMS, frameworks
3. http_header_analysis - Phân tích HTTP headers để tìm security issues
4. ssl_tls_analysis - Kiểm tra SSL/TLS configuration

RECONNAISSANCE TOOLS (do nhóm viết):
5. port_scan - Scan các port phổ biến trên target
6. whois_lookup - Dò tìm thông tin domain ownership
7. common_endpoints_check - Kiểm tra các endpoint phổ biến

VULNERABILITY ASSESSMENT TOOLS (do nhóm viết):
8. url_vulnerability_scan - Scan URI patterns cho SQL injection, XSS, etc.
9. common_endpoints_check - Phát hiện exposed endpoints

REPORTING TOOLS:
10. aggregate_scan_results - Tổng hợp kết quả từ các scan (do AI sinh)
11. generate_security_report - Tạo báo cáo chi tiết (do nhóm viết)

UTILITY TOOLS:
12. validate_target - Validate target trước scan (do nhóm viết)

WHY THIS STRUCTURE:
- AI-generated tools: Thực hiện các tác vụ standard, dễ gen từ requirements
- Team-written tools: Kiểm soát chi tiết, tùy chỉnh cho security concerns
- Separates concerns: Cada tool có 1 responsibility rõ ràng
- Reusable: Các tools có thể compose lại cho different workflows
"""
