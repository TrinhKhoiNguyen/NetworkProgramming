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
import ast
from datetime import datetime
from typing import Optional, List, Dict, Any
from urllib.parse import urlsplit, urlunsplit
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


def _looks_like_url(value: str) -> bool:
    return bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value or ""))


def _ensure_url(value: str, default_scheme: str = "https") -> str:
    text = (value or "").strip()
    if not text:
        return ""
    if _looks_like_url(text):
        return text
    return f"{default_scheme}://{text}"


def _extract_host_port(target: str, default_scheme: str = "https") -> Dict[str, Any]:
    """Extract host and port from URL/host input, preserving explicit ports."""
    raw = (target or "").strip()
    url = _ensure_url(raw, default_scheme=default_scheme)
    parts = urlsplit(url)

    host = parts.hostname or ""
    port = parts.port
    scheme = parts.scheme or default_scheme

    if not host:
        host_part = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if host_part.startswith("[") and "]" in host_part:
            host = host_part[1:host_part.index("]")]
            rest = host_part[host_part.index("]") + 1:]
            if rest.startswith(":") and rest[1:].isdigit():
                port = int(rest[1:])
        elif ":" in host_part and host_part.rsplit(":", 1)[1].isdigit():
            host, port_text = host_part.rsplit(":", 1)
            port = int(port_text)
        else:
            host = host_part

    normalized_netloc = host
    if port is not None:
        normalized_netloc = f"{host}:{port}"

    normalized_url = urlunsplit((scheme, normalized_netloc, parts.path, parts.query, ""))

    return {
        "raw": raw,
        "url": normalized_url,
        "host": host,
        "port": port,
        "scheme": scheme,
        "path": parts.path,
        "query": parts.query,
    }


def _normalize_domain_input(value: str) -> str:
    """Convert URL/host:port input to a DNS-ready host/domain."""
    return _extract_host_port(value).get("host", "")


def _coerce_to_dict(value: Any) -> Dict[str, Any]:
    """Best-effort conversion from JSON/Python-literal string to dictionary."""
    if isinstance(value, dict):
        return value
    if isinstance(value, list):
        return {"items": value}
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return {}
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
            if isinstance(parsed, list):
                return {"items": parsed}
            return {"value": parsed}
        except Exception:
            pass
        try:
            parsed = ast.literal_eval(text)
            if isinstance(parsed, dict):
                return parsed
            if isinstance(parsed, list):
                return {"items": parsed}
            return {"value": parsed}
        except Exception:
            return {"raw_text": text}
    return {"value": value}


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
        domain = _normalize_domain_input(domain)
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
        domain = _normalize_domain_input(domain)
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
        domain = _normalize_domain_input(domain)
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
            ]
        else:  # medium
            subdomains = [
                'www', 'mail', 'ftp', 'admin', 'api', 'test', 'dev', 'staging',
                'cdn', 'static', 'blog', 'shop', 'mobile', 'app', 'server',
                'vpn', 'backup', 'database', 'jenkins', 'docker', 'monitoring',
                'support', 'help', 'docs', 'wiki', 'status', 'download'
            ]

        # Keep original order while removing duplicates.
        subdomains = list(dict.fromkeys(subdomains))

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


def crtsh_subdomain(domain: str, limit: int = 200) -> Dict[str, Any]:
    """Enumerate subdomains from certificate transparency logs via crt.sh."""
    try:
        domain = _normalize_domain_input(domain)
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        response = requests.get(url, timeout=12)
        if response.status_code != 200:
            return {
                "status": "error",
                "domain": domain,
                "error": f"crt.sh returned HTTP {response.status_code}",
                "timestamp": datetime.now().isoformat(),
            }

        try:
            records = response.json()
        except Exception:
            # crt.sh can return newline-separated JSON objects on some responses.
            text = response.text.strip()
            if text.startswith("["):
                records = json.loads(text)
            else:
                normalized = "[" + text.replace("}\n{", "},{") + "]"
                records = json.loads(normalized)

        subdomains = set()
        for item in records or []:
            name_value = str((item or {}).get("name_value", "")).strip()
            if not name_value:
                continue
            for candidate in name_value.split("\n"):
                c = candidate.strip().lower()
                if not c:
                    continue
                if c.startswith("*."):
                    c = c[2:]
                if c.endswith(f".{domain.lower()}") or c == domain.lower():
                    subdomains.add(c)

        ordered = sorted(subdomains)
        if limit > 0:
            ordered = ordered[:limit]

        return {
            "status": "success",
            "domain": domain,
            "source": "crt.sh",
            "total_subdomains_found": len(ordered),
            "subdomains": ordered,
            "timestamp": datetime.now().isoformat(),
        }
    except Exception as e:
        return {
            "status": "error",
            "domain": domain,
            "error": str(e),
            "timestamp": datetime.now().isoformat(),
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
        domain = _normalize_domain_input(domain)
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
        url = _extract_host_port(url).get("url") or url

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
            head_response = requests.head(url, timeout=5, allow_redirects=True)
            get_response = requests.get(url, timeout=5, allow_redirects=True)
            headers = {k.lower(): str(v).lower() for k, v in head_response.headers.items()}
            page_text = (get_response.text or "").lower()

            # Check headers against WAF signatures
            for waf_name, signatures in waf_signatures.items():
                for sig in signatures:
                    if sig in " ".join(headers.keys()) or any(sig in v for v in headers.values()):
                        detected_waf.append({
                            "waf": waf_name,
                            "confidence": "HIGH",
                            "detected_by": "header_signature"
                        })
                        break

            # Check for common WAF response codes
            if head_response.status_code == 403 or get_response.status_code == 403:
                detected_waf.append({
                    "waf": "Generic WAF",
                    "confidence": "MEDIUM",
                    "detected_by": "403_status_code",
                    "note": "403 Forbidden - possible WAF block"
                })

            # Check for WAF-specific error pages
            if "blocked" in page_text or "forbidden" in page_text:
                if "cloudflare" in page_text:
                    detected_waf.append({
                        "waf": "CloudFlare",
                        "confidence": "HIGH",
                        "detected_by": "page_content"
                    })
                elif any(x in page_text for x in ["modsecurity", "akamai", "sucuri", "imperva", "aws waf"]):
                    detected_waf.append({
                        "waf": "Generic WAF",
                        "confidence": "MEDIUM",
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
        domain = _normalize_domain_input(domain)
        repositories = []

        # Extract domain name variations
        domain_parts = domain.split(".")[0].lower() if "." in domain else domain.lower()
        search_terms = [
            domain,
            domain_parts,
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
        target_info = _extract_host_port(host)
        host = target_info.get("host") or host
        target_port = target_info.get("port")

        port_list = [int(p.strip()) for p in ports.split(',')]
        if target_port and target_port not in port_list:
            port_list.insert(0, int(target_port))

        results = {
            "host": host,
            "input_target": target_info.get("raw"),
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
        url = _extract_host_port(url).get("url") or url

        response = requests.get(url, timeout=5)
        html_content = response.text or ""
        html_lower = html_content.lower()
        headers = dict(response.headers)

        detected_technologies = {
            "cms": [],
            "frameworks": [],
            "javascript": [],
            "servers": [],
            "languages": [],
            "other": []
        }

        # CMS Detection (use stricter patterns to avoid false positives)
        cms_checks = {
            "WordPress": lambda html: any(sig in html for sig in ["wp-content", "wp-includes", "wp-json"]),
            "Drupal": lambda html: any(sig in html for sig in ["drupal", "sites/default"]),
            "Joomla": lambda html: any(sig in html for sig in ["joomla", "index.php?option=com_"]),
            "Magento": lambda html: bool(
                re.search(r"\bmagento\b|/skin/frontend/|/media/catalog/|mage/cookies\.js", html)
            ),
            "Shopify": lambda html: any(sig in html for sig in ["shopify", "cdn.shopify.com"]),
        }

        for cms, check_fn in cms_checks.items():
            if check_fn(html_lower):
                detected_technologies["cms"].append(cms)

        # Framework Detection
        framework_signatures = {
            "Laravel": ["laravel", "artisan"],
            "Django": ["django", "/static/admin"],
            "React": ["react", "reactdom"],
            "Vue.js": ["vue", "v-if"],
            "Angular": ["angular", "ng-app"],
            "Express": ["express"],
            "Next.js": ["_next", "next/static", "__next"],
            "Nuxt": ["_nuxt", "nuxt"],
            "SvelteKit": ["sveltekit", "_app/immutable", "__sveltekit"],
        }

        for framework, signatures in framework_signatures.items():
            if any(sig in html_lower for sig in signatures):
                detected_technologies["frameworks"].append(framework)

        # script src/meta heuristics
        script_src_matches = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html_content, flags=re.IGNORECASE)
        script_blob = " ".join(script_src_matches).lower()
        if any(x in script_blob for x in ["_next/", "next."]):
            detected_technologies["frameworks"].append("Next.js")
        if "_nuxt/" in script_blob:
            detected_technologies["frameworks"].append("Nuxt")
        if any(x in script_blob for x in ["svelte", "_app/immutable"]):
            detected_technologies["frameworks"].append("SvelteKit")

        generators = re.findall(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', html_content, flags=re.IGNORECASE)
        for generator in generators:
            detected_technologies["other"].append(f"Generator: {generator}")

        # Server Detection from headers
        if 'Server' in headers:
            detected_technologies["servers"].append(headers['Server'])

        # Check for X-Powered-By
        if 'X-Powered-By' in headers:
            detected_technologies["other"].append(f"X-Powered-By: {headers['X-Powered-By']}")

        # Additional header clues
        for hk, hv in headers.items():
            lk = hk.lower()
            lv = str(hv).lower()
            if lk.startswith("x-") and ("next" in lv or "nuxt" in lv or "svelte" in lv):
                detected_technologies["other"].append(f"{hk}: {hv}")

        # Deduplicate findings
        for key in detected_technologies:
            detected_technologies[key] = list(dict.fromkeys(detected_technologies[key]))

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
        domain = _normalize_domain_input(domain)

        # Prefer python-whois first (portable on Windows if installed)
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
                logger.debug(f"python-whois lookup failed: {e}")

        # Fallback to system whois command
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

        target_info = _extract_host_port(host)
        host = target_info.get("host") or host
        scheme = target_info.get("scheme") or "https"
        port = target_info.get("port")
        if port is None:
            port = 443 if scheme == "https" else 80

        context = ssl.create_default_context()

        with socket.create_connection((host, int(port)), timeout=5) as sock:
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
            "port": int(port),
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
        url = _extract_host_port(url).get("url") or url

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

            # Check for actual password-like leakage instead of generic label text.
            body = response.text or ""
            leaked_patterns = [
                r'"password"\s*:\s*"[^"\n]{3,}"',
                r'\bpassword\s*[=:]\s*[^\s<]{3,}',
                r'<input[^>]+type=["\']password["\'][^>]+value=["\'][^"\']{1,}["\']',
            ]
            if any(re.search(p, body, flags=re.IGNORECASE) for p in leaked_patterns):
                auth_issues.append({
                    "type": "Password Exposed in Response",
                    "severity": "HIGH",
                    "description": "Sensitive password-like value appears exposed in response content",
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
        url = _extract_host_port(url).get("url") or url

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

        # If URL has query parameters, test them.
        if '?' in url and url.split('?', 1)[1].strip():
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
            # Fallback heuristics for endpoints without query strings.
            post_keys = ["cmd", "exec", "query"]
            for payload in payloads[:2]:
                for key in post_keys:
                    try:
                        response = requests.post(url, data={key: payload}, timeout=5)
                        if any(x in response.text.lower() for x in ['uid=', 'gid=', 'root:x:', 'bin/bash', 'nobody']):
                            injection_issues.append({
                                "type": "Command Injection",
                                "severity": "CRITICAL",
                                "parameter": key,
                                "payload": payload,
                                "description": f"Possible command injection via POST parameter: {key}",
                                "owasp": "A05:2025"
                            })
                    except Exception:
                        pass

            try:
                path_test = url.rstrip("/") + "/%3Bwhoami"
                response = requests.get(path_test, timeout=5)
                if any(x in response.text.lower() for x in ['uid=', 'gid=', 'root:x:', 'bin/bash', 'nobody']):
                    injection_issues.append({
                        "type": "Command Injection",
                        "severity": "HIGH",
                        "parameter": "path",
                        "payload": ";whoami",
                        "description": "Possible command injection signal through path manipulation",
                        "owasp": "A05:2025"
                    })
            except Exception:
                pass

            if not injection_issues:
                injection_issues.append({
                    "type": "Limited command injection surface",
                    "severity": "INFO",
                    "description": "No query parameters; performed lightweight POST/path heuristics only",
                    "owasp": "A05:2025"
                })

        if not injection_issues:
            injection_issues.append({
                "type": "No command injection signal detected",
                "severity": "INFO",
                "description": "No command output indicators were observed",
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
        url = _extract_host_port(url).get("url") or url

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

            if response_times and min(response_times) > 0 and (max(response_times) / min(response_times)) >= 2:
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
        url = _extract_host_port(url).get("url") or url

        exception_issues = []

        # Try to trigger errors
        test_urls = [
            url + "'" if '?' not in url else url + "&param='",  # SQL error trigger
            url.rstrip("/") + "/nonexistent",  # 404 page
            url.rstrip("/") + "/%25%25invalid%25%25"  # malformed path, valid hostname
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


def security_misconfiguration_tool(url: str) -> Dict[str, Any]:
    """Detect common security misconfiguration patterns from multiple checks."""
    try:
        url = _extract_host_port(url).get("url") or url
        response = requests.get(url, timeout=6, allow_redirects=True)
        headers = {k.lower(): str(v) for k, v in response.headers.items()}
        body = (response.text or "").lower()

        issues: List[Dict[str, Any]] = []

        required_security_headers = {
            "x-content-type-options": "MIME sniffing protection missing",
            "x-frame-options": "Clickjacking protection missing",
            "strict-transport-security": "HSTS not configured",
            "content-security-policy": "CSP not configured",
        }

        for header_name, meaning in required_security_headers.items():
            if header_name not in headers:
                issues.append({
                    "type": "Header Misconfiguration",
                    "severity": "MEDIUM",
                    "description": f"Missing {header_name}: {meaning}",
                    "owasp": "A05:2025",
                })

        server_banner = headers.get("server", "")
        if server_banner and re.search(r"\d", server_banner):
            issues.append({
                "type": "Version Disclosure",
                "severity": "MEDIUM",
                "description": f"Server banner exposes version details: {server_banner}",
                "owasp": "A05:2025",
            })

        if "index of /" in body or "directory listing" in body:
            issues.append({
                "type": "Directory Listing Enabled",
                "severity": "HIGH",
                "description": "Directory listing indicators found in response content",
                "owasp": "A05:2025",
            })

        allow_methods = headers.get("allow", "")
        risky_methods = [m for m in ["PUT", "DELETE", "TRACE"] if m in allow_methods.upper()]
        if risky_methods:
            issues.append({
                "type": "Risky HTTP Methods",
                "severity": "HIGH",
                "description": f"Potentially dangerous HTTP methods enabled: {', '.join(risky_methods)}",
                "owasp": "A05:2025",
            })

        return {
            "status": "success",
            "url": url,
            "issues_found": len(issues),
            "issues": issues,
            "evidence": {
                "status_code": response.status_code,
                "headers": response.headers,
            },
            "owasp_mapping": "A05:2025 - Security Misconfiguration",
            "timestamp": datetime.now().isoformat(),
        }
    except Exception as e:
        return {
            "status": "error",
            "url": url,
            "error": str(e),
            "timestamp": datetime.now().isoformat(),
        }


def parameter_discovery_tool(url: str) -> Dict[str, Any]:
    """Discover candidate parameters from URL query, forms, and common API conventions."""
    try:
        if not url.startswith(("http://", "https://")):
            url = f"https://{url}"

        from urllib.parse import urlparse, parse_qs

        parsed = urlparse(url)
        discovered = set(parse_qs(parsed.query).keys())

        response = requests.get(url, timeout=8)
        html = response.text or ""

        for name in re.findall(r'name=["\']([^"\']+)["\']', html, flags=re.IGNORECASE):
            if name:
                discovered.add(name)

        common_params = {"id", "user", "account", "token", "redirect", "next", "q", "search", "file", "path"}
        candidates = sorted(discovered)
        sensitive = [p for p in candidates if p.lower() in common_params]

        return {
            "status": "success",
            "url": url,
            "parameters_discovered": candidates,
            "sensitive_candidates": sensitive,
            "total_parameters": len(candidates),
            "timestamp": datetime.now().isoformat(),
        }
    except Exception as e:
        return {
            "status": "error",
            "url": url,
            "error": str(e),
            "timestamp": datetime.now().isoformat(),
        }


def fuzzing_tool(url: str, profile: str = "common") -> Dict[str, Any]:
    """Perform lightweight endpoint fuzzing using a safe, curated wordlist."""
    try:
        if not url.startswith(("http://", "https://")):
            url = f"https://{url}"

        from urllib.parse import urlparse
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"

        words_common = [
            "admin", "administrator", "login", "dashboard", "api", "docs", "swagger",
            "debug", "backup", "config", ".env", "health", "metrics"
        ]
        words_extended = words_common + ["internal", "console", "actuator", "staging", "test", "db"]
        words = words_extended if profile == "extended" else words_common

        findings = []
        for word in words:
            candidate = f"{base}/{word}"
            try:
                r = requests.get(candidate, timeout=4, allow_redirects=False)
                if r.status_code in {200, 401, 403, 500}:
                    severity = "HIGH" if r.status_code in {200, 500} else "MEDIUM"
                    findings.append({
                        "endpoint": candidate,
                        "status_code": r.status_code,
                        "severity": severity,
                        "description": f"Interesting response during fuzzing: HTTP {r.status_code}",
                    })
            except Exception:
                continue

        return {
            "status": "success",
            "url": url,
            "profile": profile,
            "findings_count": len(findings),
            "findings": findings,
            "timestamp": datetime.now().isoformat(),
        }
    except Exception as e:
        return {
            "status": "error",
            "url": url,
            "error": str(e),
            "timestamp": datetime.now().isoformat(),
        }


def payload_testing_tool(url: str) -> Dict[str, Any]:
    """Run non-destructive payload validation checks for reflection and error-based signals."""
    try:
        url = _extract_host_port(url).get("url") or url

        payloads = [
            "<script>alert(1)</script>",
            "' OR '1'='1",
            "../../etc/passwd",
        ]

        findings = []
        from urllib.parse import urlencode, urlparse, parse_qs, urlunparse
        parsed = urlparse(url)
        current = parse_qs(parsed.query)

        test_params = list(current.keys())
        if not test_params:
            try:
                base_response = requests.get(url, timeout=6)
                html = base_response.text or ""
                form_params = re.findall(r'name=["\']([^"\']+)["\']', html, flags=re.IGNORECASE)
                test_params = list(dict.fromkeys(form_params))
            except Exception:
                test_params = []

        if not test_params:
            return {
                "status": "success",
                "url": url,
                "findings_count": 0,
                "findings": [],
                "note": "No query/form parameters discovered; payload testing skipped to avoid noisy false positives",
                "timestamp": datetime.now().isoformat(),
            }

        for param in test_params[:3]:
            for payload in payloads:
                params = {k: (v[0] if isinstance(v, list) and v else v) for k, v in current.items()}
                params[param] = payload
                query = urlencode(params, doseq=False)
                test_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, query, parsed.fragment))
                try:
                    r = requests.get(test_url, timeout=6)
                    body = r.text or ""
                    lowered = body.lower()

                    reflected = payload.lower() in lowered
                    sql_error = any(x in lowered for x in ["sql syntax", "sqlite", "mysql", "postgres", "odbc", "unterminated"])

                    if reflected or sql_error:
                        findings.append({
                            "parameter": param,
                            "payload": payload,
                            "status_code": r.status_code,
                            "severity": "HIGH" if sql_error else "MEDIUM",
                            "description": "Potential vulnerability signal detected during payload validation",
                            "signals": {
                                "reflected": reflected,
                                "sql_error_pattern": sql_error,
                            },
                        })
                except Exception:
                    continue

        return {
            "status": "success",
            "url": url,
            "findings_count": len(findings),
            "findings": findings,
            "timestamp": datetime.now().isoformat(),
        }
    except Exception as e:
        return {
            "status": "error",
            "url": url,
            "error": str(e),
            "timestamp": datetime.now().isoformat(),
        }


def cvss_scoring_tool(findings_input: Any) -> Dict[str, Any]:
    """Compute an estimated CVSS-style score summary from vulnerability findings."""
    try:
        data = _coerce_to_dict(findings_input)

        items: List[Dict[str, Any]] = []
        for key in ["vulnerabilities", "issues", "security_issues", "findings", "all_vulnerabilities"]:
            value = data.get(key)
            if isinstance(value, list):
                items.extend([x for x in value if isinstance(x, dict)])

        if not items and isinstance(data.get("items"), list):
            items.extend([x for x in data.get("items") if isinstance(x, dict)])

        severity_to_score = {
            "CRITICAL": 9.5,
            "HIGH": 8.0,
            "MEDIUM": 5.0,
            "LOW": 2.0,
            "INFO": 0.0,
        }

        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        numeric_scores: List[float] = []

        for item in items:
            sev = str(item.get("severity", "MEDIUM")).upper()
            if sev not in counts:
                sev = "MEDIUM"
            counts[sev] += 1
            numeric_scores.append(float(item.get("cvss", severity_to_score[sev]) or severity_to_score[sev]))

        avg_score = round(sum(numeric_scores) / len(numeric_scores), 2) if numeric_scores else 0.0
        max_score = max(numeric_scores) if numeric_scores else 0.0

        return {
            "status": "success",
            "items_analyzed": len(items),
            "severity_counts": counts,
            "estimated_cvss": {
                "average": avg_score,
                "maximum": max_score,
            },
            "timestamp": datetime.now().isoformat(),
        }
    except Exception as e:
        return {
            "status": "error",
            "error": str(e),
            "timestamp": datetime.now().isoformat(),
        }


def owasp_mapping_tool(findings_input: Any) -> Dict[str, Any]:
    """Map findings to OWASP Top 10 categories using explicit fields and keyword heuristics."""
    try:
        data = _coerce_to_dict(findings_input)
        items: List[Dict[str, Any]] = []
        for key in ["vulnerabilities", "issues", "security_issues", "findings", "all_vulnerabilities"]:
            value = data.get(key)
            if isinstance(value, list):
                items.extend([x for x in value if isinstance(x, dict)])

        mappings: Dict[str, int] = {}
        details: List[Dict[str, Any]] = []

        keyword_map = {
            "A01:2025 - Broken Access Control": ["idor", "access control", "authorization", "cors"],
            "A02:2025 - Cryptographic Failures": ["ssl", "tls", "certificate", "crypto", "hsts"],
            "A03:2025 - Injection": ["injection", "sql", "xss", "command"],
            "A04:2025 - Insecure Design": ["design flaw", "threat model", "business logic", "insecure workflow"],
            "A05:2025 - Security Misconfiguration": ["header", "misconfig", "waf", "debug", "exposed"],
            "A06:2025 - Vulnerable and Outdated Components": ["outdated", "vulnerable component", "dependency", "cve", "version disclosure"],
            "A07:2025 - Authentication Failures": ["auth", "session", "password", "login"],
            "A08:2025 - Software and Data Integrity Failures": ["integrity", "supply chain", "signature", "ci/cd", "deserialization"],
            "A09:2025 - Security Logging and Alerting Failures": ["logging", "audit", "trace"],
            "A10:2025 - Mishandling of Exceptional Conditions": ["exception", "stack trace", "error handling"],
        }

        for item in items:
            raw_mapping = item.get("owasp") or item.get("owasp_mapping")
            desc = str(item.get("description", "")).lower()
            item_type = str(item.get("type", "")).lower()

            mapped = None
            if raw_mapping:
                mapped = str(raw_mapping)
            else:
                for category, keywords in keyword_map.items():
                    if any(k in desc or k in item_type for k in keywords):
                        mapped = category
                        break

            if mapped:
                mappings[mapped] = mappings.get(mapped, 0) + 1
                details.append({
                    "type": item.get("type", "Issue"),
                    "severity": item.get("severity", "MEDIUM"),
                    "mapped_to": mapped,
                })

        return {
            "status": "success",
            "category_counts": mappings,
            "details": details,
            "timestamp": datetime.now().isoformat(),
        }
    except Exception as e:
        return {
            "status": "error",
            "error": str(e),
            "timestamp": datetime.now().isoformat(),
        }


def false_positive_filter_tool(findings_input: Any) -> Dict[str, Any]:
    """Filter duplicated and low-confidence informational findings."""
    try:
        data = _coerce_to_dict(findings_input)
        items: List[Dict[str, Any]] = []
        for key in ["vulnerabilities", "issues", "security_issues", "findings", "all_vulnerabilities"]:
            value = data.get(key)
            if isinstance(value, list):
                items.extend([x for x in value if isinstance(x, dict)])

        dedup = []
        seen = set()
        removed = 0

        for item in items:
            fingerprint = (
                str(item.get("type", "")).strip().lower(),
                str(item.get("description", "")).strip().lower(),
                str(item.get("parameter", "")).strip().lower(),
                str(item.get("affected_url", "")).strip().lower(),
            )
            # Keep INFO findings unless they are exact duplicates.
            if fingerprint in seen:
                removed += 1
                continue
            seen.add(fingerprint)
            dedup.append(item)

        return {
            "status": "success",
            "original_count": len(items),
            "filtered_count": len(dedup),
            "removed_count": removed,
            "filtered_findings": dedup,
            "timestamp": datetime.now().isoformat(),
        }
    except Exception as e:
        return {
            "status": "error",
            "error": str(e),
            "timestamp": datetime.now().isoformat(),
        }


def risk_prioritization_tool(findings_input: Any) -> Dict[str, Any]:
    """Prioritize findings by severity and provide a ranked remediation queue."""
    try:
        data = _coerce_to_dict(findings_input)
        items: List[Dict[str, Any]] = []
        for key in ["vulnerabilities", "issues", "security_issues", "findings", "all_vulnerabilities"]:
            value = data.get(key)
            if isinstance(value, list):
                items.extend([x for x in value if isinstance(x, dict)])

        sev_weight = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
        prioritized = []
        for item in items:
            sev = str(item.get("severity", "MEDIUM")).upper()
            prioritized.append({
                "title": item.get("type", "Security Finding"),
                "severity": sev,
                "description": item.get("description", ""),
                "owasp": item.get("owasp") or item.get("owasp_mapping"),
                "priority_score": sev_weight.get(sev, 2),
            })

        prioritized.sort(key=lambda x: x["priority_score"], reverse=True)
        for idx, item in enumerate(prioritized, start=1):
            item["priority_rank"] = idx

        return {
            "status": "success",
            "prioritized_findings": prioritized,
            "timestamp": datetime.now().isoformat(),
        }
    except Exception as e:
        return {
            "status": "error",
            "error": str(e),
            "timestamp": datetime.now().isoformat(),
        }


def attack_chain_builder_tool(findings_input: Any) -> Dict[str, Any]:
    """Build plausible attack chains from discovered weaknesses."""
    try:
        data = _coerce_to_dict(findings_input)
        items: List[Dict[str, Any]] = []
        for key in ["vulnerabilities", "issues", "security_issues", "findings", "all_vulnerabilities"]:
            value = data.get(key)
            if isinstance(value, list):
                items.extend([x for x in value if isinstance(x, dict)])

        text = "\n".join(
            f"{item.get('type', '')} {item.get('description', '')}".lower()
            for item in items
        )

        chains = []
        if "cors" in text and ("idor" in text or "access control" in text):
            chains.append([
                "Abuse overly permissive CORS",
                "Read or trigger unauthorized cross-origin requests",
                "Escalate to data access via weak access control/IDOR",
            ])
        if "header" in text and ("xss" in text or "injection" in text):
            chains.append([
                "Exploit missing security headers",
                "Deliver crafted script/injection payload",
                "Capture session or sensitive data",
            ])
        if "ssl" in text or "tls" in text:
            chains.append([
                "Exploit weak TLS posture",
                "Intercept or downgrade transport",
                "Leverage exposed credentials/session artifacts",
            ])

        if not chains:
            chains.append([
                "Reconnaissance",
                "Exploit highest-priority exposed endpoint",
                "Attempt privilege escalation through weak controls",
            ])

        return {
            "status": "success",
            "attack_chains": chains,
            "timestamp": datetime.now().isoformat(),
        }
    except Exception as e:
        return {
            "status": "error",
            "error": str(e),
            "timestamp": datetime.now().isoformat(),
        }


def report_formatting_tool(input_data: Any) -> Dict[str, Any]:
    """Format final assessment output into a concise markdown report."""
    try:
        data = _coerce_to_dict(input_data)
        target = str(data.get("target") or "unknown-target")
        findings = _coerce_to_dict(data.get("findings") or {})
        prioritized = _coerce_to_dict(data.get("prioritized") or {}).get("prioritized_findings", [])
        attack_chain = _coerce_to_dict(data.get("attack_chain") or {}).get("attack_chains", [])

        cvss = cvss_scoring_tool(findings)
        sev_counts = (cvss.get("severity_counts") or {})

        md_lines = [
            "# Security Assessment Summary",
            "",
            f"- Target: {target}",
            f"- Generated: {datetime.now().isoformat()}",
            "",
            "## Severity Overview",
            "",
            f"- Critical: {sev_counts.get('CRITICAL', 0)}",
            f"- High: {sev_counts.get('HIGH', 0)}",
            f"- Medium: {sev_counts.get('MEDIUM', 0)}",
            f"- Low: {sev_counts.get('LOW', 0)}",
            "",
            "## Top Priorities",
            "",
        ]

        if prioritized:
            for item in prioritized[:10]:
                md_lines.append(
                    f"- [{item.get('severity', 'MEDIUM')}] {item.get('title', 'Finding')}: {item.get('description', '')}"
                )
        else:
            md_lines.append("- No prioritized findings available")

        md_lines += ["", "## Potential Attack Chains", ""]
        for idx, chain in enumerate(attack_chain[:5], start=1):
            md_lines.append(f"{idx}. " + " -> ".join(chain))

        if not attack_chain:
            md_lines.append("- No attack chain inferred")

        return {
            "status": "success",
            "target": target,
            "report_markdown": "\n".join(md_lines),
            "timestamp": datetime.now().isoformat(),
        }
    except Exception as e:
        return {
            "status": "error",
            "error": str(e),
            "timestamp": datetime.now().isoformat(),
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
        parsed = _extract_host_port(target)
        host = parsed.get("host")
        port = parsed.get("port")
        scheme = parsed.get("scheme") or "http"
        clean_target = f"{scheme}://{host}" if port is None else f"{scheme}://{host}:{port}"
        normalized_target = host if port is None else f"{host}:{port}"

        if not host:
            return {
                "status": "success",
                "valid": False,
                "target": target,
                "error": "Could not parse target host"
            }

        # Check for localhost and local hostnames
        if host.lower() in ['localhost', '127.0.0.1', '0.0.0.0', '::1']:
            return {
                "status": "success",
                "valid": True,
                "target": clean_target,
                "hostname": host,
                "host": host,
                "port": port,
                "scheme": scheme,
                "target_host_port": normalized_target,
                "type": "localhost"
            }

        # Basic domain validation
        domain_pattern = r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$'

        if re.match(domain_pattern, host.lower()):
            return {
                "status": "success",
                "valid": True,
                "target": clean_target,
                "hostname": host,
                "host": host,
                "port": port,
                "scheme": scheme,
                "target_host_port": normalized_target,
                "type": "domain"
            }

        # Check if it's an IP address
        ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if re.match(ip_pattern, host):
            return {
                "status": "success",
                "valid": True,
                "target": clean_target,
                "hostname": host,
                "host": host,
                "port": port,
                "scheme": scheme,
                "target_host_port": normalized_target,
                "type": "ip_address"
            }

        return {
            "status": "success",
            "valid": False,
            "target": clean_target,
            "hostname": host,
            "host": host,
            "port": port,
            "scheme": scheme,
            "target_host_port": normalized_target,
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
