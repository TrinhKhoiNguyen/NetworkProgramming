# Multi-Agent LLM Web Security Assessment System

## Tổng Quan Đề Tài

Hệ thống **Autonomous Multi-Agent LLM** được thiết kế để thực hiện web security assessment tự động, bao gồm:

- **Phase 1**: Reconnaissance (Active & Passive)
- **Phase 2**: Vulnerability Assessment
- **Phase 3**: Report Generation

Sử dụng framework **Crew AI** để orchestrate các LLM agents.

## Cơ Sở Dữ Liệu Dự Án

```
BaiTapQuizz3/
├── tools.py              # 12 security tools cho agents
├── agents.py             # Agent definitions và tasks
├── main.py              # Entry point
├── requirements.txt     # Dependencies
├── DOCUMENTATION.md     # Chi tiết dự án (mục tiêu/phạm vi/giới hạn/đánh giá)
├── EVIDENCE.md          # Prompt/AI-output evidence mapping
├── README.md           # File này
└── results/            # Output directory
    ├── scans/         # Raw scan results
    └── reports/       # Generated reports
```

## Quick Start

### 1. Setup Environment

```bash
# Create virtual environment
python -m venv venv

# Activate (Windows)
venv\Scripts\activate

# Activate (Linux/Mac)
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Configure LLM

Chọn một LLM provider và set API key.

Hệ thống CrewAI trong project này hỗ trợ cấu hình theo biến môi trường `LLM_PROVIDER`:
- `deepseek` (mặc định)
- `openai`

Ví dụ:

```bash
# DeepSeek (default)
export LLM_PROVIDER='deepseek'
export DEEPSEEK_API_KEY='sk-...'

# OpenAI
export LLM_PROVIDER='openai'
export OPENAI_API_KEY='sk-...'
```

Ghi chú:
- Nếu bạn muốn dùng provider khác (Claude/Gemini), cần bổ sung tích hợp LLM tương ứng trong CrewAI hoặc dùng gateway OpenAI-compatible.

### 3. Run Assessment

```bash
# Quick start - full assessment
python main.py --target example.com

# Only reconnaissance
python main.py --target example.com --phases reconnaissance

# Custom phases
python main.py --target example.com --phases reconnaissance vulnerability

# Verbose output
python main.py --target example.com -v
```

## Tools Overview

### Reconnaissance Tools (7 tools)

| Tool | Purpose | Type |
|------|---------|------|
| `dns_lookup` | DNS enumeration | AI-generated |
| `port_scan` | Scan common ports | Team-written |
| `http_header_analysis` | Analyze security headers | AI-generated |
| `technology_detection` | Detect CMS & frameworks | AI-generated |
| `whois_lookup` | Domain registration info | Team-written |
| `common_endpoints_check` | Find exposed endpoints | Team-written |
| `validate_target` | Pre-scan validation | Team-written |

### Vulnerability Assessment Tools (3 tools)

| Tool | Purpose |
|------|---------|
| `ssl_tls_analysis` | SSL/TLS certificate analysis |
| `url_vulnerability_scan` | SQL Injection, XSS, CSRF detection |
| `common_endpoints_check` | Exposed admin/backup files |

### Reporting Tools (2 tools)

| Tool | Purpose |
|------|---------|
| `aggregate_scan_results` | Tổng hợp findings |
| `generate_security_report` | Professional report generation |

## Agents

### Phase 1: Reconnaissance
- **reconnaissance_agent**: Thực hiện toàn diện reconnaissance
- **passive_recon_agent**: OSINT-focused passive gathering

### Phase 2: Vulnerability Assessment
- **vulnerability_analyst**: Tổng quát vulnerability assessment
- **web_app_security_agent**: Web application focused scanning
- **exploit_validation_agent**: Safe exploitability validation

### Phase 3: Reporting
- **report_generator**: Tạo professional report

## Output

Kết quả được lưu tại:

```
results/
├── scans/
│   └── example.com_20260324_081000.json    # Raw results
└── reports/
    └── example.com_20260324_081000_report.txt  # Formatted report

Ngoài ra, mỗi lần chạy sẽ ghi artifacts để nộp bài tại:

results/
└── runs/
    └── example.com_20260324_081000/
        ├── run.json
        └── tasks.json
```

## Key Features

✓ **Multi-Agent Orchestration**: Crew AI coordinates multiple specialized agents
✓ **Flexible Tool System**: 12 configurable tools for different security tasks
✓ **Provider Scope (current)**: DeepSeek (default) và OpenAI (OpenAI-compatible)
✓ **Context Preservation**: Maintains security context across agent phases
✓ **Structured Output**: JSON and report formats for integration

## Limitations

- ⚠️ Pattern-based detection may have false positives
- ⚠️ Automated scanning cannot replace manual penetration testing
- ⚠️ Scope limited to reconnaissance and common vulnerabilities
- ⚠️ Requires authorization to test target

## Legal Notice

🚨 **Only run this tool on systems you own or have explicit permission to test.**

Unauthorized security testing is illegal. This tool is designed for:
- Authorized penetration testing engagements
- Security research and education
- Bug bounty programs
- CTF competitions

## Troubleshooting

### Port Scan Timeout
- Increase timeout in `port_scan()` function
- Reduce number of ports to scan
- Check network connectivity to target

### DNS Resolution Failed
- Verify target domain is valid
- Check internet connectivity
- Try IP address directly instead of domain

### LLM API Errors
- Verify API key is set correctly
- Check API service status
- Verify account has sufficient credits

## Documentation

See `DOCUMENTATION.md` for detailed information about:
- Tool design and philosophy
- AI prompts and evaluation
- Context preservation strategy
- Implementation recommendations
- Evaluation metrics

## Author

**Student Project**: HKII 2024-2025
**Framework**: Crew AI
**Date**: March 2026

---

For more details, see [DOCUMENTATION.md](DOCUMENTATION.md)
