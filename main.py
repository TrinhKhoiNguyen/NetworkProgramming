import argparse
import json
import logging
import os
from datetime import datetime
from pathlib import Path
import sys

# Disable OpenTelemetry-based telemetry by default to avoid slowdowns/timeouts
# in environments without outbound network access.
# To re-enable: set `HKII_ENABLE_CREWAI_TELEMETRY=1` in your environment.
if os.getenv("HKII_ENABLE_CREWAI_TELEMETRY") != "1":
    os.environ.setdefault("OTEL_SDK_DISABLED", "true")

from agents import (
    create_security_assessment_crew,
    active_recon_agent, passive_recon_agent, 
    vulnerability_scanner_agent, vulnerability_analyzer_agent,
    report_generator
)
from tools import validate_target
from report_generator_advanced import SecurityAssessmentCollector, DetailedReportGenerator

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Keep CrewAI telemetry errors from polluting console output.
logging.getLogger("crewai.telemetry").setLevel(logging.CRITICAL)
logging.getLogger("crewai.telemetry.telemetry").setLevel(logging.CRITICAL)

# Create results directory if not exists
RESULTS_DIR = Path("results")
RESULTS_DIR.mkdir(exist_ok=True)
(RESULTS_DIR / "scans").mkdir(exist_ok=True)
(RESULTS_DIR / "reports").mkdir(exist_ok=True)
(RESULTS_DIR / "runs").mkdir(exist_ok=True)
(RESULTS_DIR / "memory").mkdir(exist_ok=True)

MEMORY_FILE = RESULTS_DIR / "memory" / "memory.json"


def _load_memory() -> dict:
    if not MEMORY_FILE.exists():
        return {}
    try:
        return json.loads(MEMORY_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_memory(memory: dict) -> None:
    try:
        MEMORY_FILE.write_text(json.dumps(memory, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception as e:
        logger.warning(f"Failed to save memory file: {e}")


def _safe_filename(value: str) -> str:
    return (
        value.replace("/", "_")
        .replace(":", "_")
        .replace("\\", "_")
        .replace("#", "_")
        .replace("?", "_")
    )


def _extract_task_output(task) -> dict:
    output_obj = getattr(task, "output", None)
    record = {
        "description": getattr(task, "description", ""),
        "expected_output": getattr(task, "expected_output", ""),
        "agent_role": getattr(getattr(task, "agent", None), "role", None),
        "output": None,
        "raw_output": None,
    }

    if output_obj is None:
        return record

    try:
        record["output"] = str(output_obj)
    except Exception:
        record["output"] = "<unstringifiable output>"

    raw_output = getattr(output_obj, "raw_output", None)
    if raw_output is not None:
        try:
            record["raw_output"] = str(raw_output)
        except Exception:
            record["raw_output"] = "<unstringifiable raw_output>"

    return record


def validate_arguments(args):
    """Validate command line arguments"""
    if not args.target:
        print("Error: Target must be specified with --target")
        return False

    if not args.phases:
        print("Error: At least one phase must be selected")
        return False

    for phase in args.phases:
        if phase not in ['reconnaissance', 'vulnerability', 'reporting']:
            print(f"Error: Invalid phase '{phase}'. Must be one of: "
                  "reconnaissance, vulnerability, reporting")
            return False

    return True


def run_assessment(target, phases, verbose=False):
    """
    Run security assessment on target

    Args:
        target: Domain or URL to assess
        phases: List of phases to run
        verbose: Enable verbose logging

    Returns:
        Assessment result dictionary
    """

    logger.info(f"Starting Web Security Assessment for: {target}")
    logger.info(f"Phases: {', '.join(phases)}")

    # Validate target first
    print("\n[1/4] Validating target...")
    validation = validate_target(target)

    if not validation.get("valid"):
        print(f"[x] Target validation failed: {validation.get('error')}")
        return None

    print(f"[+] Target validated: {validation['type']}")
    print(f"  Target: {validation['target']}")

    # Load simple persistent memory for this target (previous run summary)
    memory = _load_memory()
    memory_context = memory.get(target, {}).get("summary", "")

    # Create crew
    print("\n[2/4] Initializing Multi-Agent System...")
    crew = create_security_assessment_crew(
        target=target,
        phases=phases,
        memory_context=memory_context
    )
    print("[+] Crew initialized with agents:")
    print("  - Passive Reconnaissance Specialist")
    print("  - Active Reconnaissance Specialist")
    print("  - Vulnerability Scanner Agent")
    print("  - Vulnerability Analyzer Agent")
    print("  - Report Generator")

    # Execute assessment
    print(f"\n[3/4] Executing assessment ({len(crew.tasks)} tasks)...")
    print("-" * 80)

    try:
        result = crew.kickoff()
        print("-" * 80)
        print("[+] Assessment completed successfully")

    except Exception as e:
        logger.error(f"Assessment failed: {str(e)}")
        print(f"[x] Assessment failed: {str(e)}")
        return None

    # Initialize variables for report generation
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = _safe_filename(target)
    detailed_report_file = None
    detailed_data_file = None

    # ========================================================================
    # GENERATE DETAILED REPORT WITH REAL SCAN DATA
    # ========================================================================
    print("\n[*] Generating advanced detailed report with real scan data...")
    try:
        print("  [+] Collecting reconnaissance data...")
        collector = SecurityAssessmentCollector(target)
        collector.collect_reconnaissance_data()

        print("  [+] Collecting vulnerability data...")
        collector.collect_vulnerability_data()

        print("  [+] Analyzing security posture...")
        collector.analyze_security_posture()

        print("  [+] Generating report...")
        generator = DetailedReportGenerator(collector)
        detailed_report_md = generator.generate_markdown_report()

        # Save detailed markdown report
        detailed_report_file = RESULTS_DIR / "reports" / f"{safe_target}_{timestamp}_detailed.md"
        detailed_report_file.write_text(detailed_report_md, encoding="utf-8")
        print(f"[+] Detailed markdown report saved: {detailed_report_file}")

        # Save raw data JSON
        detailed_data_file = RESULTS_DIR / "reports" / f"{safe_target}_{timestamp}_detailed_data.json"
        detailed_data_file.write_text(
            json.dumps(collector.get_all_findings(), indent=2, ensure_ascii=False),
            encoding="utf-8"
        )
        print(f"[+] Detailed data saved: {detailed_data_file}")

    except Exception as e:
        logger.error(f"Failed to generate advanced report: {e}", exc_info=True)
        print(f"[!] Advanced report generation failed: {e}")
        import traceback
        traceback.print_exc()

    # Save results
    print("\n[4/4] Saving results...")


    run_dir = RESULTS_DIR / "runs" / f"{safe_target}_{timestamp}"
    run_dir.mkdir(parents=True, exist_ok=True)

    # Save raw result
    result_file = RESULTS_DIR / "scans" / f"{safe_target}_{timestamp}.json"
    try:
        with open(result_file, 'w', encoding='utf-8') as f:
            json.dump({
                "target": target,
                "phases": phases,
                "timestamp": timestamp,
                "result": str(result)
            }, f, indent=2)
        print(f"[+] Results saved: {result_file}")
    except Exception as e:
        logger.error(f"Failed to save results: {e}")

    # Save report
    report_file = RESULTS_DIR / "reports" / f"{safe_target}_{timestamp}_report.txt"
    report_md_file = RESULTS_DIR / "reports" / f"{safe_target}_{timestamp}_report.md"
    try:
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write(f"Web Security Assessment Report\n")
            f.write(f"Target: {target}\n")
            f.write(f"Date: {timestamp}\n")
            f.write(f"Phases: {', '.join(phases)}\n")
            f.write("=" * 80 + "\n\n")
            f.write(str(result))
        print(f"[+] Report saved: {report_file}")
    except Exception as e:
        logger.error(f"Failed to save report: {e}")

    # Save markdown report (for submission)
    try:
        md = [
            "# Web Security Assessment Report",
            "",
            f"- Target: {target}",
            f"- Timestamp: {timestamp}",
            f"- Phases: {', '.join(phases)}",
            "",
            "## Output",
            "",
            "```",
            str(result),
            "```",
        ]
        report_md_file.write_text("\n".join(md), encoding="utf-8")
        print(f"[+] Markdown report saved: {report_md_file}")
    except Exception as e:
        logger.error(f"Failed to save markdown report: {e}")

    # Save per-task outputs to demonstrate context preservation
    try:
        task_records = [_extract_task_output(t) for t in crew.tasks]
        (run_dir / "tasks.json").write_text(
            json.dumps(task_records, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        (run_dir / "run.json").write_text(
            json.dumps(
                {
                    "target": target,
                    "phases": phases,
                    "timestamp": timestamp,
                    "validation": validation,
                    "memory_context_used": memory_context,
                    "final_result": str(result),
                },
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        print(f"[+] Run artifacts saved: {run_dir}")
    except Exception as e:
        logger.warning(f"Failed to save run artifacts: {e}")

    # Update simple memory store for future runs
    try:
        memory[target] = {
            "updated_at": timestamp,
            "summary": f"Last run: {timestamp}, phases={phases}"
        }
        _save_memory(memory)
    except Exception:
        pass

    return {
        "target": target,
        "phases": phases,
        "timestamp": timestamp,
        "result": str(result),
        "result_file": str(result_file),
        "report_file": str(report_file),
        "report_md_file": str(report_md_file),
        "run_dir": str(run_dir),
        "detailed_report_file": str(detailed_report_file) if detailed_report_file else None,
        "detailed_data_file": str(detailed_data_file) if detailed_data_file else None
    }


def main():
    """Main entry point"""

    parser = argparse.ArgumentParser(
        description="Multi-Agent Web Security Assessment System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run full assessment
  python main.py --target example.com

  # Run only reconnaissance
  python main.py --target example.com --phases reconnaissance

  # Run reconnaissance and vulnerability assessment
  python main.py --target example.com --phases reconnaissance vulnerability

  # Verbose output
  python main.py --target example.com -v
        """
    )

    parser.add_argument(
        '--target',
        '-t',
        type=str,
        required=True,
        help='Target domain or URL (e.g., example.com, https://example.com)'
    )

    parser.add_argument(
        '--phases',
        '-p',
        nargs='+',
        default=['reconnaissance', 'vulnerability', 'reporting'],
        choices=['reconnaissance', 'vulnerability', 'reporting', 'all'],
        help='Security assessment phases to run (default: all)'
    )

    parser.add_argument(
        '--verbose',
        '-v',
        action='store_true',
        help='Enable verbose logging'
    )

    args = parser.parse_args()

    # Convert 'all' to full phase list
    if 'all' in args.phases:
        args.phases = ['reconnaissance', 'vulnerability', 'reporting']

    # Validate arguments
    if not validate_arguments(args):
        sys.exit(1)

    # Run assessment
    result = run_assessment(
        target=args.target,
        phases=args.phases,
        verbose=args.verbose
    )

    if result:
        print("\n" + "=" * 80)
        print("ASSESSMENT COMPLETE")
        print("=" * 80)
        print(f"Target: {result['target']}")
        print(f"Timestamp: {result['timestamp']}")
        print(f"\nGenerated Files:")
        print(f"  Report file: {result['report_file']}")
        print(f"  Markdown report: {result['report_md_file']}")
        if result.get('detailed_report_file'):
            print(f"  Detailed report: {result['detailed_report_file']}")
            print(f"  Detailed data: {result['detailed_data_file']}")
        print(f"  Run artifacts: {result['run_dir']}")
        sys.exit(0)
    else:
        print("\n" + "=" * 80)
        print("ASSESSMENT FAILED")
        print("=" * 80)
        sys.exit(1)


if __name__ == "__main__":
    main()
