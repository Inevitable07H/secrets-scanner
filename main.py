#!/usr/bin/env python3
"""
Secrets & Static Analysis Scanner — scans a codebase's current files AND full
git history for hardcoded secrets, plus language-specific dangerous code
patterns (Python, JavaScript, Java).

Usage:
    python main.py -p /path/to/repo
    python main.py -p .  --skip-git-history
    python main.py -p . --max-commits 200 --verbose
"""

import argparse
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from modules.file_scanner import scan_directory
from modules.git_history_scanner import scan_git_history
from modules.diff import diff_against_last_run
from modules.report import write_report
from modules.pdf_report import write_pdf_report
from modules.utils import setup_logging

DATA_DIR = Path(__file__).parent / "data"
REPORTS_DIR = Path(__file__).parent / "reports"
LOGS_DIR = Path(__file__).parent / "logs"

logger = logging.getLogger("secscan")


def run_scan(target_path: Path, skip_git_history: bool, max_commits: int, no_pdf: bool):
    DATA_DIR.mkdir(exist_ok=True)
    REPORTS_DIR.mkdir(exist_ok=True)

    target_label = target_path.resolve().name or "root"
    target_dir = DATA_DIR / target_label
    target_dir.mkdir(exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    logger.info(f"Starting scan of {target_path.resolve()}")
    logger.info(f"Run timestamp: {timestamp}")

    logger.info("[1/2] Scanning working tree (secrets, entropy, dangerous patterns)...")
    file_findings = scan_directory(target_path)
    logger.info(f"      -> {len(file_findings)} finding(s)")

    history_findings = []
    if not skip_git_history:
        logger.info("[2/2] Scanning git history for secrets...")
        history_findings = scan_git_history(target_path, max_commits=max_commits)
        logger.info(f"      -> {len(history_findings)} finding(s) in history")
    else:
        logger.info("[2/2] Skipping git history scan (--skip-git-history)")

    all_findings = file_findings + history_findings

    current_run = {
        "target_path": str(target_path.resolve()),
        "target_label": target_label,
        "timestamp": timestamp,
        "findings": all_findings,
    }

    run_file = target_dir / f"{timestamp}.json"
    run_file.write_text(json.dumps(current_run, indent=2))
    logger.info(f"Run saved to {run_file}")

    logger.info("Diffing against previous run...")
    diff_result = diff_against_last_run(target_dir, current_run)
    if diff_result:
        logger.info(f"      -> {len(diff_result['new_findings'])} new, "
                    f"{len(diff_result['resolved_findings'])} resolved")
    else:
        logger.info("      -> no previous run to compare against (baseline established)")

    report_path = write_report(REPORTS_DIR, current_run, diff_result)
    logger.info(f"Markdown report written to {report_path}")

    if not no_pdf:
        try:
            pdf_path = write_pdf_report(REPORTS_DIR, current_run, diff_result)
            logger.info(f"PDF report written to {pdf_path}")
        except Exception as e:
            logger.error(f"PDF generation failed (Markdown report is still available): {e}")

    critical_or_high = [f for f in all_findings if f.get("severity") in ("critical", "high")]
    if critical_or_high:
        logger.warning(f"{len(critical_or_high)} critical/high severity finding(s) — review the report.")

    return current_run, diff_result


def main():
    parser = argparse.ArgumentParser(description="Secrets & static analysis scanner")
    parser.add_argument("-p", "--path", default=".", help="Path to the codebase to scan (default: current directory)")
    parser.add_argument("--skip-git-history", action="store_true", help="Skip scanning git history for secrets")
    parser.add_argument("--max-commits", type=int, default=500,
                         help="Max commits to scan in git history (default: 500)")
    parser.add_argument("--no-pdf", action="store_true", help="Skip PDF report generation (Markdown only)")
    parser.add_argument("--verbose", action="store_true", help="Enable debug-level logging")
    args = parser.parse_args()

    target_path = Path(args.path)
    if not target_path.exists() or not target_path.is_dir():
        print(f"[!] '{args.path}' is not a valid directory", file=sys.stderr)
        sys.exit(1)

    LOGS_DIR.mkdir(exist_ok=True)
    log_file = LOGS_DIR / f"{target_path.resolve().name or 'root'}.log"
    setup_logging(args.verbose, log_file=log_file)

    try:
        run_scan(target_path, args.skip_git_history, args.max_commits, args.no_pdf)
    except KeyboardInterrupt:
        logger.warning("Interrupted by user.")
        sys.exit(130)


if __name__ == "__main__":
    main()
