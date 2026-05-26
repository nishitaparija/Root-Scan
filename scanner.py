"""
rootkit-scanner — main entry point
Run as Administrator (Windows) or root (Linux).

Usage:
  python scanner.py                  # Full scan
  python scanner.py --boot-only      # Boot sector only
  python scanner.py --kernel-only    # Kernel only
  python scanner.py --logs-only      # Log analysis only
  python scanner.py --output out.html
"""

import argparse
import logging
import os
import platform
import sys
import webbrowser
from datetime import datetime

from core.bootsector_analyzer import BootSectorAnalyzer
from core.kernel_analyzer import KernelAnalyzer
from core.log_analyzer import LogAnalyzer
from report.report_generator import ReportGenerator

# ── Logging setup ─────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("scanner.log", encoding="utf-8"),
    ],
)
logger = logging.getLogger(__name__)

BANNER = r"""
  ██████╗  ██████╗  ██████╗ ████████╗██╗  ██╗██╗████████╗
  ██╔══██╗██╔═══██╗██╔═══██╗╚══██╔══╝██║ ██╔╝██║╚══██╔══╝
  ██████╔╝██║   ██║██║   ██║   ██║   █████╔╝ ██║   ██║
  ██╔══██╗██║   ██║██║   ██║   ██║   ██╔═██╗ ██║   ██║
  ██║  ██║╚██████╔╝╚██████╔╝   ██║   ██║  ██╗██║   ██║
  ╚═╝  ╚═╝ ╚═════╝  ╚═════╝    ╚═╝   ╚═╝  ╚═╝╚═╝   ╚═╝
            S C A N N E R   v1.0
  Boot Sector | Kernel | Log Analysis | Dashboard
"""


def check_privileges() -> bool:
    """Warn if not running with elevated privileges."""
    if platform.system() == "Windows":
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin()
        except Exception:
            return False
    else:
        return os.geteuid() == 0


def parse_args():
    parser = argparse.ArgumentParser(
        description="Rootkit & malware scanner with HTML dashboard output."
    )
    parser.add_argument("--boot-only",   action="store_true", help="Run boot sector analysis only")
    parser.add_argument("--kernel-only", action="store_true", help="Run kernel analysis only")
    parser.add_argument("--logs-only",   action="store_true", help="Run log analysis only")
    parser.add_argument("--output",      default="report/dashboard.html", help="Output HTML path")
    parser.add_argument("--no-browser",  action="store_true", help="Do not auto-open report in browser")
    return parser.parse_args()


def main():
    print(BANNER)
    args = parse_args()

    # Privilege check
    if not check_privileges():
        logger.warning(
            "Not running as Administrator/root. "
            "Some checks (MBR, kernel modules, /proc) will be skipped or limited."
        )

    logger.info(f"System: {platform.system()} {platform.release()} | Host: {platform.node()}")
    logger.info(f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    logger.info("─" * 60)

    all_findings = []

    # Determine which modules to run
    run_all    = not (args.boot_only or args.kernel_only or args.logs_only)
    run_boot   = run_all or args.boot_only
    run_kernel = run_all or args.kernel_only
    run_logs   = run_all or args.logs_only

    # ── Boot sector ──────────────────────────────────────────────────────────
    if run_boot:
        logger.info("MODULE 1/3: Boot Sector Analysis")
        try:
            findings = BootSectorAnalyzer().run()
            all_findings.extend(findings)
            logger.info(f"  → {len(findings)} finding(s)")
        except Exception as e:
            logger.error(f"  Boot sector analysis failed: {e}")

    # ── Kernel ───────────────────────────────────────────────────────────────
    if run_kernel:
        logger.info("MODULE 2/3: Kernel Analysis")
        try:
            findings = KernelAnalyzer().run()
            all_findings.extend(findings)
            logger.info(f"  → {len(findings)} finding(s)")
        except Exception as e:
            logger.error(f"  Kernel analysis failed: {e}")

    # ── Log analysis ─────────────────────────────────────────────────────────
    if run_logs:
        logger.info("MODULE 3/3: Log Analysis")
        try:
            findings = LogAnalyzer().run()
            all_findings.extend(findings)
            logger.info(f"  → {len(findings)} finding(s)")
        except Exception as e:
            logger.error(f"  Log analysis failed: {e}")

    # ── Summary ──────────────────────────────────────────────────────────────
    logger.info("─" * 60)
    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "WARNING", "INFO", "ERROR"]
    from collections import Counter
    counts = Counter(f["severity"] for f in all_findings)

    logger.info("SCAN SUMMARY:")
    for sev in severity_order:
        if counts[sev]:
            logger.info(f"  {sev:<10} {counts[sev]}")
    logger.info(f"  TOTAL      {len(all_findings)}")
    logger.info("─" * 60)

    # ── Generate report ───────────────────────────────────────────────────────
    logger.info(f"Generating HTML dashboard → {args.output}")
    report_path = ReportGenerator(all_findings, args.output).generate()
    logger.info(f"Report saved: {report_path}")

    if not args.no_browser:
        webbrowser.open(f"file://{report_path}")
        logger.info("Dashboard opened in browser.")

    return 0 if counts.get("CRITICAL", 0) == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
