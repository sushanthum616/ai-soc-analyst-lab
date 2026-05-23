"""
main.py -- AI SOC Analyst Lab CLI entry point.

Usage:
    python main.py --log samples/auth.log
    python main.py --log samples/auth.log --verbose
    python main.py --log samples/auth.log --report
    python main.py --log samples/auth.log --json
    python main.py --log samples/auth.log --ai --report
"""

import argparse
import sys
from pathlib import Path

from soc.parser     import LogParser
from soc.detector   import DetectionEngine, DetectionConfig
from soc.reporter   import Reporter
from soc.ai_analyst import AIAnalyst


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="soc-lab",
        description="[*] AI SOC Analyst Lab -- parse logs, detect threats, generate reports.",
    )
    p.add_argument(
        "--log", "-l",
        required=True,
        metavar="PATH",
        help="Path to the log file to analyze (e.g. samples/auth.log)",
    )
    p.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Show analyst next-steps in terminal output",
    )
    p.add_argument(
        "--report", "-r",
        action="store_true",
        help="Save a Markdown incident report to reports/",
    )
    p.add_argument(
        "--json", "-j",
        action="store_true",
        help="Save alerts as JSON to reports/",
    )
    p.add_argument(
        "--ai",
        action="store_true",
        help="Enable AI analyst explanations + MITRE mapping (uses local fallback if no API key is set)",
    )
    p.add_argument(
        "--threshold", "-t",
        type=int,
        default=5,
        metavar="N",
        help="Minimum failed logins to trigger brute-force alert (default: 5)",
    )
    p.add_argument(
        "--year",
        type=int,
        default=None,
        metavar="YYYY",
        help="Year to assign to syslog timestamps (default: current year)",
    )
    return p


def main() -> int:
    parser = build_arg_parser()
    args   = parser.parse_args()

    log_path = Path(args.log)
    if not log_path.exists():
        print(f"[x] Log file not found: {log_path}")
        return 1

    # -- 1. Parse --
    log_parser = LogParser(year=args.year)
    print(f"\n[*] Parsing {log_path} ...")
    try:
        entries = list(log_parser.parse_file(log_path))
    except Exception as exc:
        print(f"[x] Failed to parse log: {exc}")
        return 1

    # -- 2. Detect --
    config = DetectionConfig(brute_force_threshold=args.threshold)
    engine = DetectionEngine(config=config)
    alerts = engine.analyze(entries)

    # -- 3. AI layer (optional) --
    if args.ai:
        analyst = AIAnalyst()
        analyst.explain_all(alerts)

    # -- 4. Report --
    reporter = Reporter()
    reporter.print_banner(str(log_path), len(entries))
    reporter.print_summary(alerts)
    reporter.print_alerts(alerts, verbose=args.verbose)

    if args.report:
        md_path = reporter.save_markdown(alerts, str(log_path), len(entries))
        print(f"[+] Markdown report saved -> {md_path}")

    if args.json:
        json_path = reporter.save_json(alerts, str(log_path), len(entries))
        print(f"[+] JSON export saved    -> {json_path}")

    if args.report or args.json:
        print()

    return 0


if __name__ == "__main__":
    sys.exit(main())
