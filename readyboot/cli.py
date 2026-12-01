"""Command-line interface.

  readyboot check [--json]
  readyboot fix [--apply] [--yes] [--allow-reboot]
  readyboot gui

Exit codes: 0 = secure, 1 = action needed, 2 = unknown/unsupported/error.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import __version__
from .diagnose import diagnose
from .fixer import apply_fixes, plan_fixes
from .model import Report
from .probe import probe_current
from .runner import SystemRunner

EXIT_SECURE, EXIT_ACTION, EXIT_UNKNOWN = 0, 1, 2
_LABEL = {"pass": "[ OK ]", "info": "[INFO]", "warn": "[WARN]", "fail": "[FAIL]"}


def _report_to_dict(report: Report) -> dict:
    return {
        "verdict": report.verdict,
        "facts": report.facts.__dict__,
        "findings": [f.__dict__ for f in report.findings],
    }


def _print_report(report: Report) -> None:
    print(f"ReadyBoot {__version__} - Secure Boot check")
    for f in report.findings:
        print(f"{_LABEL.get(f.severity, '[????]')} {f.title}")
        if f.detail:
            print(f"        {f.detail}")
        for step in f.manual_steps:
            print(f"        - {step}")
    verdict = {
        "secure": "Result: Secure Boot is correctly configured.",
        "action_needed": "Result: action needed - see the items above.",
        "unknown": "Result: could not confirm Secure Boot state.",
        "unsupported": "Result: this operating system is not supported.",
    }[report.verdict]
    print(verdict)


def _exit_code(verdict: str) -> int:
    return {"secure": EXIT_SECURE, "action_needed": EXIT_ACTION}.get(verdict, EXIT_UNKNOWN)


def cmd_check(args: argparse.Namespace) -> int:
    report = diagnose(probe_current())
    if args.json:
        print(json.dumps(_report_to_dict(report), indent=2, default=str))
    else:
        _print_report(report)
    return _exit_code(report.verdict)


def cmd_fix(args: argparse.Namespace) -> int:
    runner = SystemRunner()
    report = diagnose(probe_current(runner))
    steps = plan_fixes(report)
    if not steps:
        print("No automatic fixes are needed or available for this PC.")
        return _exit_code(report.verdict)

    print("Planned fixes:")
    for step in steps:
        print(f"  * {step.action.title}")
        print(f"      {step.action.description}")
    dry = not args.apply
    if dry:
        print("\nDry run - nothing changed. Re-run with --apply to make these changes.")
        for r in apply_fixes(steps, report.facts, None, dry_run=True):
            print(f"  would run: {r.message}")
        return _exit_code(report.verdict)

    if report.facts.is_admin is not True:
        print("Fixes need administrator / root rights. Re-run elevated.", file=sys.stderr)
        return EXIT_UNKNOWN
    if not args.yes:
        answer = input("Type 'yes' to apply these changes: ").strip().lower()
        if answer != "yes":
            print("Cancelled.")
            return EXIT_ACTION

    results = apply_fixes(steps, report.facts, runner, dry_run=False,
                          allow_reboot=args.allow_reboot)
    failed = False
    for r in results:
        print(f"[{r.status.upper()}] {r.action_id}: {r.message}")
        failed = failed or r.status == "failed"
    return EXIT_UNKNOWN if failed else EXIT_ACTION


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="readyboot",
                                     description="Check and fix Secure Boot configuration.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="read-only Secure Boot check")
    p_check.add_argument("--json", action="store_true", help="print machine-readable output")
    p_check.set_defaults(func=cmd_check)

    p_fix = sub.add_parser("fix", help="apply automatic fixes (dry run unless --apply)")
    p_fix.add_argument("--apply", action="store_true", help="actually make the changes")
    p_fix.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    p_fix.add_argument("--allow-reboot", action="store_true",
                       help="permit restarting into firmware setup")
    p_fix.set_defaults(func=cmd_fix)

    p_gui = sub.add_parser("gui", help="open the graphical window")
    p_gui.set_defaults(func=lambda _args: _run_gui())
    return parser


def _run_gui() -> int:
    from .gui import run_gui  # imported lazily so the CLI works without Tk

    return run_gui()


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
