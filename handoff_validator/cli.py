"""Command-line interface for the handoff state machine."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from .engine import HandoffStateMachine
from .models import HandoffBundle


BLOCKING_STATUSES = {
    "invalid_input",
    "handoff_blocked",
    "ownership_conflict",
    "rollback_required",
    "awaiting_receipts",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m handoff_validator",
        description="Validate incident command handoff ownership and rollback order.",
    )
    parser.add_argument(
        "input",
        nargs="?",
        help="JSON input path. Omit to read JSON from standard input.",
    )
    parser.add_argument("-o", "--output", help="Write JSON report to this path.")
    parser.add_argument("--compact", action="store_true", help="Emit compact JSON.")
    parser.add_argument(
        "--fail-on-blocked",
        action="store_true",
        help="Exit with code 2 when the handoff is not complete.",
    )
    return parser


def render_report(report: Any, compact: bool = False) -> str:
    return json.dumps(
        report.to_dict(),
        ensure_ascii=False,
        indent=None if compact else 2,
        default=str,
    )


def load_input(path: Optional[str]) -> Dict[str, Any]:
    if path:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    return json.load(sys.stdin)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    data = load_input(args.input)
    bundle = HandoffBundle.from_dict(data)
    report = HandoffStateMachine(bundle).run()
    output = render_report(report, compact=args.compact)

    if args.output:
        Path(args.output).write_text(output + "\n", encoding="utf-8")
    else:
        sys.stdout.write(output + "\n")

    if args.fail_on_blocked and report.status in BLOCKING_STATUSES:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
