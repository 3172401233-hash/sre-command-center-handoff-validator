#!/usr/bin/env python3
"""Root-level entry point and re-exports for the handoff state machine."""

from handoff_validator.cli import main
from handoff_validator.engine import (
    ApprovalDenied,
    HandoffError,
    HandoffReport,
    HandoffStateMachine,
    build_report_from_dict,
    evaluate_handoff,
    evaluate_json_file,
)
from handoff_validator.models import HandoffBundle, HandoffState, load_bundle

__all__ = [
    "ApprovalDenied",
    "HandoffBundle",
    "HandoffError",
    "HandoffReport",
    "HandoffState",
    "HandoffStateMachine",
    "build_report_from_dict",
    "evaluate_handoff",
    "evaluate_json_file",
    "load_bundle",
    "main",
]


if __name__ == "__main__":
    raise SystemExit(main())
