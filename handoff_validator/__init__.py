"""SRE command-center handoff validator.

The package computes post-handoff ownership, unhanded work, conflicts, and a
dependency-safe rollback order. It is offline and never sends notifications.
"""

from .engine import (
    ApprovalDenied,
    HandoffError,
    HandoffReport,
    HandoffStateMachine,
    build_report_from_dict,
    evaluate_handoff,
    evaluate_json_file,
)
from .models import HandoffBundle, HandoffState, load_bundle

__version__ = "1.0.0"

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
    "__version__",
]
