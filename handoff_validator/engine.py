"""Handover state machine and deterministic safety analysis."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from .models import (
    Action,
    ActionCategory,
    ActionStatus,
    CommandSeat,
    Evidence,
    HandoffBundle,
    HandoffState,
    IncidentPhase,
    Operator,
    Receipt,
    ReceiptKind,
    ReceiptStatus,
    SeatStatus,
    Timer,
    TimerKind,
    TimerState,
    load_bundle,
    parse_time,
)


SEVERITY_CRITICAL = "critical"
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
SEVERITY_LOW = "low"

ACTIVE_ACTION_STATUSES = {
    ActionStatus.PENDING,
    ActionStatus.RUNNING,
    ActionStatus.WAITING_APPROVAL,
    ActionStatus.SUSPENDED,
    ActionStatus.FAILED,
}

TRANSFER_RECEIPT_KINDS = {
    ReceiptKind.ACTION_ACKNOWLEDGED,
    ReceiptKind.OWNERSHIP_TRANSFERRED,
}
AUTOMATION_TRANSFER_KINDS = {
    ReceiptKind.AUTOMATION_CONTROL_TRANSFERRED,
    ReceiptKind.OWNERSHIP_TRANSFERRED,
}
CUSTODY_TRANSFER_KINDS = {
    ReceiptKind.EVIDENCE_CUSTODY_TRANSFERRED,
    ReceiptKind.OWNERSHIP_TRANSFERRED,
}

COMMAND_ROLES = {
    "incident_commander",
    "commander",
    "command",
    "ic",
    "deputy_commander",
}

CATEGORY_SUCCESSOR_ROLES: Dict[ActionCategory, Set[str]] = {
    ActionCategory.ISOLATION: {"isolation_lead", "isolation_engineer"},
    ActionCategory.EVIDENCE: {"evidence_lead", "evidence_collector"},
    ActionCategory.COMMUNICATION: {"communications_lead", "communication_lead", "comms_lead"},
    ActionCategory.AUTOMATION: {"automation_operator"},
    ActionCategory.APPROVAL: {"approver"},
    ActionCategory.OTHER: set(),
}

ALLOWED_TRANSITIONS: Dict[HandoffState, Set[HandoffState]] = {
    HandoffState.ACTIVE: {HandoffState.HANDOFF_REQUESTED, HandoffState.BLOCKED},
    HandoffState.HANDOFF_REQUESTED: {
        HandoffState.INVENTORY_VALIDATED,
        HandoffState.BLOCKED,
    },
    HandoffState.INVENTORY_VALIDATED: {
        HandoffState.AWAITING_RECEIPTS,
        HandoffState.OWNERSHIP_CONFLICT,
        HandoffState.ROLLBACK_PLANNED,
        HandoffState.HANDOFF_COMPLETE,
        HandoffState.BLOCKED,
    },
    HandoffState.AWAITING_RECEIPTS: {
        HandoffState.INVENTORY_VALIDATED,
        HandoffState.OWNERSHIP_CONFLICT,
        HandoffState.ROLLBACK_PLANNED,
        HandoffState.HANDOFF_COMPLETE,
        HandoffState.BLOCKED,
    },
    HandoffState.OWNERSHIP_CONFLICT: {
        HandoffState.ROLLBACK_PLANNED,
        HandoffState.INVENTORY_VALIDATED,
        HandoffState.BLOCKED,
    },
    HandoffState.ROLLBACK_PLANNED: {
        HandoffState.INVENTORY_VALIDATED,
        HandoffState.HANDOFF_COMPLETE,
        HandoffState.BLOCKED,
    },
    HandoffState.HANDOFF_COMPLETE: set(),
    HandoffState.BLOCKED: {HandoffState.HANDOFF_REQUESTED},
}


class HandoffError(RuntimeError):
    """Raised when the handoff state machine receives an invalid transition."""


class ApprovalDenied(PermissionError):
    """Raised when an operator is not allowed to approve an irreversible step."""


@dataclass
class OwnershipRecord:
    target_type: str
    target_id: str
    category: str
    title: str
    status: str
    previous_owner_id: Optional[str]
    effective_owner_id: Optional[str]
    recommended_owner_id: Optional[str]
    seat_id: Optional[str]
    ownership_state: str
    handed_over: bool
    transfer_receipt_ids: List[str]
    reasons: List[str]
    critical: bool = False


@dataclass
class Conflict:
    id: str
    conflict_type: str
    severity: str
    target_type: str
    target_id: str
    title: str
    owners: List[str]
    reason: str
    evidence_receipt_ids: List[str]
    affected_target_ids: List[str]
    resolution: str


@dataclass
class UnhandedAction:
    action_id: str
    category: str
    title: str
    status: str
    owner_id: Optional[str]
    seat_id: Optional[str]
    automation_id: Optional[str]
    critical: bool
    severity: str
    reasons: List[str]
    required_receipts: List[str]
    recommended_owner_id: Optional[str]
    blocking: bool = True


@dataclass
class RollbackStep:
    step_id: str
    phase: str
    action: str
    target_type: str
    target_id: Optional[str]
    actor_id: Optional[str]
    mode: str
    reason: str
    depends_on: List[str] = field(default_factory=list)
    safety_constraints: List[str] = field(default_factory=list)
    order: int = 0


@dataclass
class HandoffReport:
    status: str
    state: str
    handoff_id: str
    evaluated_at: str
    summary: Dict[str, int]
    ownership: List[OwnershipRecord]
    conflicting_ownership: List[Conflict]
    unhanded_actions: List[UnhandedAction]
    rollback_order: List[RollbackStep]
    safety_checks: Dict[str, Any]
    errors: List[str]
    warnings: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def unique_ordered(values: List[str]) -> List[str]:
    result: List[str] = []
    for value in values:
        if value and value not in result:
            result.append(value)
    return result


class HandoffAnalyzer:
    """Pure analysis engine; it never performs notifications or external calls."""

    def __init__(self, bundle: HandoffBundle) -> None:
        self.bundle = bundle
        self.now = parse_time(bundle.now) or datetime.now(timezone.utc)

        self.errors: List[str] = []
        self.warnings: List[str] = []
        self.records: List[OwnershipRecord] = []
        self.conflicts: List[Conflict] = []
        self.unhanded: List[UnhandedAction] = []
        self.steps: List[RollbackStep] = []
        self.approval_risks: List[Dict[str, Any]] = []
        self.legacy_automations: List[Dict[str, Any]] = []
        self.action_contexts: Dict[str, Dict[str, Any]] = {}

        self._conflict_ids: Set[str] = set()
        self._step_ids: Set[str] = set()

        self.seats_by_id: Dict[str, CommandSeat] = {}
        self.operators_by_id: Dict[str, Operator] = {}
        self.actions_by_id: Dict[str, Action] = {}
        self.evidence_by_id: Dict[str, Evidence] = {}
        self.phases_by_id: Dict[str, IncidentPhase] = {}
        self.timers_by_id: Dict[str, Timer] = {}
        self.receipts_by_id: Dict[str, Receipt] = {}

        self._index_entities()
        self.phase = self._select_phase()
        self._validate_references()

        self.request = bundle.request
        self.from_seat = self.seats_by_id.get(self.request.from_seat_id)
        self.to_seat = self.seats_by_id.get(self.request.to_seat_id)
        self.out_op = self._seat_commander(self.from_seat)
        self.in_op = self._seat_commander(self.to_seat)

        self.handoff_accepted = False
        self.handoff_completed = False
        self.handoff_receipt_ids: List[str] = []
        self.revoked_approval_ops: Set[str] = set()
        self.released_command_ops: Set[str] = set()
        self._collect_authority_receipts()

    @staticmethod
    def role_set(operator: Optional[Operator]) -> Set[str]:
        if operator is None:
            return set()
        return {role.lower() for role in operator.roles}

    def _index_entities(self) -> None:
        mappings = [
            ("seats", self.bundle.seats, self.seats_by_id),
            ("operators", self.bundle.operators, self.operators_by_id),
            ("actions", self.bundle.actions, self.actions_by_id),
            ("evidence", self.bundle.evidence, self.evidence_by_id),
            ("phases", self.bundle.phases, self.phases_by_id),
            ("timers", self.bundle.timers, self.timers_by_id),
            ("receipts", self.bundle.receipts, self.receipts_by_id),
        ]
        for label, items, mapping in mappings:
            for item in items:
                if not item.id:
                    self.errors.append(f"{label} contains an item without an id")
                    continue
                if item.id in mapping:
                    self.errors.append(f"Duplicate {label} id: {item.id}")
                mapping[item.id] = item

    def _select_phase(self) -> IncidentPhase:
        requested_id = self.bundle.request.phase_id
        if requested_id and requested_id in self.phases_by_id:
            return self.phases_by_id[requested_id]
        active_phases = [phase for phase in self.bundle.phases if phase.active]
        if active_phases:
            return sorted(active_phases, key=lambda phase: (phase.order, phase.id))[0]
        if self.bundle.phases:
            return sorted(self.bundle.phases, key=lambda phase: (phase.order, phase.id))[0]
        return IncidentPhase(id="unknown", name="Unspecified", allow_irreversible=False)

    def _validate_references(self) -> None:
        request = self.bundle.request
        if not request.from_seat_id:
            self.errors.append("Handoff request is missing from_seat_id")
        elif request.from_seat_id not in self.seats_by_id:
            self.errors.append(f"Handoff from seat does not exist: {request.from_seat_id}")
        if not request.to_seat_id:
            self.errors.append("Handoff request is missing to_seat_id")
        elif request.to_seat_id not in self.seats_by_id:
            self.errors.append(f"Handoff to seat does not exist: {request.to_seat_id}")

        for seat in self.bundle.seats:
            if seat.holder_id and seat.holder_id not in self.operators_by_id:
                self.errors.append(f"Seat {seat.id} references unknown operator {seat.holder_id}")

        for operator in self.bundle.operators:
            if operator.seat_id and operator.seat_id not in self.seats_by_id:
                self.errors.append(f"Operator {operator.id} references unknown seat {operator.seat_id}")

        for action in self.bundle.actions:
            if action.owner_id and action.owner_id not in self.operators_by_id:
                self.errors.append(f"Action {action.id} references unknown owner {action.owner_id}")
            if action.seat_id and action.seat_id not in self.seats_by_id:
                self.errors.append(f"Action {action.id} references unknown seat {action.seat_id}")
            for approver_id in action.approver_ids:
                if approver_id not in self.operators_by_id:
                    self.errors.append(f"Action {action.id} references unknown approver {approver_id}")
            for dependency_id in action.depends_on:
                if dependency_id not in self.actions_by_id:
                    self.errors.append(
                        f"Action {action.id} depends on unknown action {dependency_id}")
            for receipt_id in action.receipt_ids:
                if receipt_id not in self.receipts_by_id:
                    self.errors.append(
                        f"Action {action.id} references unknown receipt {receipt_id}")

        for evidence in self.bundle.evidence:
            if evidence.action_id and evidence.action_id not in self.actions_by_id:
                self.errors.append(f"Evidence {evidence.id} references unknown action {evidence.action_id}")
            if evidence.collector_id and evidence.collector_id not in self.operators_by_id:
                self.errors.append(f"Evidence {evidence.id} references unknown collector {evidence.collector_id}")
            if evidence.custodian_id and evidence.custodian_id not in self.operators_by_id:
                self.errors.append(f"Evidence {evidence.id} references unknown custodian {evidence.custodian_id}")

        for timer in self.bundle.timers:
            if timer.action_id and timer.action_id not in self.actions_by_id:
                self.errors.append(f"Timer {timer.id} references unknown action {timer.action_id}")
            if timer.owner_id and timer.owner_id not in self.operators_by_id:
                self.warnings.append(f"Timer {timer.id} references unknown owner {timer.owner_id}")

        for receipt in self.bundle.receipts:
            if receipt.operator_id and receipt.operator_id not in self.operators_by_id:
                self.warnings.append(f"Receipt {receipt.id} references unknown operator {receipt.operator_id}")
            if receipt.seat_id and receipt.seat_id not in self.seats_by_id:
                self.warnings.append(f"Receipt {receipt.id} references unknown seat {receipt.seat_id}")

    def _seat_commander(self, seat: Optional[CommandSeat]) -> Optional[Operator]:
        if seat is None:
            return None
        if seat.holder_id and seat.holder_id in self.operators_by_id:
            holder = self.operators_by_id[seat.holder_id]
            if self.role_set(holder) & COMMAND_ROLES or seat.role:
                return holder
        for operator in self.bundle.operators:
            if operator.seat_id == seat.id and self.role_set(operator) & COMMAND_ROLES:
                return operator
        return None

    @staticmethod
    def _receipt_valid(receipt: Receipt) -> bool:
        return receipt.status not in {ReceiptStatus.REJECTED, ReceiptStatus.REVOKED}

    @staticmethod
    def _receipt_time(receipt: Receipt, index: int) -> Tuple[datetime, int]:
        parsed = parse_time(receipt.at)
        if parsed is None:
            return datetime.min.replace(tzinfo=timezone.utc), index
        return parsed, index

    def find_receipts(
        self,
        target_id: Optional[str],
        kinds: Optional[Set[ReceiptKind]] = None,
    ) -> List[Tuple[int, Receipt]]:
        matches: List[Tuple[int, Receipt]] = []
        for index, receipt in enumerate(self.bundle.receipts):
            if not self._receipt_valid(receipt):
                continue
            if target_id is not None and receipt.target_id != target_id:
                continue
            if kinds is not None and receipt.kind not in kinds:
                continue
            matches.append((index, receipt))
        matches.sort(key=lambda item: self._receipt_time(item[1], item[0]))
        return matches

    def _matches_handoff_side(
        self,
        receipt: Receipt,
        seat: Optional[CommandSeat],
        operator: Optional[Operator],
    ) -> bool:
        target_ids = {self.request.id}
        if seat is not None:
            target_ids.add(seat.id)
        if receipt.target_id in target_ids:
            return True
        if seat is not None and receipt.seat_id == seat.id:
            return True
        if operator is not None:
            if receipt.operator_id == operator.id:
                return True
            if receipt.from_operator_id == operator.id or receipt.to_operator_id == operator.id:
                return True
        return False

    def _collect_authority_receipts(self) -> None:
        for receipt in self.bundle.receipts:
            if not self._receipt_valid(receipt):
                continue
            if receipt.kind == ReceiptKind.APPROVAL_REVOKED:
                if receipt.target_type == "operator" and receipt.target_id:
                    self.revoked_approval_ops.add(receipt.target_id)
                elif receipt.target_type == "seat" and receipt.target_id in self.seats_by_id:
                    seat = self.seats_by_id[receipt.target_id]
                    if seat.holder_id:
                        self.revoked_approval_ops.add(seat.holder_id)

            if receipt.kind == ReceiptKind.HANDOFF_ACCEPTED:
                if self._matches_handoff_side(receipt, self.to_seat, self.in_op):
                    self.handoff_accepted = True
                    self.handoff_receipt_ids.append(receipt.id)

            if receipt.kind == ReceiptKind.HANDOFF_COMPLETED:
                from_match = self._matches_handoff_side(receipt, self.from_seat, self.out_op)
                to_match = self._matches_handoff_side(receipt, self.to_seat, self.in_op)
                if from_match or to_match:
                    self.handoff_completed = True
                    self.handoff_receipt_ids.append(receipt.id)
                    if self.out_op is not None:
                        self.released_command_ops.add(self.out_op.id)
                    if receipt.from_operator_id:
                        self.released_command_ops.add(receipt.from_operator_id)
                    if receipt.operator_id and self.is_outgoing(self.operators_by_id.get(receipt.operator_id)):
                        self.released_command_ops.add(receipt.operator_id)

    def is_observer(self, operator: Optional[Operator]) -> bool:
        return operator is not None and "observer" in self.role_set(operator)

    @property
    def handoff_confirmed(self) -> bool:
        return self.handoff_accepted and self.handoff_completed

    def is_commander(self, operator: Optional[Operator]) -> bool:
        return operator is not None and bool(self.role_set(operator) & COMMAND_ROLES)

    def is_outgoing(self, operator: Optional[Operator]) -> bool:
        if operator is None:
            return False
        if self.out_op is not None and operator.id == self.out_op.id:
            return True
        return (
            self.from_seat is not None
            and operator.seat_id == self.from_seat.id
            and self.is_commander(operator)
        )

    def is_incoming(self, operator: Optional[Operator]) -> bool:
        if operator is None:
            return False
        if self.in_op is not None and operator.id == self.in_op.id:
            return True
        return (
            self.to_seat is not None
            and operator.seat_id == self.to_seat.id
            and self.is_commander(operator)
        )

    def old_side_operator_ids(self) -> Set[str]:
        if self.from_seat is None:
            return set()
        return {op.id for op in self.bundle.operators if op.seat_id == self.from_seat.id}

    def approval_decision(self, operator: Optional[Operator], action: Optional[Action] = None
                          ) -> Tuple[bool, List[str]]:
        """Central safety guard for irreversible-step approvals."""
        reasons: List[str] = []
        if operator is None:
            return False, ["operator_not_found"]
        if not operator.active:
            reasons.append("operator_inactive")
        if operator.id in self.revoked_approval_ops:
            reasons.append("approval_authority_revoked_by_receipt")
        if self.is_observer(operator):
            reasons.append("observer_role_is_read_only")
        if not self.phase.allow_irreversible:
            reasons.append("incident_phase_disallows_irreversible_steps")
        if operator.can_approve_irreversible is False:
            reasons.append("explicit_irreversible_approval_disabled")
        if self.is_outgoing(operator):
            if operator.id in self.released_command_ops or self.handoff_completed:
                reasons.append("outgoing_command_authority_released")
            else:
                reasons.append("outgoing_command_still_retains_authority")

        roles = self.role_set(operator)
        has_role = bool(roles & COMMAND_ROLES) or "approver" in roles
        has_explicit_grant = operator.can_approve_irreversible is True
        allowed = not reasons and (has_explicit_grant or has_role)
        if not allowed and not reasons:
            reasons.append("operator_has_no_irreversible_approval_role")
        return allowed, reasons

    def add_record(self, record: OwnershipRecord) -> None:
        self.records.append(record)

    def add_conflict(self, **kwargs: Any) -> None:
        conflict = Conflict(**kwargs)
        if conflict.id in self._conflict_ids:
            return
        self._conflict_ids.add(conflict.id)
        self.conflicts.append(conflict)

    def add_step(self, **kwargs: Any) -> RollbackStep:
        step = RollbackStep(**kwargs)
        if step.step_id in self._step_ids:
            existing = next(item for item in self.steps if item.step_id == step.step_id)
            return existing
        self._step_ids.add(step.step_id)
        self.steps.append(step)
        return step

    def category_successors(self, action: Action) -> List[str]:
        role_names = CATEGORY_SUCCESSOR_ROLES.get(action.category, set())
        candidates = [
            op.id
            for op in sorted(self.bundle.operators, key=lambda item: item.id)
            if op.active
            and self.to_seat is not None
            and op.seat_id == self.to_seat.id
            and (self.role_set(op) & role_names or not role_names and self.is_commander(op))
        ]
        if not candidates and self.to_seat is not None and self.to_seat.holder_id:
            holder = self.operators_by_id.get(self.to_seat.holder_id)
            if holder is not None and holder.active:
                candidates.append(holder.id)
        return unique_ordered(candidates)

    def timers_for_action(self, action: Action) -> List[Timer]:
        result = []
        for timer in self.bundle.timers:
            if timer.action_id == action.id or timer.target_id == action.id:
                result.append(timer)
            elif action.automation_id and timer.target_id == action.automation_id:
                result.append(timer)
        return result

    def evidence_for_action(self, action: Action) -> List[Evidence]:
        return [evidence for evidence in self.bundle.evidence if evidence.action_id == action.id]

    def timer_is_legacy_risk(self, timer: Timer, action: Optional[Action] = None) -> bool:
        if timer.state in {TimerState.CANCELLED, TimerState.EXPIRED, TimerState.FIRED}:
            return False
        if timer.owner_id and timer.owner_id in self.old_side_operator_ids():
            return True
        if timer.kind in {TimerKind.APPROVAL_WINDOW, TimerKind.AUTOMATION_SCHEDULE}:
            return True
        if action is not None and action.id in {item.action_id for item in self.unhanded}:
            return True
        legacy_auto_ids = {item["automation_id"] for item in self.legacy_automations}
        if timer.target_id in legacy_auto_ids:
            return True
        return False

    def analyze(self) -> HandoffReport:
        self._analyze_command_seats()
        self._analyze_actions()
        self._analyze_evidence()
        self._analyze_automations()
        self._plan_rollback()
        return self._build_report()

    def _analyze_command_seats(self) -> None:
        for seat in sorted(self.bundle.seats, key=lambda item: item.id):
            holder = self.operators_by_id.get(seat.holder_id) if seat.holder_id else None
            effective_owner = seat.holder_id
            state = "active"
            handed = False
            reasons: List[str] = []

            if self.to_seat is not None and seat.id == self.to_seat.id:
                effective_owner = self.in_op.id if self.in_op else seat.holder_id
                state = "incoming_command"
                handed = self.handoff_accepted
                if not self.handoff_accepted:
                    reasons.append("missing_verified_handoff_acceptance")
            elif self.from_seat is not None and seat.id == self.from_seat.id:
                if self.handoff_completed:
                    state = "released_by_receipt"
                    handed = True
                    if seat.status.value == "active":
                        reasons.append("seat_record_still_active_after_completion_receipt")
                else:
                    state = "retained_by_outgoing_command"
                    reasons.append("handoff_completion_receipt_missing")
            elif seat.status == SeatStatus.CLOSED:
                state = "closed"
                handed = True

            self.add_record(OwnershipRecord(
                target_type="seat",
                target_id=seat.id,
                category="command",
                title=seat.name or seat.id,
                status=seat.status.value,
                previous_owner_id=seat.holder_id,
                effective_owner_id=effective_owner,
                recommended_owner_id=self.in_op.id if self.to_seat else None,
                seat_id=seat.id,
                ownership_state=state,
                handed_over=handed,
                transfer_receipt_ids=list(self.handoff_receipt_ids),
                reasons=reasons,
                critical=True,
            ))

        if self.from_seat is not None and self.to_seat is not None:
            both_active = (
                self.from_seat.status == SeatStatus.ACTIVE
                and self.to_seat.status == SeatStatus.ACTIVE
            )
            if both_active or (self.from_seat.status.value == "active" and not self.handoff_completed):
                owners = unique_ordered([
                    self.out_op.id if self.out_op else (self.from_seat.holder_id or ""),
                    self.in_op.id if self.in_op else (self.to_seat.holder_id or ""),
                ])
                affected = [
                    action.id for action in self.bundle.actions
                    if action.seat_id == self.from_seat.id
                    or (action.owner_id in self.old_side_operator_ids())
                ]
                severity = SEVERITY_CRITICAL if not self.handoff_completed else SEVERITY_HIGH
                self.add_conflict(
                    id="CONF-COMMAND-SEAT",
                    conflict_type="command_seat_dual_ownership",
                    severity=severity,
                    target_type="seat",
                    target_id=self.from_seat.id,
                    title="Outgoing command seat still has active control",
                    owners=owners,
                    reason=(
                        "Changing the named incident commander does not release the old seat, "
                        "sessions, approvals, or running automation. The old command side still "
                        "has an active seat record"
                        + (" and no verified handoff-completed receipt." if not self.handoff_completed else ".")
                    ),
                    evidence_receipt_ids=list(self.handoff_receipt_ids),
                    affected_target_ids=affected,
                    resolution=(
                        "Verify the handoff receipt, mark the old seat leaving/closed, revoke "
                        "old command and approval credentials, and transfer every active work item."
                    ),
                )

    def _analyze_actions(self) -> None:
        for action in sorted(self.bundle.actions, key=lambda item: item.id):
            transfer_pairs = self.find_receipts(action.id, TRANSFER_RECEIPT_KINDS)
            referenced_transfers: List[Receipt] = []
            receipts_by_id = self.receipts_by_id
            for receipt_id in action.receipt_ids:
                receipt = receipts_by_id.get(receipt_id)
                if receipt is not None and self._receipt_valid(receipt) and receipt.kind in TRANSFER_RECEIPT_KINDS:
                    referenced_transfers.append(receipt)

            transfer_receipts = unique_receipts([receipt for _, receipt in transfer_pairs] + referenced_transfers)
            recipient_pairs: List[Tuple[Receipt, str]] = []
            for receipt in transfer_receipts:
                recipient_id = receipt.to_operator_id or receipt.operator_id
                if recipient_id:
                    recipient_pairs.append((receipt, recipient_id))
            distinct_recipients = unique_ordered([recipient for _, recipient in recipient_pairs])
            latest_transfer = transfer_receipts[-1] if transfer_receipts else None
            accepted_owner = recipient_pairs[-1][1] if recipient_pairs else None

            if len(distinct_recipients) > 1:
                self.add_conflict(
                    id=f"CONF-TRANSFER-{action.id}",
                    conflict_type="multiple_transfer_recipients",
                    severity=SEVERITY_CRITICAL,
                    target_type="action",
                    target_id=action.id,
                    title=f"Action {action.id} has conflicting transfer recipients",
                    owners=distinct_recipients,
                    reason="Multiple accepted transfer receipts assign the same action to different operators.",
                    evidence_receipt_ids=[receipt.id for receipt in transfer_receipts],
                    affected_target_ids=[action.id],
                    resolution="Keep the latest verified receipt, reject or supersede earlier assignments, and obtain one new-owner acceptance.",
                )

            automation_receipts: List[Receipt] = []
            if action.automation_id:
                automation_receipts.extend(
                    receipt for _, receipt in self.find_receipts(
                        action.automation_id, AUTOMATION_TRANSFER_KINDS))
            automation_receipts.extend(
                receipt for _, receipt in self.find_receipts(
                    action.id, {ReceiptKind.AUTOMATION_CONTROL_TRANSFERRED}))
            automation_receipts = unique_receipts(automation_receipts)

            linked_evidence = self.evidence_for_action(action)
            custody_receipts: List[Receipt] = []
            for evidence in linked_evidence:
                custody_receipts.extend(
                    receipt for _, receipt in self.find_receipts(
                        evidence.id, CUSTODY_TRANSFER_KINDS))
            custody_receipts = unique_receipts(custody_receipts)

            linked_timers = self.timers_for_action(action)
            successors = self.category_successors(action)
            recommended_owner = successors[0] if successors else (
                self.in_op.id if self.in_op else None)

            approval_receipts = [
                receipt for _, receipt in self.find_receipts(action.id, {ReceiptKind.APPROVAL_GRANTED})
            ]
            approver_ids = unique_ordered(
                list(action.approver_ids) + [receipt.operator_id or "" for receipt in approval_receipts]
            )
            risky_approver_ids: List[str] = []
            for approver_id in approver_ids:
                approver = self.operators_by_id.get(approver_id)
                if approver is None:
                    continue
                allowed, reasons = self.approval_decision(approver, action)
                if action.irreversible and action.status in ACTIVE_ACTION_STATUSES and not allowed:
                    if not any(risk["operator_id"] == approver.id and risk["action_id"] == action.id
                               for risk in self.approval_risks):
                        risk = {
                            "operator_id": approver.id,
                            "operator_name": approver.name or approver.id,
                            "action_id": action.id,
                            "reasons": reasons,
                            "receipt_ids": [
                                receipt.id for receipt in approval_receipts
                                if receipt.operator_id == approver.id
                            ],
                        }
                        self.approval_risks.append(risk)
                        risky_approver_ids.append(approver.id)
                        authorized_successor = self.in_op.id if self.in_op else recommended_owner
                        self.add_conflict(
                            id=f"CONF-APPROVAL-{action.id}-{approver.id}",
                            conflict_type="irreversible_approval_authority",
                            severity=SEVERITY_CRITICAL,
                            target_type="action",
                            target_id=action.id,
                            title=f"Stale approval authority for irreversible action {action.id}",
                            owners=unique_ordered([approver.id, authorized_successor or ""]),
                            reason=(
                                f"{approver.name or approver.id} remains able to approve or has "
                                f"approved irreversible action {action.id}; guard reasons: "
                                + ", ".join(reasons)
                            ),
                            evidence_receipt_ids=risk["receipt_ids"],
                            affected_target_ids=[action.id] + (
                                [action.automation_id] if action.automation_id else []),
                            resolution=(
                                "Revoke the old observer/commander approval token, remove the "
                                "stale approver, and require the incoming authorized commander to "
                                "re-authorize the irreversible step."
                            ),
                        )

            reasons: List[str] = []
            required_receipts: List[str] = []
            is_active = action.status in ACTIVE_ACTION_STATUSES

            if is_active:
                if not transfer_receipts or len(distinct_recipients) > 1:
                    reasons.append("missing_or_ambiguous_action_acknowledgement")
                    required_receipts.append("action_acknowledged")
                if action.automation_id and not automation_receipts:
                    reasons.append("automation_control_not_transferred")
                    required_receipts.append("automation_control_transferred")
                if action.category == ActionCategory.EVIDENCE and linked_evidence and not custody_receipts:
                    reasons.append("evidence_custody_receipt_missing")
                    required_receipts.append("evidence_custody_transferred")
                legacy_timers = [timer for timer in linked_timers
                                 if self.timer_is_legacy_risk(timer, action)]
                if legacy_timers:
                    reasons.extend(f"active_legacy_timer:{timer.id}" for timer in legacy_timers)
                    required_receipts.append("timer_transfer_or_cancellation")
                owner_op = self.operators_by_id.get(action.owner_id) if action.owner_id else None
                if owner_op is not None and not accepted_owner and (
                    self.is_outgoing(owner_op) or owner_op.seat_id == self.request.from_seat_id
                ):
                    reasons.append("declared_owner_remains_on_old_command_side")
                if risky_approver_ids:
                    reasons.append("stale_irreversible_approval_authority")
                    required_receipts.append("approval_revocation_and_reauthorization")
                if not action.owner_id:
                    reasons.append("action_has_no_owner")

            clean_transfer = (
                bool(transfer_receipts)
                and len(distinct_recipients) == 1
                and not {
                    "automation_control_not_transferred",
                    "evidence_custody_receipt_missing",
                    "stale_irreversible_approval_authority",
                }.intersection(reasons)
            )
            handed_over = (not is_active) or clean_transfer

            if len(distinct_recipients) > 1:
                effective_owner = action.owner_id
                ownership_state = "conflicted"
            elif accepted_owner:
                effective_owner = accepted_owner
                ownership_state = "transferred"
            elif action.owner_id:
                effective_owner = action.owner_id
                owner_op = self.operators_by_id.get(action.owner_id)
                if owner_op is not None and (
                    self.is_outgoing(owner_op) or owner_op.seat_id == self.request.from_seat_id
                ):
                    ownership_state = "retained_by_old_command"
                else:
                    ownership_state = "retained"
            else:
                effective_owner = None
                ownership_state = "unassigned"

            critical = bool(
                action.critical
                or action.category == ActionCategory.ISOLATION
                or action.irreversible
            )
            record = OwnershipRecord(
                target_type="action",
                target_id=action.id,
                category=action.category.value,
                title=action.title or action.id,
                status=action.status.value,
                previous_owner_id=action.owner_id,
                effective_owner_id=effective_owner,
                recommended_owner_id=recommended_owner,
                seat_id=action.seat_id,
                ownership_state=ownership_state,
                handed_over=handed_over,
                transfer_receipt_ids=[receipt.id for receipt in transfer_receipts],
                reasons=reasons,
                critical=critical,
            )
            self.add_record(record)
            self.action_contexts[action.id] = {
                "action": action,
                "reasons": reasons,
                "required_receipts": unique_ordered(required_receipts),
                "recommended_owner": recommended_owner,
                "transfer_receipts": transfer_receipts,
                "automation_receipts": automation_receipts,
                "custody_receipts": custody_receipts,
                "linked_timers": linked_timers,
            }

            if is_active and not handed_over:
                severity = SEVERITY_CRITICAL if critical else SEVERITY_HIGH
                self.unhanded.append(UnhandedAction(
                    action_id=action.id,
                    category=action.category.value,
                    title=action.title or action.id,
                    status=action.status.value,
                    owner_id=action.owner_id,
                    seat_id=action.seat_id,
                    automation_id=action.automation_id,
                    critical=critical,
                    severity=severity,
                    reasons=reasons or ["active_action_has_no_verified_handover"],
                    required_receipts=unique_ordered(required_receipts or ["action_acknowledged"]),
                    recommended_owner_id=recommended_owner,
                    blocking=True,
                ))

    def _analyze_evidence(self) -> None:
        for evidence in sorted(self.bundle.evidence, key=lambda item: item.id):
            custody_pairs = self.find_receipts(evidence.id, CUSTODY_TRANSFER_KINDS)
            receipts = [receipt for _, receipt in custody_pairs]
            recipient = receipts[-1].to_operator_id or receipts[-1].operator_id if receipts else None
            if recipient and recipient not in self.operators_by_id:
                self.errors.append(
                    f"Evidence {evidence.id} custody receipt references unknown operator {recipient}")

            if recipient:
                effective_custodian = recipient
                state = "transferred"
                handed = True
                reasons: List[str] = []
            elif evidence.custodian_id:
                effective_custodian = evidence.custodian_id
                custodian = self.operators_by_id.get(evidence.custodian_id)
                if custodian is not None and custodian.seat_id == self.request.from_seat_id:
                    state = "retained_by_old_command"
                    reasons = ["custody_not_transferred_to_incoming_seat"]
                else:
                    state = "retained"
                    reasons = ["custody_transfer_receipt_missing"]
                handed = False
            else:
                effective_custodian = None
                state = "unassigned"
                handed = False
                reasons = ["evidence_has_no_custodian"]

            evidence_successors = self.category_successors(
                Action(id=evidence.id, category=ActionCategory.EVIDENCE))
            self.add_record(OwnershipRecord(
                target_type="evidence",
                target_id=evidence.id,
                category="evidence",
                title=f"Evidence {evidence.id}",
                status=evidence.status.value,
                previous_owner_id=evidence.custodian_id,
                effective_owner_id=effective_custodian,
                recommended_owner_id=(
                    evidence_successors[0]
                    if evidence_successors
                    else (self.in_op.id if self.in_op else None)
                ),
                seat_id=None,
                ownership_state=state,
                handed_over=handed,
                transfer_receipt_ids=[receipt.id for receipt in receipts],
                reasons=reasons,
                critical=True,
            ))

    def _analyze_automations(self) -> None:
        auto_ids: List[str] = []
        for action in self.bundle.actions:
            if action.automation_id:
                auto_ids.append(action.automation_id)
        for timer in self.bundle.timers:
            if timer.target_type == "automation" and timer.target_id:
                auto_ids.append(timer.target_id)
        auto_ids = unique_ordered(auto_ids)

        old_side = self.old_side_operator_ids()
        for automation_id in sorted(auto_ids):
            linked_actions = [
                action for action in self.bundle.actions if action.automation_id == automation_id
            ]
            linked_timers = [
                timer for timer in self.bundle.timers
                if timer.target_id == automation_id
                or any(timer.action_id == action.id for action in linked_actions)
            ]
            transfer_receipts = unique_receipts(
                [receipt for _, receipt in self.find_receipts(
                    automation_id, AUTOMATION_TRANSFER_KINDS)])
            recipient = (
                transfer_receipts[-1].to_operator_id or transfer_receipts[-1].operator_id
                if transfer_receipts else None
            )
            controllers = unique_ordered(
                [action.owner_id or "" for action in linked_actions if action.owner_id]
                + [timer.owner_id or "" for timer in linked_timers if timer.owner_id]
            )
            old_controllers = [controller for controller in controllers if controller in old_side]
            active_linked = any(action.status in ACTIVE_ACTION_STATUSES for action in linked_actions)
            recommended = self.category_successors(Action(
                id=f"automation-{automation_id}", category=ActionCategory.AUTOMATION))
            recommended_owner = recommended[0] if recommended else (
                self.in_op.id if self.in_op else None)

            if recipient:
                effective_owner = recipient
                state = "transferred"
                handed = True
                reasons: List[str] = []
            elif controllers:
                effective_owner = controllers[0]
                state = "legacy_control" if old_controllers else "untransferred"
                handed = False
                reasons = ["automation_control_receipt_missing"]
                if old_controllers:
                    reasons.append("controller_is_on_old_command_side")
            else:
                effective_owner = None
                state = "unassigned"
                handed = False
                reasons = ["automation_has_no_known_controller"]

            self.add_record(OwnershipRecord(
                target_type="automation",
                target_id=automation_id,
                category="automation",
                title=automation_id,
                status="running" if active_linked else "known",
                previous_owner_id=controllers[0] if controllers else None,
                effective_owner_id=effective_owner,
                recommended_owner_id=recommended_owner,
                seat_id=self.from_seat.id if self.from_seat and old_controllers else None,
                ownership_state=state,
                handed_over=handed,
                transfer_receipt_ids=[receipt.id for receipt in transfer_receipts],
                reasons=reasons,
                critical=active_linked,
            ))

            if not transfer_receipts and active_linked:
                conflict_type = (
                    "legacy_automation_ownership" if old_controllers
                    else "untransferred_automation"
                )
                severity = SEVERITY_CRITICAL if old_controllers else SEVERITY_HIGH
                owners = unique_ordered(old_controllers + controllers + [recommended_owner or ""])
                affected = unique_ordered(
                    [action.id for action in linked_actions]
                    + [timer.id for timer in linked_timers]
                )
                self.add_conflict(
                    id=f"CONF-AUTO-{automation_id}",
                    conflict_type=conflict_type,
                    severity=severity,
                    target_type="automation",
                    target_id=automation_id,
                    title=f"Running automation {automation_id} lacks verified control handoff",
                    owners=owners,
                    reason=(
                        "A commander-only handoff does not revoke or transfer running automation. "
                        "The automation can continue executing under its old controller or timer."
                    ),
                    evidence_receipt_ids=list(self.handoff_receipt_ids),
                    affected_target_ids=affected,
                    resolution=(
                        "Contain unsafe scheduled branches, revoke old credentials, transfer "
                        "control to the incoming automation owner, and verify the runtime state."
                    ),
                )
                self.legacy_automations.append({
                    "automation_id": automation_id,
                    "controllers": controllers,
                    "old_controllers": old_controllers,
                    "recommended_owner": recommended_owner,
                    "linked_action_ids": [action.id for action in linked_actions],
                })

    def _rollback_candidate_ids(self) -> Set[str]:
        candidates: Set[str] = set()
        for receipt in self.bundle.receipts:
            if self._receipt_valid(receipt) and receipt.kind == ReceiptKind.ROLLBACK_STARTED and receipt.target_id:
                candidates.add(receipt.target_id)
        for action in self.bundle.actions:
            flag = action.metadata.get("rollback_required", action.metadata.get("rollback"))
            if flag is True or str(flag).strip().lower() in {"true", "1", "yes"}:
                candidates.add(action.id)
        return candidates

    def _execution_ranks(self) -> Dict[str, int]:
        ids = [action.id for action in self.bundle.actions]
        indegree = {
            action.id: len([dep for dep in action.depends_on if dep in self.actions_by_id])
            for action in self.bundle.actions
        }
        queue = sorted(action_id for action_id in ids if indegree[action_id] == 0)
        order: List[str] = []
        while queue:
            current = queue.pop(0)
            order.append(current)
            for action in sorted(self.bundle.actions, key=lambda item: item.id):
                if current in action.depends_on and action.id in indegree:
                    indegree[action.id] -= 1
                    if indegree[action.id] == 0 and action.id not in queue:
                        queue.append(action.id)
                        queue.sort()
        if len(order) != len(ids):
            self.errors.append("Dependency cycle detected; rollback order falls back to action id order")
            return {action_id: index for index, action_id in enumerate(sorted(ids, reverse=True))}
        return {action_id: index for index, action_id in enumerate(order)}

    def _plan_rollback(self) -> None:
        rollback_candidates = self._rollback_candidate_ids()
        risky_timers = [timer for timer in self.bundle.timers if self.timer_is_legacy_risk(timer)]
        needs_plan = bool(
            self.conflicts
            or self.unhanded
            or self.approval_risks
            or self.legacy_automations
            or rollback_candidates
            or risky_timers
        )
        if not needs_plan:
            return

        self.add_step(
            step_id="RB-SNAPSHOT-HANDOFF",
            phase="preserve",
            action="Freeze handoff inventory and current runtime state",
            target_type="handoff",
            target_id=self.request.id,
            actor_id=self.in_op.id if self.in_op else None,
            mode="snapshot",
            reason="Rollback and ownership decisions need an immutable snapshot of all inputs.",
            safety_constraints=[
                "This state machine does not send notifications or call external services",
                "Do not mutate evidence or action state while taking the snapshot",
            ],
        )

        for action in sorted(
            (action for action in self.bundle.actions
             if action.category == ActionCategory.ISOLATION
             and action.status in ACTIVE_ACTION_STATUSES),
            key=lambda item: item.id,
        ):
            context = self.action_contexts.get(action.id, {})
            self.add_step(
                step_id=f"RB-PRESERVE-ISOLATION-{action.id}",
                phase="preserve",
                action=f"Checkpoint incomplete isolation: {action.title or action.id}",
                target_type="action",
                target_id=action.id,
                actor_id=context.get("recommended_owner") or action.owner_id,
                mode="preserve_and_hold",
                reason="An unfinished isolation action is safety-critical and must not be lost during handoff rollback.",
                depends_on=["RB-SNAPSHOT-HANDOFF"],
                safety_constraints=[
                    "Keep isolation enforcement and network rules active",
                    "Record scope, runtime checkpoint, logs, and automation state",
                    "Obtain an incoming-owner acceptance receipt before changing control",
                    "Never cancel isolation merely because the commander seat changed",
                ],
            )

        for evidence in sorted(self.bundle.evidence, key=lambda item: item.id):
            self.add_step(
                step_id=f"RB-PRESERVE-EVIDENCE-{evidence.id}",
                phase="preserve",
                action=f"Preserve evidence and chain of custody: {evidence.id}",
                target_type="evidence",
                target_id=evidence.id,
                actor_id=evidence.custodian_id,
                mode="preserve",
                reason="Evidence collection and custody are separate work streams and must survive command handoff.",
                depends_on=["RB-SNAPSHOT-HANDOFF"],
                safety_constraints=[
                    "Do not modify or delete collected artifacts",
                    "Record hashes and append the custody transition to the chain",
                ],
            )

        for action in sorted(
            (action for action in self.bundle.actions
             if action.category == ActionCategory.COMMUNICATION
             and action.status in ACTIVE_ACTION_STATUSES),
            key=lambda item: item.id,
        ):
            self.add_step(
                step_id=f"RB-FREEZE-COMM-{action.id}",
                phase="preserve",
                action=f"Freeze outbound communication queue: {action.title or action.id}",
                target_type="action",
                target_id=action.id,
                actor_id=self.category_successors(action)[0] if self.category_successors(action) else None,
                mode="freeze_queue",
                reason="External communication is irreversible once sent and may remain under the old operator.",
                depends_on=["RB-SNAPSHOT-HANDOFF"],
                safety_constraints=[
                    "Preserve drafts, templates, recipients, and delivery receipts",
                    "Do not send any notification from this validator or state machine",
                    "Wait for the incoming communications owner before releasing messages",
                ],
            )

        if self.from_seat is not None and any(
            conflict.conflict_type == "command_seat_dual_ownership" for conflict in self.conflicts
        ):
            self.add_step(
                step_id=f"RB-REVOKE-COMMAND-{self.from_seat.id}",
                phase="revoke_authority",
                action=f"Revoke outgoing command session for {self.from_seat.name or self.from_seat.id}",
                target_type="seat",
                target_id=self.from_seat.id,
                actor_id=self.in_op.id if self.in_op else None,
                mode="revoke",
                reason="The old command seat must not retain sessions or approval authority after handoff.",
                depends_on=["RB-SNAPSHOT-HANDOFF"],
                safety_constraints=[
                    "Preserve command audit logs",
                    "Mark the old seat leaving or closed only after the handoff receipt is verified",
                ],
            )

        for risk in sorted(self.approval_risks, key=lambda item: item["operator_id"]):
            operator_id = risk["operator_id"]
            revoke_step = f"RB-REVOKE-APPROVAL-{operator_id}"
            self.add_step(
                step_id=revoke_step,
                phase="revoke_authority",
                action=f"Revoke irreversible approval authority for {risk['operator_name']}",
                target_type="operator",
                target_id=operator_id,
                actor_id=self.in_op.id if self.in_op else None,
                mode="revoke",
                reason="; ".join(risk["reasons"]),
                depends_on=["RB-SNAPSHOT-HANDOFF"],
                safety_constraints=[
                    "Observer roles remain read-only",
                    "Invalidate pending approval tokens and sessions",
                    "New irreversible approval must come from the incoming authorized chain",
                ],
            )
            self.add_step(
                step_id=f"RB-INVALIDATE-APPROVAL-{risk['action_id']}-{operator_id}",
                phase="revoke_authority",
                action=f"Invalidate stale approval on action {risk['action_id']}",
                target_type="action",
                target_id=risk["action_id"],
                actor_id=self.in_op.id if self.in_op else None,
                mode="invalidate_approval",
                reason="The stale approval cannot authorize continuation of an irreversible step.",
                depends_on=[revoke_step],
                safety_constraints=[
                    "Do not execute the irreversible step until a new authorized approval exists",
                    "Retain the old approval receipt for audit",
                ],
            )

        for timer in sorted(self.bundle.timers, key=lambda item: item.id):
            if timer.state in {TimerState.CANCELLED, TimerState.EXPIRED, TimerState.FIRED}:
                continue
            if not self.timer_is_legacy_risk(timer):
                continue
            if timer.kind == TimerKind.AUTO_ROLLBACK:
                mode = "transfer_and_keep"
                description = "Transfer protective auto-rollback timer without disarming it"
                constraints = [
                    "Do not cancel a safety auto-rollback timer",
                    "Verify its expiry, target action, and rollback payload under the new owner",
                ]
            elif timer.kind in {TimerKind.APPROVAL_WINDOW, TimerKind.AUTOMATION_SCHEDULE}:
                mode = "cancel"
                description = "Cancel stale timer that could trigger old approval or automation"
                constraints = ["Record the cancellation receipt", "Replace it only with a newly authorized timer if needed"]
            else:
                mode = "transfer_or_renew"
                description = "Transfer or renew legacy timer under incoming ownership"
                constraints = ["Verify remaining time and target", "Do not let an old-side timer fire unnoticed"]
            self.add_step(
                step_id=f"RB-TIMER-{timer.id}",
                phase="contain_timers",
                action=f"{description}: {timer.id}",
                target_type="timer",
                target_id=timer.id,
                actor_id=self.in_op.id if self.in_op else None,
                mode=mode,
                reason=f"Timer kind={timer.kind.value}, state={timer.state.value}, owner={timer.owner_id or 'unassigned'}",
                depends_on=["RB-SNAPSHOT-HANDOFF"],
                safety_constraints=constraints,
            )

        isolation_action_ids = {
            action.id for action in self.bundle.actions
            if action.category == ActionCategory.ISOLATION
        }
        for automation in self.legacy_automations:
            automation_id = automation["automation_id"]
            linked_isolation = any(
                action_id in isolation_action_ids for action_id in automation["linked_action_ids"]
            )
            if linked_isolation:
                containment_id = f"RB-ASSUME-AUTOMATION-{automation_id}"
                self.add_step(
                    step_id=containment_id,
                    phase="contain_automation",
                    action=f"Assume control of isolation automation {automation_id}",
                    target_type="automation",
                    target_id=automation_id,
                    actor_id=automation["recommended_owner"],
                    mode="verify_and_hold_enforcement",
                    reason="The automation supports incomplete isolation; control transfer must preserve enforcement.",
                    depends_on=["RB-SNAPSHOT-HANDOFF"],
                    safety_constraints=[
                        "Keep isolation enforcement active",
                        "Move orchestration to safe/manual mode without tearing down rules",
                        "Verify runtime state before changing credentials",
                    ],
                )
            else:
                containment_id = f"RB-PAUSE-AUTOMATION-{automation_id}"
                self.add_step(
                    step_id=containment_id,
                    phase="contain_automation",
                    action=f"Pause unsafe branches of automation {automation_id}",
                    target_type="automation",
                    target_id=automation_id,
                    actor_id=automation["recommended_owner"],
                    mode="pause_safe",
                    reason="Unreleased automation remains under old command-side control.",
                    depends_on=["RB-SNAPSHOT-HANDOFF"],
                    safety_constraints=[
                        "Pause at a safe boundary",
                        "Preserve checkpoints and scheduled-run state",
                        "Disable only irreversible or unverified branches first",
                    ],
                )
            for old_controller in automation["old_controllers"]:
                self.add_step(
                    step_id=f"RB-REVOKE-AUTO-CRED-{automation_id}-{old_controller}",
                    phase="revoke_authority",
                    action=f"Revoke automation credentials for {old_controller} on {automation_id}",
                    target_type="automation",
                    target_id=automation_id,
                    actor_id=automation["recommended_owner"] or (self.in_op.id if self.in_op else None),
                    mode="revoke_credentials",
                    reason="Old operator must not continue to control an unreleased running automation.",
                    depends_on=[containment_id],
                    safety_constraints=[
                        "Revoke API tokens, webhooks, and scheduled-job credentials",
                        "Keep the running workload safe while credentials are rotated",
                    ],
                )

        for unhanded in self.unhanded:
            context = self.action_contexts.get(unhanded.action_id, {})
            if unhanded.category == ActionCategory.ISOLATION.value:
                mode = "transfer_isolation_control"
                phase = "transfer_ownership"
                constraints = [
                    "Preserve the incomplete isolation state",
                    "Require an explicit accepted receipt from the incoming isolation owner",
                    "Keep isolation effective until the new owner verifies it",
                ]
            elif unhanded.category == ActionCategory.EVIDENCE.value:
                mode = "transfer_evidence_custody"
                phase = "transfer_ownership"
                constraints = ["Transfer artifact hashes and chain-of-custody entries", "Do not alter evidence"]
            elif unhanded.category == ActionCategory.COMMUNICATION.value:
                mode = "transfer_communication_channel"
                phase = "transfer_ownership"
                constraints = [
                    "Keep outbound queue frozen until accepted",
                    "No notification is sent by the validator",
                ]
            elif unhanded.category == ActionCategory.AUTOMATION.value:
                mode = "transfer_automation_control"
                phase = "transfer_ownership"
                constraints = ["Transfer runtime control and credentials", "Verify the automation has no old-side timer trigger"]
            else:
                mode = "transfer_action_ownership"
                phase = "transfer_ownership"
                constraints = ["Obtain an accepted action acknowledgement receipt"]

            dependencies = ["RB-SNAPSHOT-HANDOFF"]
            preserve_id = f"RB-PRESERVE-ISOLATION-{unhanded.action_id}"
            if preserve_id in self._step_ids:
                dependencies.append(preserve_id)
            self.add_step(
                step_id=f"RB-TRANSFER-ACTION-{unhanded.action_id}",
                phase=phase,
                action=f"Transfer unhanded {unhanded.category} action {unhanded.action_id}",
                target_type="action",
                target_id=unhanded.action_id,
                actor_id=unhanded.recommended_owner_id,
                mode=mode,
                reason="; ".join(unhanded.reasons),
                depends_on=dependencies,
                safety_constraints=constraints,
            )

        for record in self.records:
            if record.target_type != "evidence" or record.ownership_state == "transferred":
                continue
            self.add_step(
                step_id=f"RB-TRANSFER-EVIDENCE-{record.target_id}",
                phase="transfer_ownership",
                action=f"Transfer evidence custody {record.target_id}",
                target_type="evidence",
                target_id=record.target_id,
                actor_id=record.recommended_owner_id,
                mode="transfer_custody",
                reason="; ".join(record.reasons) or "Evidence custody receipt is missing.",
                depends_on=["RB-PRESERVE-EVIDENCE-" + record.target_id],
                safety_constraints=["Append custody transfer to the chain of custody", "Verify artifact hashes"],
            )

        ranks = self._execution_ranks()
        previous_rollback_id: Optional[str] = None
        for candidate_id in sorted(rollback_candidates, key=lambda item: (-ranks.get(item, 0), item)):
            action = self.actions_by_id.get(candidate_id)
            if action is None:
                self.errors.append(f"Rollback candidate action does not exist: {candidate_id}")
                continue
            dependencies: List[str] = []
            transfer_step = f"RB-TRANSFER-ACTION-{candidate_id}"
            if transfer_step in self._step_ids:
                dependencies.append(transfer_step)
            preserve_step = f"RB-PRESERVE-ISOLATION-{candidate_id}"
            if preserve_step in self._step_ids:
                dependencies.append(preserve_step)
            if previous_rollback_id is not None:
                dependencies.append(previous_rollback_id)

            if action.irreversible:
                step_id = f"RB-COMPENSATE-IRREVERSIBLE-{candidate_id}"
                self.add_step(
                    step_id=step_id,
                    phase="reverse_changes",
                    action=f"Prepare manual compensation for irreversible action {candidate_id}",
                    target_type="action",
                    target_id=candidate_id,
                    actor_id=self.in_op.id if self.in_op else None,
                    mode="manual_compensation",
                    reason="Irreversible steps cannot be reversed by an automatic rollback order.",
                    depends_on=dependencies,
                    safety_constraints=[
                        "Stop further execution",
                        "Require new incoming commander approval",
                        "Do not accept approval from an old observer",
                        "Create a documented compensation/recovery plan",
                    ],
                )
            else:
                step_id = f"RB-ROLLBACK-ACTION-{candidate_id}"
                constraints = ["Verify rollback result and retain receipts"]
                if action.category == ActionCategory.ISOLATION and action.status in ACTIVE_ACTION_STATUSES:
                    constraints.append(
                        "Roll back isolation only after checkpoint and new-owner acceptance; if isolation remains required, keep it active"
                    )
                self.add_step(
                    step_id=step_id,
                    phase="reverse_changes",
                    action=f"Roll back action {candidate_id} in reverse dependency order",
                    target_type="action",
                    target_id=candidate_id,
                    actor_id=action.owner_id or (self.in_op.id if self.in_op else None),
                    mode="rollback",
                    reason=(
                        "Explicit rollback candidate; later dependent actions are rolled back "
                        "before their prerequisites."
                    ),
                    depends_on=dependencies,
                    safety_constraints=constraints,
                )
            previous_rollback_id = step_id

        final_dependencies = [previous_rollback_id] if previous_rollback_id else [
            step.step_id for step in self.steps[-3:]
        ]
        self.add_step(
            step_id="RB-VERIFY-SAFETY",
            phase="verify",
            action="Verify isolation, evidence, approval authority, timers, and ownership",
            target_type="handoff",
            target_id=self.request.id,
            actor_id=self.in_op.id if self.in_op else None,
            mode="verify",
            reason="Close the handoff only after all safety invariants are rechecked.",
            depends_on=unique_ordered(final_dependencies),
            safety_constraints=[
                "Confirm every incomplete isolation action remains accounted for",
                "Confirm evidence hashes and custody chain",
                "Confirm old observers cannot approve irreversible steps",
                "Confirm no old-side timer or automation trigger remains armed",
            ],
        )
        self.add_step(
            step_id="RB-RECORD-HANDOFF-RECEIPT",
            phase="complete_handoff",
            action="Record verified handoff and rollback receipts in the incident log",
            target_type="handoff",
            target_id=self.request.id,
            actor_id=self.in_op.id if self.in_op else None,
            mode="record_receipt",
            reason="The state machine produces a plan and report; operators record execution receipts.",
            depends_on=["RB-VERIFY-SAFETY"],
            safety_constraints=[
                "No notification is sent",
                "No external system is modified by this module",
            ],
        )

    def _build_report(self) -> HandoffReport:
        for index, step in enumerate(self.steps, start=1):
            step.order = index

        isolation_ids = [
            action.id for action in self.bundle.actions
            if action.category == ActionCategory.ISOLATION and action.status in ACTIVE_ACTION_STATUSES
        ]
        preserve_orders = {
            step.target_id: step.order
            for step in self.steps
            if step.phase == "preserve" and step.step_id.startswith("RB-PRESERVE-ISOLATION-")
        }
        isolation_order_safe = True
        for step in self.steps:
            if step.target_type == "action" and step.target_id in isolation_ids:
                if step.mode in {"rollback", "cancel", "terminate"}:
                    preserve_order = preserve_orders.get(step.target_id)
                    if preserve_order is None or preserve_order >= step.order:
                        isolation_order_safe = False

        critical_conflicts = [c for c in self.conflicts if c.severity == SEVERITY_CRITICAL]
        critical_unhanded = [u for u in self.unhanded if u.severity == SEVERITY_CRITICAL]
        if self.errors:
            status = "invalid_input"
            state = HandoffState.BLOCKED.value
        elif critical_conflicts or critical_unhanded or self.approval_risks:
            status = "rollback_required"
            state = HandoffState.ROLLBACK_PLANNED.value
        elif self.unhanded:
            status = "handoff_blocked"
            state = HandoffState.OWNERSHIP_CONFLICT.value
        elif self.conflicts:
            status = "ownership_conflict"
            state = HandoffState.OWNERSHIP_CONFLICT.value
        elif not self.handoff_confirmed:
            status = "awaiting_receipts"
            state = HandoffState.AWAITING_RECEIPTS.value
        else:
            status = "handoff_complete"
            state = HandoffState.HANDOFF_COMPLETE.value

        summary = {
            "seats": len(self.bundle.seats),
            "operators": len(self.bundle.operators),
            "actions": len(self.bundle.actions),
            "incomplete_actions": len([a for a in self.bundle.actions if a.status in ACTIVE_ACTION_STATUSES]),
            "evidence": len(self.bundle.evidence),
            "phases": len(self.bundle.phases),
            "timers": len(self.bundle.timers),
            "receipts": len(self.bundle.receipts),
            "ownership_records": len(self.records),
            "conflicts": len(self.conflicts),
            "unhanded_actions": len(self.unhanded),
            "rollback_steps": len(self.steps),
            "validation_errors": len(self.errors),
            "warnings": len(self.warnings),
        }
        safety_checks = {
            "incomplete_isolation_ids": isolation_ids,
            "incomplete_isolation_count": len(isolation_ids),
            "isolation_preservation_steps": [
                step.step_id for step in self.steps
                if step.step_id.startswith("RB-PRESERVE-ISOLATION-")
            ],
            "isolation_rollback_after_preservation": isolation_order_safe,
            "stale_irreversible_approval_findings": len(self.approval_risks),
            "old_observer_approval_guard": "denies_observer_and_released_outgoing_command",
            "notification_sent": False,
            "external_network_calls": 0,
            "target_python_version": "3.8.2",
        }

        return HandoffReport(
            status=status,
            state=state,
            handoff_id=self.request.id,
            evaluated_at=self.now.isoformat(),
            summary=summary,
            ownership=self.records,
            conflicting_ownership=self.conflicts,
            unhanded_actions=self.unhanded,
            rollback_order=self.steps,
            safety_checks=safety_checks,
            errors=self.errors,
            warnings=self.warnings,
        )


def unique_receipts(receipts: List[Receipt]) -> List[Receipt]:
    result: List[Receipt] = []
    seen: Set[str] = set()
    for receipt in receipts:
        if receipt.id not in seen:
            seen.add(receipt.id)
            result.append(receipt)
    return result


class HandoffStateMachine:
    """Explicit state-machine wrapper around :class:`HandoffAnalyzer`."""

    def __init__(self, bundle: HandoffBundle) -> None:
        self.bundle = bundle
        self.state = HandoffState.ACTIVE
        self.history: List[Dict[str, str]] = []
        self.report: Optional[HandoffReport] = None

    def _transition(self, new_state: HandoffState, event: str = "transition") -> None:
        if new_state != self.state and new_state not in ALLOWED_TRANSITIONS.get(self.state, set()):
            raise HandoffError(
                f"Invalid handoff state transition: {self.state.value} -> {new_state.value}")
        self.history.append({
            "from": self.state.value,
            "to": new_state.value,
            "event": event,
            "at": datetime.now(timezone.utc).isoformat(),
        })
        self.state = new_state

    def run(self) -> HandoffReport:
        if self.state == HandoffState.ACTIVE:
            self._transition(HandoffState.HANDOFF_REQUESTED, "handoff_requested")
        self._transition(HandoffState.INVENTORY_VALIDATED, "inventory_loaded")
        analyzer = HandoffAnalyzer(self.bundle)
        report = analyzer.analyze()
        self.report = report
        target_state = HandoffState(report.state)
        self._transition(target_state, "analysis_completed")
        return report

    def authorize_irreversible(self, operator_id: str, action_id: Optional[str] = None) -> Dict[str, Any]:
        analyzer = HandoffAnalyzer(self.bundle)
        operator = analyzer.operators_by_id.get(operator_id)
        if operator is None:
            raise ApprovalDenied(f"Unknown operator: {operator_id}")
        action = analyzer.actions_by_id.get(action_id) if action_id else None
        allowed, reasons = analyzer.approval_decision(operator, action)
        if not allowed:
            raise ApprovalDenied(
                f"Operator {operator_id} may not approve irreversible step"
                + (f" {action_id}" if action_id else "")
                + f": {'; '.join(reasons)}"
            )
        return {
            "allowed": True,
            "operator_id": operator_id,
            "action_id": action_id,
            "reasons": reasons,
        }


def evaluate_handoff(bundle: HandoffBundle) -> HandoffReport:
    return HandoffStateMachine(bundle).run()


def build_report_from_dict(data: Dict[str, Any]) -> HandoffReport:
    return evaluate_handoff(HandoffBundle.from_dict(data))


def evaluate_json_file(path: str) -> HandoffReport:
    return evaluate_handoff(load_bundle(path))
