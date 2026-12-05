"""Domain models and tolerant JSON parsing for the handoff state machine.

The implementation uses only the Python standard library and remains compatible
with Python 3.8.2.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class HandoffState(str, Enum):
    ACTIVE = "active"
    HANDOFF_REQUESTED = "handoff_requested"
    INVENTORY_VALIDATED = "inventory_validated"
    AWAITING_RECEIPTS = "awaiting_receipts"
    OWNERSHIP_CONFLICT = "ownership_conflict"
    ROLLBACK_PLANNED = "rollback_planned"
    HANDOFF_COMPLETE = "handoff_complete"
    BLOCKED = "blocked"


class ActionCategory(str, Enum):
    ISOLATION = "isolation"
    EVIDENCE = "evidence"
    COMMUNICATION = "communication"
    AUTOMATION = "automation"
    APPROVAL = "approval"
    OTHER = "other"


class ActionStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    WAITING_APPROVAL = "waiting_approval"
    SUSPENDED = "suspended"
    FAILED = "failed"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    ROLLED_BACK = "rolled_back"


class SeatStatus(str, Enum):
    ACTIVE = "active"
    LEAVING = "leaving"
    CLOSED = "closed"
    PENDING = "pending"


class EvidenceStatus(str, Enum):
    COLLECTED = "collected"
    IN_CUSTODY = "in_custody"
    PRESERVED = "preserved"
    TRANSFERRED = "transferred"


class TimerKind(str, Enum):
    DEADLINE = "deadline"
    AUTO_ROLLBACK = "auto_rollback"
    LEASE = "lease"
    APPROVAL_WINDOW = "approval_window"
    AUTOMATION_SCHEDULE = "automation_schedule"


class TimerState(str, Enum):
    ARMED = "armed"
    RUNNING = "running"
    PAUSED = "paused"
    FIRED = "fired"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


class ReceiptKind(str, Enum):
    HANDOFF_REQUESTED = "handoff_requested"
    HANDOFF_ACCEPTED = "handoff_accepted"
    HANDOFF_COMPLETED = "handoff_completed"
    OWNERSHIP_TRANSFERRED = "ownership_transferred"
    ACTION_ACKNOWLEDGED = "action_acknowledged"
    EVIDENCE_CUSTODY_TRANSFERRED = "evidence_custody_transferred"
    AUTOMATION_CONTROL_TRANSFERRED = "automation_control_transferred"
    APPROVAL_GRANTED = "approval_granted"
    APPROVAL_REVOKED = "approval_revoked"
    ROLLBACK_STARTED = "rollback_started"
    ROLLBACK_COMPLETED = "rollback_completed"
    TIMER_CANCELLED = "timer_cancelled"
    OTHER = "other"


class ReceiptStatus(str, Enum):
    ISSUED = "issued"
    RECEIVED = "received"
    ACCEPTED = "accepted"
    VERIFIED = "verified"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    REVOKED = "revoked"


CATEGORY_ALIASES = {
    "isolation": ActionCategory.ISOLATION,
    "isolated": ActionCategory.ISOLATION,
    "隔离": ActionCategory.ISOLATION,
    "隔离动作": ActionCategory.ISOLATION,
    "网络隔离": ActionCategory.ISOLATION,
    "evidence": ActionCategory.EVIDENCE,
    "evidence_collection": ActionCategory.EVIDENCE,
    "forensics": ActionCategory.EVIDENCE,
    "证据": ActionCategory.EVIDENCE,
    "证据采集": ActionCategory.EVIDENCE,
    "取证": ActionCategory.EVIDENCE,
    "communication": ActionCategory.COMMUNICATION,
    "communications": ActionCategory.COMMUNICATION,
    "external_communication": ActionCategory.COMMUNICATION,
    "comms": ActionCategory.COMMUNICATION,
    "外部沟通": ActionCategory.COMMUNICATION,
    "沟通": ActionCategory.COMMUNICATION,
    "通信": ActionCategory.COMMUNICATION,
    "通知": ActionCategory.COMMUNICATION,
    "automation": ActionCategory.AUTOMATION,
    "automated_action": ActionCategory.AUTOMATION,
    "自动化": ActionCategory.AUTOMATION,
    "自动执行": ActionCategory.AUTOMATION,
    "approval": ActionCategory.APPROVAL,
    "审批": ActionCategory.APPROVAL,
    "其他": ActionCategory.OTHER,
}

ACTION_STATUS_ALIASES = {
    "pending": ActionStatus.PENDING,
    "queued": ActionStatus.PENDING,
    "待处理": ActionStatus.PENDING,
    "排队": ActionStatus.PENDING,
    "running": ActionStatus.RUNNING,
    "in_progress": ActionStatus.RUNNING,
    "executing": ActionStatus.RUNNING,
    "执行中": ActionStatus.RUNNING,
    "正在执行": ActionStatus.RUNNING,
    "waiting_approval": ActionStatus.WAITING_APPROVAL,
    "awaiting_approval": ActionStatus.WAITING_APPROVAL,
    "等待批准": ActionStatus.WAITING_APPROVAL,
    "等待审批": ActionStatus.WAITING_APPROVAL,
    "suspended": ActionStatus.SUSPENDED,
    "paused": ActionStatus.SUSPENDED,
    "已暂停": ActionStatus.SUSPENDED,
    "failed": ActionStatus.FAILED,
    "error": ActionStatus.FAILED,
    "失败": ActionStatus.FAILED,
    "completed": ActionStatus.COMPLETED,
    "complete": ActionStatus.COMPLETED,
    "done": ActionStatus.COMPLETED,
    "已完成": ActionStatus.COMPLETED,
    "完成": ActionStatus.COMPLETED,
    "cancelled": ActionStatus.CANCELLED,
    "canceled": ActionStatus.CANCELLED,
    "已取消": ActionStatus.CANCELLED,
    "rolled_back": ActionStatus.ROLLED_BACK,
    "rollback": ActionStatus.ROLLED_BACK,
    "已回滚": ActionStatus.ROLLED_BACK,
}

SEAT_STATUS_ALIASES = {
    "active": SeatStatus.ACTIVE,
    "on_duty": SeatStatus.ACTIVE,
    "活跃": SeatStatus.ACTIVE,
    "在岗": SeatStatus.ACTIVE,
    "leaving": SeatStatus.LEAVING,
    "handing_over": SeatStatus.LEAVING,
    "交接中": SeatStatus.LEAVING,
    "离场": SeatStatus.LEAVING,
    "closed": SeatStatus.CLOSED,
    "inactive": SeatStatus.CLOSED,
    "已关闭": SeatStatus.CLOSED,
    "pending": SeatStatus.PENDING,
    "待激活": SeatStatus.PENDING,
}

EVIDENCE_STATUS_ALIASES = {
    "collected": EvidenceStatus.COLLECTED,
    "已采集": EvidenceStatus.COLLECTED,
    "in_custody": EvidenceStatus.IN_CUSTODY,
    "custody": EvidenceStatus.IN_CUSTODY,
    "保管中": EvidenceStatus.IN_CUSTODY,
    "preserved": EvidenceStatus.PRESERVED,
    "已保全": EvidenceStatus.PRESERVED,
    "transferred": EvidenceStatus.TRANSFERRED,
    "已移交": EvidenceStatus.TRANSFERRED,
}

TIMER_KIND_ALIASES = {
    "deadline": TimerKind.DEADLINE,
    "deadline_timer": TimerKind.DEADLINE,
    "截止时间": TimerKind.DEADLINE,
    "auto_rollback": TimerKind.AUTO_ROLLBACK,
    "automatic_rollback": TimerKind.AUTO_ROLLBACK,
    "自动回滚": TimerKind.AUTO_ROLLBACK,
    "lease": TimerKind.LEASE,
    "租约": TimerKind.LEASE,
    "approval_window": TimerKind.APPROVAL_WINDOW,
    "approval_timeout": TimerKind.APPROVAL_WINDOW,
    "批准窗口": TimerKind.APPROVAL_WINDOW,
    "automation_schedule": TimerKind.AUTOMATION_SCHEDULE,
    "schedule": TimerKind.AUTOMATION_SCHEDULE,
    "自动化计划": TimerKind.AUTOMATION_SCHEDULE,
}

TIMER_STATE_ALIASES = {
    "armed": TimerState.ARMED,
    "active": TimerState.ARMED,
    "已布防": TimerState.ARMED,
    "running": TimerState.RUNNING,
    "运行中": TimerState.RUNNING,
    "paused": TimerState.PAUSED,
    "已暂停": TimerState.PAUSED,
    "fired": TimerState.FIRED,
    "triggered": TimerState.FIRED,
    "已触发": TimerState.FIRED,
    "expired": TimerState.EXPIRED,
    "超时": TimerState.EXPIRED,
    "cancelled": TimerState.CANCELLED,
    "canceled": TimerState.CANCELLED,
    "已取消": TimerState.CANCELLED,
}

RECEIPT_KIND_ALIASES = {
    "handoff_requested": ReceiptKind.HANDOFF_REQUESTED,
    "handoff_request": ReceiptKind.HANDOFF_REQUESTED,
    "交接请求": ReceiptKind.HANDOFF_REQUESTED,
    "handoff_accepted": ReceiptKind.HANDOFF_ACCEPTED,
    "handoff_acceptance": ReceiptKind.HANDOFF_ACCEPTED,
    "交接接受": ReceiptKind.HANDOFF_ACCEPTED,
    "handoff_completed": ReceiptKind.HANDOFF_COMPLETED,
    "handoff_complete": ReceiptKind.HANDOFF_COMPLETED,
    "交接完成": ReceiptKind.HANDOFF_COMPLETED,
    "ownership_transferred": ReceiptKind.OWNERSHIP_TRANSFERRED,
    "ownership_transfer": ReceiptKind.OWNERSHIP_TRANSFERRED,
    "所有权转移": ReceiptKind.OWNERSHIP_TRANSFERRED,
    "action_acknowledged": ReceiptKind.ACTION_ACKNOWLEDGED,
    "action_acknowledgement": ReceiptKind.ACTION_ACKNOWLEDGED,
    "action_accepted": ReceiptKind.ACTION_ACKNOWLEDGED,
    "行动确认": ReceiptKind.ACTION_ACKNOWLEDGED,
    "行动回执": ReceiptKind.ACTION_ACKNOWLEDGED,
    "evidence_custody_transferred": ReceiptKind.EVIDENCE_CUSTODY_TRANSFERRED,
    "evidence_custody_transfer": ReceiptKind.EVIDENCE_CUSTODY_TRANSFERRED,
    "证据移交": ReceiptKind.EVIDENCE_CUSTODY_TRANSFERRED,
    "自动化控制权移交": ReceiptKind.AUTOMATION_CONTROL_TRANSFERRED,
    "automation_control_transferred": ReceiptKind.AUTOMATION_CONTROL_TRANSFERRED,
    "automation_transfer": ReceiptKind.AUTOMATION_CONTROL_TRANSFERRED,
    "approval_granted": ReceiptKind.APPROVAL_GRANTED,
    "approval": ReceiptKind.APPROVAL_GRANTED,
    "批准": ReceiptKind.APPROVAL_GRANTED,
    "approval_revoked": ReceiptKind.APPROVAL_REVOKED,
    "approval_revocation": ReceiptKind.APPROVAL_REVOKED,
    "批准撤销": ReceiptKind.APPROVAL_REVOKED,
    "rollback_started": ReceiptKind.ROLLBACK_STARTED,
    "rollback_start": ReceiptKind.ROLLBACK_STARTED,
    "回滚开始": ReceiptKind.ROLLBACK_STARTED,
    "rollback_completed": ReceiptKind.ROLLBACK_COMPLETED,
    "回滚完成": ReceiptKind.ROLLBACK_COMPLETED,
    "timer_cancelled": ReceiptKind.TIMER_CANCELLED,
    "timer_canceled": ReceiptKind.TIMER_CANCELLED,
    "计时器取消": ReceiptKind.TIMER_CANCELLED,
}

RECEIPT_STATUS_ALIASES = {
    "issued": ReceiptStatus.ISSUED,
    "已签发": ReceiptStatus.ISSUED,
    "received": ReceiptStatus.RECEIVED,
    "已收到": ReceiptStatus.RECEIVED,
    "accepted": ReceiptStatus.ACCEPTED,
    "accepted": ReceiptStatus.ACCEPTED,
    "已接受": ReceiptStatus.ACCEPTED,
    "verified": ReceiptStatus.VERIFIED,
    "已核验": ReceiptStatus.VERIFIED,
    "confirmed": ReceiptStatus.CONFIRMED,
    "已确认": ReceiptStatus.CONFIRMED,
    "rejected": ReceiptStatus.REJECTED,
    "已拒绝": ReceiptStatus.REJECTED,
    "revoked": ReceiptStatus.REVOKED,
    "已撤销": ReceiptStatus.REVOKED,
}

ROLE_ALIASES = {
    "incident_commander": "incident_commander",
    "incident commander": "incident_commander",
    "commander": "incident_commander",
    "command": "incident_commander",
    "ic": "incident_commander",
    "事故指挥": "incident_commander",
    "事故指挥官": "incident_commander",
    "事故负责人": "incident_commander",
    "指挥席负责人": "incident_commander",
    "指挥官": "incident_commander",
    "deputy_commander": "deputy_commander",
    "deputy commander": "deputy_commander",
    "副指挥": "deputy_commander",
    "isolation_lead": "isolation_lead",
    "isolation lead": "isolation_lead",
    "isolation_engineer": "isolation_lead",
    "隔离负责人": "isolation_lead",
    "隔离工程师": "isolation_lead",
    "隔离": "isolation_lead",
    "evidence_lead": "evidence_lead",
    "evidence lead": "evidence_lead",
    "evidence_collector": "evidence_lead",
    "证据负责人": "evidence_lead",
    "证据采集者": "evidence_lead",
    "证据": "evidence_lead",
    "取证": "evidence_lead",
    "communications_lead": "communications_lead",
    "communication_lead": "communications_lead",
    "comms_lead": "communications_lead",
    "外部沟通负责人": "communications_lead",
    "沟通负责人": "communications_lead",
    "外部沟通": "communications_lead",
    "沟通": "communications_lead",
    "automation_operator": "automation_operator",
    "automation owner": "automation_operator",
    "自动化操作员": "automation_operator",
    "自动化负责人": "automation_operator",
    "observer": "observer",
    "observer_role": "observer",
    "观察者": "observer",
    "观察员": "observer",
    "approver": "approver",
    "approval_owner": "approver",
    "审批人": "approver",
    "批准人": "approver",
}


def parse_time(value: Any) -> Optional[datetime]:
    """Parse ISO-8601 timestamps, epoch seconds, or date-only values."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            parsed = datetime.strptime(text, "%Y-%m-%d")
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _pick(data: Any, *keys: str, default: Any = None) -> Any:
    if not isinstance(data, dict):
        return default
    for key in keys:
        if key in data and data[key] is not None:
            return data[key]
    return default


def as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    return [value]


def parse_bool(value: Any, default: Optional[bool] = None) -> Optional[bool]:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in {"true", "1", "yes", "y", "on", "是", "允许", "可", "需要"}:
        return True
    if text in {"false", "0", "no", "n", "off", "否", "禁止", "不可", "不需要"}:
        return False
    return default


def parse_enum(value: Any, enum_cls: type, aliases: Optional[Dict[str, Enum]] = None,
               default: Optional[Enum] = None) -> Optional[Enum]:
    if isinstance(value, enum_cls):
        return value
    if value is None:
        return default
    text = str(value).strip()
    if not text:
        return default
    lowered = text.lower()
    for member in enum_cls:
        if member.value == lowered or member.name.lower() == lowered:
            return member
    if aliases:
        mapped = aliases.get(text) or aliases.get(lowered)
        if mapped is not None:
            return mapped
    return default


def normalize_roles(value: Any) -> List[str]:
    roles: List[str] = []
    for raw_role in as_list(value):
        text = str(raw_role).strip()
        if not text:
            continue
        canonical = ROLE_ALIASES.get(text) or ROLE_ALIASES.get(text.lower())
        if canonical is None:
            canonical = text.lower().replace("-", "_").replace(" ", "_")
        if canonical not in roles:
            roles.append(canonical)
    return roles


def optional_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def optional_float(value: Any) -> Optional[float]:
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


@dataclass
class CommandSeat:
    id: str
    name: str = ""
    holder_id: Optional[str] = None
    status: SeatStatus = SeatStatus.ACTIVE
    role: Optional[str] = None

    def __post_init__(self) -> None:
        self.status = parse_enum(self.status, SeatStatus, SEAT_STATUS_ALIASES, SeatStatus.ACTIVE)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CommandSeat":
        return cls(
            id=str(_pick(data, "id", "seat_id", "command_seat_id", "编号", "席位ID", default="")),
            name=str(_pick(data, "name", "seat_name", "title", "名称", "席位名称", default="")),
            holder_id=optional_text(_pick(data, "holder_id", "current_holder_id", "operator_id",
                                           "current_operator", "holder", "持有人", "当前操作者")),
            status=parse_enum(_pick(data, "status", "state", "状态"), SeatStatus,
                              SEAT_STATUS_ALIASES, SeatStatus.ACTIVE),
            role=optional_text(_pick(data, "role", "seat_role", "角色")),
        )


@dataclass
class Operator:
    id: str
    name: str = ""
    seat_id: Optional[str] = None
    roles: List[str] = field(default_factory=list)
    active: bool = True
    can_approve_irreversible: Optional[bool] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.roles = normalize_roles(self.roles)
        if self.can_approve_irreversible is not None:
            self.can_approve_irreversible = bool(self.can_approve_irreversible)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Operator":
        approval = _pick(data, "can_approve_irreversible", "irreversible_approval_allowed",
                         "approval_authority", "can_approve", "可批准不可逆步骤", "审批权限")
        active = parse_bool(_pick(data, "active", "is_active", "enabled", "在职", "活跃"), True)
        return cls(
            id=str(_pick(data, "id", "operator_id", "person_id", "编号", "操作者ID", default="")),
            name=str(_pick(data, "name", "operator_name", "display_name", "姓名", "名称", default="")),
            seat_id=optional_text(_pick(data, "seat_id", "command_seat_id", "seat", "席位", "所属指挥席")),
            roles=normalize_roles(_pick(data, "roles", "role", "operator_roles", "角色", "职务")),
            active=bool(active),
            can_approve_irreversible=parse_bool(approval),
            metadata=dict(_pick(data, "metadata", "details", "extra", default={}) or {}),
        )


@dataclass
class Action:
    id: str
    category: ActionCategory = ActionCategory.OTHER
    title: str = ""
    status: ActionStatus = ActionStatus.PENDING
    owner_id: Optional[str] = None
    seat_id: Optional[str] = None
    automation_id: Optional[str] = None
    reversible: bool = True
    irreversible: bool = False
    critical: bool = False
    requires_approval: bool = False
    approver_ids: List[str] = field(default_factory=list)
    depends_on: List[str] = field(default_factory=list)
    receipt_ids: List[str] = field(default_factory=list)
    started_at: Optional[str] = None
    deadline_at: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.category = parse_enum(self.category, ActionCategory, CATEGORY_ALIASES,
                                   ActionCategory.OTHER)
        self.status = parse_enum(self.status, ActionStatus, ACTION_STATUS_ALIASES,
                                 ActionStatus.PENDING)
        self.approver_ids = [str(item) for item in as_list(self.approver_ids)]
        self.depends_on = [str(item) for item in as_list(self.depends_on)]
        self.receipt_ids = [str(item) for item in as_list(self.receipt_ids)]
        # Safety-biased normalization: an action that is not reversible is irreversible.
        if self.irreversible or not self.reversible:
            self.irreversible = True
            self.reversible = False

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Action":
        reversible = parse_bool(_pick(data, "reversible", "is_reversible", "可逆"), True)
        irreversible = parse_bool(
            _pick(data, "irreversible", "is_irreversible", "不可逆"), False)
        critical = parse_bool(_pick(data, "critical", "is_critical", "关键", "重要"), False)
        requires_approval = parse_bool(
            _pick(data, "requires_approval", "needs_approval", "需要批准", "需要审批"), False)
        return cls(
            id=str(_pick(data, "id", "action_id", "task_id", "编号", "行动ID", default="")),
            category=parse_enum(_pick(data, "category", "type", "action_type", "类别", "类型"),
                                ActionCategory, CATEGORY_ALIASES, ActionCategory.OTHER),
            title=str(_pick(data, "title", "name", "summary", "标题", "名称", default="")),
            status=parse_enum(_pick(data, "status", "state", "状态"), ActionStatus,
                              ACTION_STATUS_ALIASES, ActionStatus.PENDING),
            owner_id=optional_text(_pick(data, "owner_id", "owner", "operator_id",
                                         "responsible_operator", "assignee", "负责人", "操作者")),
            seat_id=optional_text(_pick(data, "seat_id", "command_seat_id", "seat", "席位", "指挥席")),
            automation_id=optional_text(_pick(data, "automation_id", "automation",
                                               "automation_ref", "自动化ID", "自动化")),
            reversible=bool(reversible),
            irreversible=bool(irreversible),
            critical=bool(critical),
            requires_approval=bool(requires_approval),
            approver_ids=[str(item) for item in as_list(_pick(
                data, "approver_ids", "approvers", "approval_operator_ids", "approval_operators",
                "批准人", "审批人"))],
            depends_on=[str(item) for item in as_list(_pick(
                data, "depends_on", "dependencies", "depends_on_ids", "prerequisites", "依赖"))],
            receipt_ids=[str(item) for item in as_list(_pick(
                data, "receipt_ids", "receipts", "回执ID", "回执"))],
            started_at=_pick(data, "started_at", "start_time", "开始时间"),
            deadline_at=_pick(data, "deadline_at", "deadline", "due_at", "截止时间"),
            metadata=dict(_pick(data, "metadata", "details", "extra", default={}) or {}),
        )


@dataclass
class Evidence:
    id: str
    action_id: Optional[str] = None
    collector_id: Optional[str] = None
    custodian_id: Optional[str] = None
    status: EvidenceStatus = EvidenceStatus.COLLECTED
    preserved: bool = True
    location: Optional[str] = None
    chain_of_custody: List[Dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.status = parse_enum(self.status, EvidenceStatus, EVIDENCE_STATUS_ALIASES,
                                 EvidenceStatus.COLLECTED)
        self.chain_of_custody = list(self.chain_of_custody or [])

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Evidence":
        preserved = parse_bool(_pick(data, "preserved", "is_preserved", "已保全"), True)
        return cls(
            id=str(_pick(data, "id", "evidence_id", "artifact_id", "编号", "证据ID", default="")),
            action_id=optional_text(_pick(data, "action_id", "linked_action_id", "action", "行动", "关联行动")),
            collector_id=optional_text(_pick(data, "collector_id", "collected_by", "collector",
                                              "采集者", "收集人")),
            custodian_id=optional_text(_pick(data, "custodian_id", "custodian", "custody_owner",
                                              "保管人", "持有人")),
            status=parse_enum(_pick(data, "status", "state", "状态"), EvidenceStatus,
                              EVIDENCE_STATUS_ALIASES, EvidenceStatus.COLLECTED),
            preserved=bool(preserved),
            location=optional_text(_pick(data, "location", "storage", "path", "位置", "存储位置")),
            chain_of_custody=list(_pick(data, "chain_of_custody", "custody_chain", "chain",
                                         "保管链", default=[]) or []),
        )


@dataclass
class IncidentPhase:
    id: str = "unknown"
    name: str = "Unspecified"
    order: int = 0
    active: bool = True
    allow_irreversible: bool = False
    isolation_required: bool = True
    allowed_categories: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "IncidentPhase":
        allow = parse_bool(_pick(data, "allow_irreversible", "irreversible_allowed",
                                 "allows_irreversible", "允许不可逆步骤"), False)
        isolation_required = parse_bool(
            _pick(data, "isolation_required", "requires_isolation", "需要隔离"), True)
        order_value = _pick(data, "order", "sequence", "顺序", default=0)
        try:
            order = int(order_value)
        except (TypeError, ValueError):
            order = 0
        active = parse_bool(_pick(data, "active", "current", "is_active", "当前", "活跃"), True)
        return cls(
            id=str(_pick(data, "id", "phase_id", "stage", "编号", "阶段ID", default="unknown")),
            name=str(_pick(data, "name", "phase_name", "title", "名称", "阶段名称", default="Unspecified")),
            order=order,
            active=bool(active),
            allow_irreversible=bool(allow),
            isolation_required=bool(isolation_required),
            allowed_categories=[str(item) for item in as_list(_pick(
                data, "allowed_categories", "categories", "允许类别"))],
        )


@dataclass
class Timer:
    id: str
    target_id: Optional[str] = None
    target_type: Optional[str] = None
    action_id: Optional[str] = None
    kind: TimerKind = TimerKind.DEADLINE
    state: TimerState = TimerState.ARMED
    expires_at: Optional[str] = None
    duration_seconds: Optional[float] = None
    remaining_seconds: Optional[float] = None
    owner_id: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.kind = parse_enum(self.kind, TimerKind, TIMER_KIND_ALIASES, TimerKind.DEADLINE)
        self.state = parse_enum(self.state, TimerState, TIMER_STATE_ALIASES, TimerState.ARMED)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Timer":
        return cls(
            id=str(_pick(data, "id", "timer_id", "编号", "计时器ID", default="")),
            target_id=optional_text(_pick(data, "target_id", "target", "automation_id",
                                          "action_id_target", "目标")),
            target_type=optional_text(_pick(data, "target_type", "target_kind", "目标类型")),
            action_id=optional_text(_pick(data, "action_id", "linked_action_id", "action", "关联行动")),
            kind=parse_enum(_pick(data, "kind", "type", "timer_type", "类型"), TimerKind,
                            TIMER_KIND_ALIASES, TimerKind.DEADLINE),
            state=parse_enum(_pick(data, "state", "status", "状态"), TimerState,
                             TIMER_STATE_ALIASES, TimerState.ARMED),
            expires_at=_pick(data, "expires_at", "expiry", "deadline_at", "到期时间"),
            duration_seconds=optional_float(_pick(data, "duration_seconds", "duration", "时长秒")),
            remaining_seconds=optional_float(_pick(data, "remaining_seconds", "remaining", "剩余秒")),
            owner_id=optional_text(_pick(data, "owner_id", "owner", "operator_id", "负责人", "所有者")),
            metadata=dict(_pick(data, "metadata", "details", "extra", default={}) or {}),
        )


@dataclass
class Receipt:
    id: str
    kind: ReceiptKind = ReceiptKind.OTHER
    at: Optional[str] = None
    operator_id: Optional[str] = None
    seat_id: Optional[str] = None
    target_type: Optional[str] = None
    target_id: Optional[str] = None
    from_operator_id: Optional[str] = None
    to_operator_id: Optional[str] = None
    status: ReceiptStatus = ReceiptStatus.ISSUED
    details: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.kind = parse_enum(self.kind, ReceiptKind, RECEIPT_KIND_ALIASES, ReceiptKind.OTHER)
        self.status = parse_enum(self.status, ReceiptStatus, RECEIPT_STATUS_ALIASES,
                                 ReceiptStatus.ISSUED)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Receipt":
        return cls(
            id=str(_pick(data, "id", "receipt_id", "回执编号", "编号", default="")),
            kind=parse_enum(_pick(data, "kind", "type", "receipt_type", "类型"), ReceiptKind,
                            RECEIPT_KIND_ALIASES, ReceiptKind.OTHER),
            at=_pick(data, "at", "timestamp", "issued_at", "time", "时间", "回执时间"),
            operator_id=optional_text(_pick(data, "operator_id", "actor_id", "issued_by",
                                            "operator", "操作者", "签发人")),
            seat_id=optional_text(_pick(data, "seat_id", "command_seat_id", "seat", "席位")),
            target_type=optional_text(_pick(data, "target_type", "object_type", "目标类型")),
            target_id=optional_text(_pick(data, "target_id", "target", "object_id", "目标", "目标ID")),
            from_operator_id=optional_text(_pick(data, "from_operator_id", "from",
                                                  "source_operator_id", "from_owner", "交出者")),
            to_operator_id=optional_text(_pick(data, "to_operator_id", "to",
                                               "destination_operator_id", "to_owner", "接收者")),
            status=parse_enum(_pick(data, "status", "state", "状态"), ReceiptStatus,
                              RECEIPT_STATUS_ALIASES, ReceiptStatus.ISSUED),
            details=dict(_pick(data, "details", "metadata", "payload", "详情", default={}) or {}),
        )


@dataclass
class HandoffRequest:
    id: str = "handoff"
    from_seat_id: str = ""
    to_seat_id: str = ""
    at: Optional[str] = None
    phase_id: Optional[str] = None
    reason: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any], parent: Optional[Dict[str, Any]] = None) -> "HandoffRequest":
        data = data or {}
        parent = parent or {}

        def pick(*keys: str) -> Any:
            return _pick(data, *keys) or _pick(parent, *keys)

        return cls(
            id=str(pick("id", "handoff_id", "handoff", "交接编号", "编号") or "handoff"),
            from_seat_id=str(pick("from_seat_id", "from_seat", "source_seat_id",
                                  "outgoing_seat_id", "from_command_seat", "from",
                                  "source_command_seat", "交出席", "原指挥席") or ""),
            to_seat_id=str(pick("to_seat_id", "to_seat", "destination_seat_id",
                                "incoming_seat_id", "to_command_seat", "to",
                                "target_command_seat", "接收席", "新指挥席") or ""),
            at=pick("at", "timestamp", "handoff_at", "time", "交接时间", "时间"),
            phase_id=optional_text(pick("phase_id", "incident_phase_id", "current_phase_id",
                                        "phase", "事故阶段")),
            reason=optional_text(pick("reason", "notes", "备注", "原因")),
        )


@dataclass
class HandoffBundle:
    request: HandoffRequest
    seats: List[CommandSeat] = field(default_factory=list)
    operators: List[Operator] = field(default_factory=list)
    actions: List[Action] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    phases: List[IncidentPhase] = field(default_factory=list)
    timers: List[Timer] = field(default_factory=list)
    receipts: List[Receipt] = field(default_factory=list)
    now: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "HandoffBundle":
        if not isinstance(data, dict):
            raise ValueError("Handoff input must be a JSON object")

        handoff_data = _pick(data, "handoff", "handoff_request", "handoff_request", "交接", default={})
        if not isinstance(handoff_data, dict):
            handoff_data = {}
        request = HandoffRequest.from_dict(handoff_data, data)

        def parse_items(key_names: tuple, parser: Any) -> List[Any]:
            raw_items = as_list(_pick(data, *key_names, default=[]))
            return [parser(item) for item in raw_items if isinstance(item, dict)]

        return cls(
            request=request,
            seats=parse_items(("seats", "command_seats", "command_seat", "指挥席", "席位"),
                              CommandSeat.from_dict),
            operators=parse_items(("operators", "operator", "people", "操作者", "人员"),
                                  Operator.from_dict),
            actions=parse_items(("actions", "action", "tasks", "行动", "动作"),
                                Action.from_dict),
            evidence=parse_items(("evidence", "evidence_items", "artifacts", "证据", "物证"),
                                 Evidence.from_dict),
            phases=parse_items(("phases", "incident_phases", "phase_list", "事故阶段列表",
                                "事故阶段", "phase", "incident_phase"),
                               IncidentPhase.from_dict),
            timers=parse_items(("timers", "timer", "计时", "计时器"), Timer.from_dict),
            receipts=parse_items(("receipts", "receipt", "acknowledgements", "回执", "收据"),
                                 Receipt.from_dict),
            now=optional_text(_pick(data, "now", "evaluated_at", "current_time", "评估时间", "当前时间")),
        )


def load_bundle(path: str) -> HandoffBundle:
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    return HandoffBundle.from_dict(data)
