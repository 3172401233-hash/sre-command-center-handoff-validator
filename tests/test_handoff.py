import json
import subprocess
import sys
import unittest
from pathlib import Path

from handoff_validator.engine import (
    ApprovalDenied,
    HandoffError,
    HandoffStateMachine,
    evaluate_handoff,
)
from handoff_validator.models import HandoffBundle, HandoffState, load_bundle


ROOT = Path(__file__).resolve().parents[1]
SAMPLE_PATH = ROOT / "examples" / "sample_handoff.json"


def sample_report():
    bundle = load_bundle(str(SAMPLE_PATH))
    return HandoffStateMachine(bundle).run()


class SampleScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = load_bundle(str(SAMPLE_PATH))
        cls.machine = HandoffStateMachine(cls.bundle)
        cls.report = cls.machine.run()

    def test_report_shape_and_status(self):
        data = self.report.to_dict()
        for key in (
            "status",
            "state",
            "ownership",
            "conflicting_ownership",
            "unhanded_actions",
            "rollback_order",
            "safety_checks",
        ):
            self.assertIn(key, data)
        self.assertEqual(self.report.status, "rollback_required")
        self.assertEqual(self.report.state, HandoffState.ROLLBACK_PLANNED.value)
        json.dumps(data, ensure_ascii=False)

    def test_three_workstreams_have_distinct_ownership(self):
        records = {
            (record.target_type, record.target_id): record
            for record in self.report.ownership
        }

        evidence_action = records[("action", "ACT-COLLECT-DISK")]
        self.assertEqual(evidence_action.effective_owner_id, "OP-EDDIE")
        self.assertEqual(evidence_action.ownership_state, "transferred")
        self.assertTrue(evidence_action.handed_over)

        evidence = records[("evidence", "EV-DISK-01")]
        self.assertEqual(evidence.effective_owner_id, "OP-EDDIE")
        self.assertEqual(evidence.ownership_state, "transferred")

        isolation = records[("action", "ACT-ISOLATE-DB")]
        self.assertEqual(isolation.effective_owner_id, "OP-DAN")
        self.assertEqual(isolation.recommended_owner_id, "OP-IRA")
        self.assertEqual(isolation.ownership_state, "retained_by_old_command")
        self.assertFalse(isolation.handed_over)

        communication = records[("action", "ACT-NOTIFY-CUSTOMERS")]
        self.assertEqual(communication.recommended_owner_id, "OP-FAY")
        self.assertEqual(communication.effective_owner_id, "OP-FINN")

        legacy_automation = records[("automation", "AUTO-FAILOVER-OLD")]
        self.assertEqual(legacy_automation.effective_owner_id, "OP-ALICE")
        self.assertEqual(legacy_automation.ownership_state, "legacy_control")

    def test_conflicting_ownership_is_reported(self):
        by_id = {conflict.id: conflict for conflict in self.report.conflicting_ownership}
        self.assertIn("CONF-COMMAND-SEAT", by_id)
        self.assertEqual(
            by_id["CONF-COMMAND-SEAT"].conflict_type,
            "command_seat_dual_ownership",
        )
        self.assertIn(
            "CONF-APPROVAL-ACT-NOTIFY-CUSTOMERS-OP-BOB",
            by_id,
        )
        self.assertEqual(
            by_id["CONF-APPROVAL-ACT-NOTIFY-CUSTOMERS-OP-BOB"].severity,
            "critical",
        )
        self.assertIn("CONF-AUTO-AUTO-FAILOVER-OLD", by_id)
        self.assertIn("CONF-AUTO-AUTO-ISOLATE-DB", by_id)

        approval_conflict = by_id["CONF-APPROVAL-ACT-NOTIFY-CUSTOMERS-OP-BOB"]
        self.assertIn("OP-BOB", approval_conflict.owners)
        self.assertIn("OP-GRACE", approval_conflict.owners)

    def test_unhanded_actions_exclude_transferred_evidence(self):
        unhanded_ids = {item.action_id for item in self.report.unhanded_actions}
        self.assertEqual(
            unhanded_ids,
            {"ACT-ISOLATE-DB", "ACT-LEGACY-FAILOVER", "ACT-NOTIFY-CUSTOMERS"},
        )
        isolation = next(
            item for item in self.report.unhanded_actions if item.action_id == "ACT-ISOLATE-DB"
        )
        self.assertTrue(isolation.critical)
        self.assertIn("automation_control_not_transferred", isolation.reasons)
        self.assertIn("action_acknowledged", isolation.required_receipts)

    def test_rollback_order_preserves_isolation_and_revokes_stale_power(self):
        steps = {step.step_id: step for step in self.report.rollback_order}
        orders = {step.step_id: step.order for step in self.report.rollback_order}

        preserve_id = "RB-PRESERVE-ISOLATION-ACT-ISOLATE-DB"
        cancel_window_id = "RB-TIMER-TMR-FAILOVER-WINDOW"
        revoke_bob_id = "RB-REVOKE-APPROVAL-OP-BOB"
        rollback_failover_id = "RB-ROLLBACK-ACTION-ACT-LEGACY-FAILOVER"

        self.assertIn(preserve_id, steps)
        self.assertIn(cancel_window_id, steps)
        self.assertEqual(steps[cancel_window_id].mode, "cancel")
        self.assertIn(revoke_bob_id, steps)
        self.assertIn(rollback_failover_id, steps)
        self.assertLess(orders[preserve_id], orders[rollback_failover_id])
        self.assertTrue(self.report.safety_checks["isolation_rollback_after_preservation"])
        self.assertEqual(
            self.report.safety_checks["incomplete_isolation_ids"],
            ["ACT-ISOLATE-DB"],
        )
        self.assertFalse(self.report.safety_checks["notification_sent"])
        self.assertEqual(self.report.safety_checks["external_network_calls"], 0)

        for step in self.report.rollback_order:
            if step.target_id == "ACT-ISOLATE-DB":
                self.assertNotIn(step.mode, {"cancel", "terminate"})

    def test_old_observer_and_released_old_commander_are_denied(self):
        with self.assertRaises(ApprovalDenied):
            self.machine.authorize_irreversible("OP-BOB", "ACT-NOTIFY-CUSTOMERS")

        with self.assertRaises(ApprovalDenied):
            self.machine.authorize_irreversible("OP-ALICE", "ACT-NOTIFY-CUSTOMERS")

        decision = self.machine.authorize_irreversible("OP-GRACE", "ACT-NOTIFY-CUSTOMERS")
        self.assertTrue(decision["allowed"])

    def test_state_machine_history_records_analysis_path(self):
        states = [entry["to"] for entry in self.machine.history]
        self.assertIn(HandoffState.HANDOFF_REQUESTED.value, states)
        self.assertIn(HandoffState.INVENTORY_VALIDATED.value, states)
        self.assertEqual(states[-1], HandoffState.ROLLBACK_PLANNED.value)

    def test_invalid_direct_transition_is_rejected(self):
        machine = HandoffStateMachine(self.bundle)
        with self.assertRaises(HandoffError):
            machine._transition(HandoffState.HANDOFF_COMPLETE, "invalid_shortcut")


class DependencyRollbackOrderTests(unittest.TestCase):
    def test_dependent_actions_roll_back_before_prerequisites_after_preservation(self):
        data = {
            "handoff": {
                "id": "HO-ORDER",
                "from_seat_id": "SEAT-OLD",
                "to_seat_id": "SEAT-NEW",
                "at": "2026-12-06T10:00:00+08:00",
                "phase_id": "PHASE-OK",
            },
            "now": "2026-12-06T10:05:00+08:00",
            "seats": [
                {"id": "SEAT-OLD", "name": "Old", "holder_id": "OP-OLD-CMD", "status": "active"},
                {"id": "SEAT-NEW", "name": "New", "holder_id": "OP-NEW-CMD", "status": "active"},
            ],
            "operators": [
                {"id": "OP-OLD-CMD", "seat_id": "SEAT-OLD", "roles": ["incident_commander"]},
                {"id": "OP-NEW-CMD", "seat_id": "SEAT-NEW", "roles": ["incident_commander"]},
                {"id": "OP-ISO-OLD", "seat_id": "SEAT-OLD", "roles": ["isolation_lead"]},
                {"id": "OP-ISO-NEW", "seat_id": "SEAT-NEW", "roles": ["isolation_lead"]},
                {"id": "OP-DEP-OLD", "seat_id": "SEAT-OLD", "roles": ["automation_operator"]},
            ],
            "phases": [{"id": "PHASE-OK", "name": "Containment", "allow_irreversible": True}],
            "actions": [
                {
                    "id": "ACT-ISO",
                    "category": "isolation",
                    "status": "running",
                    "owner_id": "OP-ISO-OLD",
                    "seat_id": "SEAT-OLD",
                    "critical": True,
                    "metadata": {"rollback_required": True},
                },
                {
                    "id": "ACT-DEP",
                    "category": "automation",
                    "status": "running",
                    "owner_id": "OP-DEP-OLD",
                    "seat_id": "SEAT-OLD",
                    "depends_on": ["ACT-ISO"],
                    "metadata": {"rollback_required": True},
                },
            ],
            "receipts": [
                {
                    "id": "R-ACCEPT",
                    "kind": "handoff_accepted",
                    "target_id": "HO-ORDER",
                    "seat_id": "SEAT-NEW",
                    "operator_id": "OP-NEW-CMD",
                    "status": "accepted",
                },
                {
                    "id": "R-COMPLETE",
                    "kind": "handoff_completed",
                    "target_id": "HO-ORDER",
                    "seat_id": "SEAT-OLD",
                    "operator_id": "OP-OLD-CMD",
                    "status": "verified",
                },
            ],
        }
        report = evaluate_handoff(HandoffBundle.from_dict(data))
        orders = {step.step_id: step.order for step in report.rollback_order}

        preserve_iso = "RB-PRESERVE-ISOLATION-ACT-ISO"
        rollback_dep = "RB-ROLLBACK-ACTION-ACT-DEP"
        rollback_iso = "RB-ROLLBACK-ACTION-ACT-ISO"

        self.assertLess(orders[preserve_iso], orders[rollback_iso])
        self.assertLess(orders[rollback_dep], orders[rollback_iso])

        iso_rollback = next(
            step for step in report.rollback_order if step.step_id == rollback_iso
        )
        self.assertIn(rollback_dep, iso_rollback.depends_on)
        self.assertIn(preserve_iso, iso_rollback.depends_on)
        self.assertTrue(report.safety_checks["isolation_rollback_after_preservation"])


class ObserverGuardTests(unittest.TestCase):
    def test_observer_with_stale_approval_flag_is_blocked(self):
        data = {
            "handoff": {
                "id": "HO-OBS",
                "from_seat_id": "SEAT-OLD",
                "to_seat_id": "SEAT-NEW",
                "phase_id": "PHASE-X",
            },
            "seats": [
                {"id": "SEAT-OLD", "holder_id": "OP-OLD", "status": "active"},
                {"id": "SEAT-NEW", "holder_id": "OP-NEW", "status": "active"},
            ],
            "operators": [
                {"id": "OP-OLD", "seat_id": "SEAT-OLD", "roles": ["incident_commander"]},
                {"id": "OP-NEW", "seat_id": "SEAT-NEW", "roles": ["incident_commander"]},
                {
                    "id": "OP-OBS",
                    "seat_id": "SEAT-OLD",
                    "roles": ["observer", "approver"],
                    "can_approve_irreversible": True,
                },
            ],
            "phases": [{"id": "PHASE-X", "allow_irreversible": True}],
            "actions": [
                {
                    "id": "ACT-IRREVERSIBLE",
                    "category": "approval",
                    "status": "waiting_approval",
                    "owner_id": "OP-OLD",
                    "irreversible": True,
                    "approver_ids": ["OP-OBS"],
                }
            ],
            "receipts": [],
        }
        machine = HandoffStateMachine(HandoffBundle.from_dict(data))
        report = machine.run()
        conflict_types = {conflict.conflict_type for conflict in report.conflicting_ownership}
        self.assertIn("irreversible_approval_authority", conflict_types)
        with self.assertRaises(ApprovalDenied):
            machine.authorize_irreversible("OP-OBS", "ACT-IRREVERSIBLE")


class CleanHandoffTests(unittest.TestCase):
    def test_completed_inventory_with_receipts_has_no_rollback(self):
        data = {
            "handoff": {
                "id": "HO-CLEAN",
                "from_seat_id": "SEAT-OLD",
                "to_seat_id": "SEAT-NEW",
                "phase_id": "PHASE-X",
            },
            "seats": [
                {"id": "SEAT-OLD", "holder_id": "OP-OLD", "status": "closed"},
                {"id": "SEAT-NEW", "holder_id": "OP-NEW", "status": "active"},
            ],
            "operators": [
                {"id": "OP-OLD", "seat_id": "SEAT-OLD", "roles": ["incident_commander"]},
                {"id": "OP-NEW", "seat_id": "SEAT-NEW", "roles": ["incident_commander"]},
            ],
            "phases": [{"id": "PHASE-X", "allow_irreversible": True}],
            "actions": [
                {"id": "ACT-DONE", "category": "other", "status": "completed", "owner_id": "OP-OLD"}
            ],
            "receipts": [
                {"id": "R-ACCEPT", "kind": "handoff_accepted", "target_id": "HO-CLEAN",
                 "seat_id": "SEAT-NEW", "operator_id": "OP-NEW", "status": "accepted"},
                {"id": "R-COMPLETE", "kind": "handoff_completed", "target_id": "HO-CLEAN",
                 "seat_id": "SEAT-OLD", "operator_id": "OP-OLD", "status": "verified"},
            ],
        }
        report = evaluate_handoff(HandoffBundle.from_dict(data))
        self.assertEqual(report.status, "handoff_complete")
        self.assertEqual(report.state, HandoffState.HANDOFF_COMPLETE.value)
        self.assertEqual(report.unhanded_actions, [])
        self.assertEqual(report.rollback_order, [])
        self.assertEqual(report.errors, [])


class ChineseInputTests(unittest.TestCase):
    def test_chinese_top_level_and_field_aliases_parse(self):
        data = {
            "交接": {
                "id": "HO-CN",
                "交出席": "OLD",
                "新指挥席": "NEW",
                "交接时间": "2026-12-06T10:00:00+08:00",
            },
            "指挥席": [
                {"id": "OLD", "名称": "旧指挥席", "持有人": "OLD_CMD", "状态": "在岗"},
                {"id": "NEW", "名称": "新指挥席", "持有人": "NEW_CMD", "状态": "活跃"},
            ],
            "操作者": [
                {"id": "OLD_CMD", "姓名": "旧指挥", "席位": "OLD", "角色": ["事故负责人"]},
                {"id": "NEW_CMD", "姓名": "新指挥", "席位": "NEW", "角色": ["事故指挥官"]},
                {"id": "ISO", "姓名": "隔离工程师", "席位": "OLD", "角色": ["隔离"]},
                {"id": "ISO_NEW", "姓名": "新隔离负责人", "席位": "NEW", "角色": ["隔离负责人"]},
            ],
            "行动": [
                {
                    "id": "ACT-CN-ISO",
                    "类别": "隔离",
                    "标题": "隔离数据库",
                    "状态": "执行中",
                    "负责人": "ISO",
                    "席位": "OLD",
                }
            ],
            "证据": [],
            "事故阶段": {"id": "P-CN", "名称": "遏制", "允许不可逆步骤": True},
            "计时器": [],
            "回执": [],
            "当前时间": "2026-12-06T10:05:00+08:00",
        }
        report = evaluate_handoff(HandoffBundle.from_dict(data))
        self.assertEqual(report.summary["actions"], 1)
        self.assertEqual(report.unhanded_actions[0].action_id, "ACT-CN-ISO")
        self.assertEqual(report.unhanded_actions[0].category, "isolation")
        self.assertEqual(report.safety_checks["incomplete_isolation_ids"], ["ACT-CN-ISO"])
        self.assertTrue(any(
            conflict.conflict_type == "command_seat_dual_ownership"
            for conflict in report.conflicting_ownership
        ))


class CliTests(unittest.TestCase):
    def test_cli_writes_json_report(self):
        completed = subprocess.run(
            [sys.executable, "-m", "handoff_validator", str(SAMPLE_PATH)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["status"], "rollback_required")
        self.assertIn("rollback_order", payload)


if __name__ == "__main__":
    unittest.main()
