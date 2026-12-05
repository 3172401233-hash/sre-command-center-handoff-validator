# SRE Command Center Handoff Validator

事故指挥席交接状态机。它把指挥席、操作者、行动、证据、事故阶段、计时器和回执
合并为一次可审计的交接计算，输出交接后的所有权、冲突所有权、未交接行动和
依赖安全的回滚顺序。

本项目只使用 Python 标准库，语法和类型写法面向 **Python 3.8.2+**；当前环境也可
直接运行。

## 核心安全规则

- 仅转移事故负责人不会完成工作流交接；每个执行中的隔离、证据采集、外部沟通和
  自动化都必须有对应所有权与回执。
- 未完成的隔离动作不会被取消或丢弃；回滚规划会先生成隔离状态检查点和保全步骤，
  再处理控制撤销或反向回滚。
- 观察者、已释放的旧指挥，以及被撤销权限的操作者，不能批准不可逆步骤；
  `HandoffStateMachine.authorize_irreversible()` 会直接抛出 `ApprovalDenied`。
- 仍由旧指挥侧持有的运行中自动化、批准窗口和计时器会进入冲突与回滚清单。
- 回滚候选按原始依赖的逆序排列：后执行的依赖动作先回滚，前置动作后回滚。

## 运行测试

```bash
python -m unittest
```

测试覆盖示例事故、三类操作者工作流、旧观察者授权拒绝、隔离保全优先、反向依赖
回滚、中文 JSON 别名、CLI JSON 输出和干净交接路径。

## 命令行使用

运行内置示例并输出 JSON 报告：

```bash
python -m handoff_validator examples/sample_handoff.json
```

也可以从标准输入读取或写入文件：

```bash
cat examples/sample_handoff.json | python -m handoff_validator
python -m handoff_validator examples/sample_handoff.json --output /tmp/handoff-report.json
python handoff_state_machine.py examples/sample_handoff.json
```

默认即使发现阻塞问题也返回退出码 `0`，因为它是报告/规划工具。需要在交接未完成时
返回非零状态，可使用：

```bash
python -m handoff_validator examples/sample_handoff.json --fail-on-blocked
```

## 输入结构

输入是一个 JSON 对象，顶层支持英文键，也兼容常见中文键：

| 输入 | 英文键 | 中文别名 |
| --- | --- | --- |
| 交接请求 | `handoff` | `交接` |
| 指挥席 | `seats` / `command_seats` | `指挥席` / `席位` |
| 操作者 | `operators` | `操作者` / `人员` |
| 行动 | `actions` | `行动` / `动作` |
| 证据 | `evidence` | `证据` / `物证` |
| 事故阶段 | `phases` / `incident_phase` | `事故阶段` |
| 计时器 | `timers` | `计时器` |
| 回执 | `receipts` | `回执` / `收据` |

关键字段包括：

- `seats[].id`、`holder_id`、`status`、`role`
- `operators[].id`、`seat_id`、`roles`、`can_approve_irreversible`
- `actions[].id`、`category`（`isolation`、`evidence`、`communication`、
  `automation` 等）、`status`、`owner_id`、`automation_id`、`irreversible`、
  `approver_ids`、`depends_on`、`metadata.rollback_required`
- `evidence[].action_id`、`collector_id`、`custodian_id`、`chain_of_custody`
- `timers[].target_id`、`kind`（`deadline`、`auto_rollback`、
  `approval_window` 等）、`state`、`expires_at`、`owner_id`
- `receipts[].kind`、`target_id`、`from_operator_id`、`to_operator_id`、`status`

`examples/sample_handoff.json` 构造了一个完整场景：证据采集已凭回执移交，数据库
隔离仍在执行，客户通知仍由旧观察者审批，旧指挥的故障转移自动化和批准窗口尚未
撤销。

## 输出结构

报告包含以下顶层字段：

- `status`：`handoff_complete`、`awaiting_receipts`、`ownership_conflict`、
  `handoff_blocked` 或 `rollback_required`、`invalid_input`
- `state`：显式状态机状态
- `ownership`：指挥席、行动、证据和自动化的交接后有效所有者、建议所有者与状态
- `conflicting_ownership`：双重指挥、多重转移接收人、旧自动化控制、陈旧不可逆
  审批权限等冲突
- `unhanded_actions`：仍未完成且缺少必要回执/控制权转移的行动及原因
- `rollback_order`：带顺序、阶段、目标、执行者、依赖和安全约束的处置/回滚步骤
- `safety_checks`：未完成隔离 ID、保全步骤、审批守卫结果和通知计数
- `errors` / `warnings`：引用错误、重复 ID、未知引用等

## 编程接口

```python
from handoff_validator import HandoffBundle, HandoffStateMachine, load_bundle

bundle = load_bundle("examples/sample_handoff.json")
machine = HandoffStateMachine(bundle)
report = machine.run()

print(report.status)
print([item.action_id for item in report.unhanded_actions])

# 旧观察者或已释放旧指挥会触发 ApprovalDenied。
machine.authorize_irreversible("OP-BOB", "ACT-NOTIFY-CUSTOMERS")
```

## 通知边界

**本工具不会发送任何通知，也不会调用邮件、短信、Webhook、Slack/IM、工单或其他
外部服务。** 它只读取本地 JSON、在进程内计算状态机并向 stdout 或 `--output`
指定的本地文件写入报告。示例中的“外部沟通”只是输入数据和待处置行动；`rollback_order`
中的冻结队列、移交渠道等是给操作者执行的安全步骤，不代表程序已经发送消息。

## 项目布局

- `handoff_validator/models.py`：输入模型、枚举、JSON/中文别名解析和时间处理
- `handoff_validator/engine.py`：状态机、所有权计算、冲突检测、回滚排序和审批守卫
- `handoff_validator/cli.py`：命令行入口
- `handoff_state_machine.py`：根级兼容入口
- `examples/sample_handoff.json`：可运行的事故交接示例
- `tests/test_handoff.py`：`unittest` 测试
