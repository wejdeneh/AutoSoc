from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    def requires_approval(self) -> bool:
        return self in (Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)


@dataclass(frozen=True, slots=True)
class Alert:
    id: str
    source: str  # "hubble" | "wazuh"
    raw: dict[str, Any]
    sanitized_text: str


@dataclass(frozen=True, slots=True)
class ToolCall:
    tool: str
    query: str
    result: dict[str, Any]
    error: str | None = None


@dataclass(frozen=True, slots=True)
class ProposedAction:
    action_type: str  # isolate_pod | kill_process | apply_network_policy | no_action
    target: str
    rationale: str
    parameters: dict[str, Any] = field(default_factory=dict)

    def is_write_action(self) -> bool:
        return self.action_type != "no_action"


@dataclass(slots=True)
class AuditRecord:
    alert_id: str
    alert_source: str
    severity: Severity
    reasoning_summary: str
    tool_calls: list[ToolCall]
    proposed_action: ProposedAction | None
    # Populated when a human approves or denies:
    # {"status": "pending"|"approved"|"denied", "approver": str, "token": str, "ts": str}
    approval: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class ExecutionEvent:
    alert_id: str
    token: str
    action_type: str
    target: str
    status: str  # "approved_executed", "approved_failed", "denied"
    timestamp: str
    error: str | None = None
