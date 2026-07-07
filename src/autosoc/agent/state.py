from typing import NotRequired, TypedDict

from ..models import Alert, AuditRecord, ProposedAction, Severity, ToolCall


class AgentState(TypedDict):
    alert: Alert
    investigation: NotRequired[list[ToolCall]]
    severity: NotRequired[Severity | None]
    reasoning_summary: NotRequired[str | None]
    proposed_action: NotRequired[ProposedAction | None]
    audit_record: NotRequired[AuditRecord | None]
    # Set by request_approval so callers can retrieve the token for testing/inspection.
    approval_token: NotRequired[str | None]
