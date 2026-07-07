from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from ..approval.gate import sign_action
from ..approval.notifier import ApprovalRequest, NotifierProtocol
from ..audit.logger import AuditLogger
from ..models import Alert, AuditRecord, ProposedAction, Severity, ToolCall
from ..tools import ToolClients
from ..tools.base import ToolResult
from .llm import LLMAction, LLMInterface
from .prompts import build_investigation_message, sanitize_alert
from .state import AgentState

logger = logging.getLogger(__name__)

# Type alias for a LangGraph-compatible async node function.
NodeFn = Callable[[AgentState], Any]


def make_sanitize_node() -> NodeFn:
    async def sanitize(state: AgentState) -> dict[str, Any]:
        alert = state["alert"]
        return {
            "alert": Alert(
                id=alert.id,
                source=alert.source,
                raw=alert.raw,
                sanitized_text=sanitize_alert(alert.raw),
            )
        }

    return sanitize


def make_investigate_node(llm: LLMInterface, clients: ToolClients, max_iterations: int) -> NodeFn:
    async def investigate(state: AgentState) -> dict[str, Any]:
        alert = state["alert"]
        messages: list[dict[str, Any]] = [
            {"role": "user", "content": build_investigation_message(alert, [])}
        ]
        tool_history: list[ToolCall] = []

        for _ in range(max_iterations):
            action, messages = await llm.next_action(messages)

            if action.is_final:
                return _classification_result(action, tool_history)

            result = await _dispatch_tool(action.tool_name or "", action.tool_input or {}, clients)
            tool_history.append(
                ToolCall(tool=result.tool, query=result.query, result=result.data, error=result.error)
            )
            # Feed the tool output back so the model can continue reasoning.
            messages.append({
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": action.tool_use_id,
                        "content": result.to_llm_content(),
                    }
                ],
            })

        action, _ = await llm.force_classify(messages)
        return _classification_result(action, tool_history)

    return investigate


def make_auto_resolve_node(audit_logger: AuditLogger, thehive: Any) -> NodeFn:
    async def auto_resolve(state: AgentState) -> dict[str, Any]:
        record = _build_record(state, approval=None)
        audit_logger.append(record)
        await thehive.create_case(record)
        logger.info("auto_resolved alert=%s severity=%s", state["alert"].id, record.severity.value)
        return {"audit_record": record}

    return auto_resolve


def make_request_approval_node(
    audit_logger: AuditLogger,
    thehive: Any,
    notifier: NotifierProtocol,
    token_secret: str,
    token_ttl: int,
    approval_base_url: str,
) -> NodeFn:
    async def request_approval(state: AgentState) -> dict[str, Any]:
        alert = state["alert"]
        proposed_action = state.get("proposed_action") or ProposedAction(
            "no_action", "", "No action determined — manual review required"
        )

        token = sign_action(proposed_action, alert.id, token_secret, token_ttl)
        record = _build_record(
            state,
            approval={"status": "pending", "token": token.token, "expires_at": token.expires_at},
        )
        audit_logger.append(record)
        await thehive.create_case(record)

        await notifier.send(
            ApprovalRequest(
                alert_id=alert.id,
                severity=record.severity.value,
                proposed_action=proposed_action,
                approval_token=token.token,
                approve_url=f"{approval_base_url}/approve?token={token.token}",
                deny_url=f"{approval_base_url}/deny?token={token.token}",
            )
        )
        logger.info(
            "approval_requested alert=%s severity=%s action=%s",
            alert.id,
            record.severity.value,
            proposed_action.action_type,
        )
        return {"audit_record": record, "approval_token": token.token}

    return request_approval


def severity_router(state: AgentState) -> str:
    """Conditional edge: route LOW alerts to auto_resolve, everything else to request_approval."""
    severity = state.get("severity")
    if severity is None or not severity.requires_approval():
        return "auto_resolve"
    return "request_approval"


# ── private helpers ───────────────────────────────────────────────────────────


def _classification_result(action: LLMAction, tool_history: list[ToolCall]) -> dict[str, Any]:
    return {
        "investigation": tool_history,
        "severity": action.severity or Severity.MEDIUM,
        "reasoning_summary": action.reasoning_summary or "",
        "proposed_action": action.proposed_action,
    }


def _build_record(state: AgentState, approval: dict[str, Any] | None) -> AuditRecord:
    alert = state["alert"]
    return AuditRecord(
        alert_id=alert.id,
        alert_source=alert.source,
        severity=state.get("severity") or Severity.MEDIUM,
        reasoning_summary=state.get("reasoning_summary") or "",
        tool_calls=state.get("investigation", []),
        proposed_action=state.get("proposed_action"),
        approval=approval,
    )


async def _dispatch_tool(tool_name: str, tool_input: dict[str, Any], clients: ToolClients) -> ToolResult:
    if tool_name == "query_network_flows":
        return await clients.hubble.get_flows(
            namespace=tool_input.get("namespace", "default"),
            since_minutes=tool_input.get("since_minutes", 10),
        )
    if tool_name == "query_policy_violations":
        return await clients.hubble.get_policy_violations(namespace=tool_input.get("namespace", "default"))
    if tool_name == "query_prometheus":
        return await clients.prometheus.query(tool_input.get("promql", ""))
    if tool_name == "query_wazuh_agent":
        return await clients.wazuh.get_agent_alerts(
            agent_id=tool_input.get("agent_id", ""),
            severity_min=tool_input.get("severity_min", 10),
        )
    if tool_name == "get_network_policies":
        return await clients.cilium.get_network_policies(namespace=tool_input.get("namespace", "default"))

    from ..tools.base import (
        ToolResult as FallbackToolResult,  # local import to avoid circular at module level
    )

    return FallbackToolResult(tool=tool_name, query=str(tool_input), data={}, error=f"Unknown tool: {tool_name}")
