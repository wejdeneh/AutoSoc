from __future__ import annotations

from typing import Any

from langgraph.graph import END, START, StateGraph

from ..approval.notifier import NoOpNotifier, NotifierProtocol
from ..audit.logger import AuditLogger
from ..config import Settings
from ..models import Alert, AuditRecord
from ..tools import ToolClients
from .llm import AnthropicLLMClient, DryRunLLMClient, LLMInterface
from .nodes import (
    make_auto_resolve_node,
    make_investigate_node,
    make_request_approval_node,
    make_sanitize_node,
    severity_router,
)
from .state import AgentState


def build_graph(
    settings: Settings,
    clients: ToolClients,
    llm: LLMInterface,
    audit_logger: AuditLogger,
    notifier: NotifierProtocol,
) -> Any:  # CompiledStateGraph — using Any to avoid importing the private type
    graph: StateGraph = StateGraph(AgentState)

    graph.add_node("sanitize", make_sanitize_node())
    graph.add_node("investigate", make_investigate_node(llm, clients, settings.max_investigation_iterations))
    graph.add_node("auto_resolve", make_auto_resolve_node(audit_logger, clients.thehive))
    graph.add_node(
        "request_approval",
        make_request_approval_node(
            audit_logger,
            clients.thehive,
            notifier,
            settings.approval_token_secret,
            settings.approval_token_ttl_seconds,
            settings.approval_webhook_url,
        ),
    )

    graph.add_edge(START, "sanitize")
    graph.add_edge("sanitize", "investigate")
    graph.add_conditional_edges("investigate", severity_router)
    graph.add_edge("auto_resolve", END)
    graph.add_edge("request_approval", END)

    return graph.compile()


def make_default_components(settings: Settings, clients: ToolClients) -> tuple[LLMInterface, AuditLogger, NotifierProtocol]:
    """Convenience factory — returns the LLM, logger, and notifier appropriate for the given settings."""
    llm: LLMInterface = (
        DryRunLLMClient()
        if settings.dry_run
        else AnthropicLLMClient(settings.anthropic_api_key, settings.model)
    )
    audit_logger = AuditLogger(settings.audit_log_path)
    notifier: NotifierProtocol = NoOpNotifier() if not settings.approval_webhook_url else __import__(
        "autosoc.approval.notifier", fromlist=["WebhookNotifier"]
    ).WebhookNotifier(settings.approval_webhook_url)
    return llm, audit_logger, notifier


async def run_alert(alert_dict: dict[str, Any], settings: Settings, clients: ToolClients) -> AuditRecord:
    """Run the full agent graph for a single alert and return the audit record.

    Builds and compiles the graph on every call — fine for the current invocation
    pattern where each alert is an independent process. If this becomes a hot path,
    compile once and pass the compiled graph in.
    """
    llm, audit_logger, notifier = make_default_components(settings, clients)
    compiled = build_graph(settings, clients, llm, audit_logger, notifier)

    initial: AgentState = {
        "alert": Alert(
            id=alert_dict["id"],
            source=alert_dict["source"],
            raw=alert_dict,
            sanitized_text="",  # sanitize node fills this in
        ),
        "investigation": [],
    }
    result: AgentState = await compiled.ainvoke(initial)
    return result["audit_record"]  # type: ignore[return-value]
