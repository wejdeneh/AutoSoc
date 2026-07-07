import json
from dataclasses import dataclass
from typing import Any, Protocol

from ..models import AuditRecord


@dataclass(frozen=True)
class ToolResult:
    tool: str
    query: str
    data: dict[str, Any]
    error: str | None = None

    def to_llm_content(self) -> str:
        """Serialise for inclusion in a tool_result message sent back to the LLM."""
        if self.error:
            return f"Error from {self.tool}: {self.error}"
        return json.dumps(self.data, default=str)


# Structural protocols — the type checker verifies real and mock clients satisfy these
# without requiring a shared base class.

class HubbleClientProtocol(Protocol):
    async def get_flows(self, namespace: str, since_minutes: int = 10) -> ToolResult: ...
    async def get_policy_violations(self, namespace: str) -> ToolResult: ...


class WazuhClientProtocol(Protocol):
    async def get_alert(self, alert_id: str) -> ToolResult: ...
    async def get_agent_alerts(self, agent_id: str, severity_min: int = 10, limit: int = 20) -> ToolResult: ...


class PrometheusClientProtocol(Protocol):
    async def query(self, promql: str) -> ToolResult: ...


class TheHiveClientProtocol(Protocol):
    async def create_case(self, record: AuditRecord) -> ToolResult: ...


class CiliumClientProtocol(Protocol):
    async def get_network_policies(self, namespace: str) -> ToolResult: ...
    async def get_endpoints(self, namespace: str) -> ToolResult: ...
