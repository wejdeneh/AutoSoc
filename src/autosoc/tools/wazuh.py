import json
from pathlib import Path

import httpx

from .base import ToolResult

_FIXTURE_DIR = Path(__file__).parent.parent.parent.parent / "tests" / "fixtures" / "tool_responses"


class WazuhClient:
    """Wazuh REST API client. Auth is JWT; we re-authenticate per call in Phase 1 — Phase 2 adds token caching."""

    def __init__(self, base_url: str, user: str, password: str, timeout: float = 10.0) -> None:
        self._base_url = base_url.rstrip("/")
        self._auth = (user, password)
        self._timeout = timeout

    async def _jwt(self) -> str:
        async with httpx.AsyncClient(timeout=self._timeout, verify=False) as client:
            resp = await client.post(
                f"{self._base_url}/security/user/authenticate",
                auth=self._auth,
            )
            resp.raise_for_status()
            return str(resp.json()["data"]["token"])

    async def get_alert(self, alert_id: str) -> ToolResult:
        try:
            token = await self._jwt()
            async with httpx.AsyncClient(
                base_url=self._base_url,
                headers={"Authorization": f"Bearer {token}"},
                timeout=self._timeout,
                verify=False,
            ) as client:
                resp = await client.get(f"/alerts/{alert_id}")
                resp.raise_for_status()
                return ToolResult(tool="wazuh.get_alert", query=alert_id, data=resp.json())
        except httpx.HTTPError as exc:
            return ToolResult(tool="wazuh.get_alert", query=alert_id, data={}, error=str(exc))

    async def get_agent_alerts(self, agent_id: str, severity_min: int = 10, limit: int = 20) -> ToolResult:
        try:
            token = await self._jwt()
            async with httpx.AsyncClient(
                base_url=self._base_url,
                headers={"Authorization": f"Bearer {token}"},
                timeout=self._timeout,
                verify=False,
            ) as client:
                resp = await client.get(
                    "/alerts",
                    params={"agent_id": agent_id, "level.gte": severity_min, "limit": limit},
                )
                resp.raise_for_status()
                return ToolResult(tool="wazuh.get_agent_alerts", query=agent_id, data=resp.json())
        except httpx.HTTPError as exc:
            return ToolResult(tool="wazuh.get_agent_alerts", query=agent_id, data={}, error=str(exc))


class MockWazuhClient:
    def __init__(self, fixture_dir: Path = _FIXTURE_DIR) -> None:
        self._dir = fixture_dir

    def _load(self, filename: str) -> dict:  # type: ignore[type-arg]
        path = self._dir / filename
        return json.loads(path.read_text()) if path.exists() else {"data": {"affected_items": []}}

    async def get_alert(self, alert_id: str) -> ToolResult:
        return ToolResult(tool="wazuh.get_alert", query=alert_id, data=self._load("wazuh_alert.json"))

    async def get_agent_alerts(self, agent_id: str, severity_min: int = 10, limit: int = 20) -> ToolResult:
        return ToolResult(tool="wazuh.get_agent_alerts", query=agent_id, data=self._load("wazuh_agent_alerts.json"))
