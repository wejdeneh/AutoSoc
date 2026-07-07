import json
from pathlib import Path

import httpx

from .base import ToolResult

_FIXTURE_DIR = Path(__file__).parent.parent.parent.parent / "tests" / "fixtures" / "tool_responses"


class HubbleClient:
    """Thin wrapper around the Hubble UI HTTP API (Hubble Relay exposes this via the UI backend)."""

    def __init__(self, base_url: str, timeout: float = 10.0) -> None:
        self._client = httpx.AsyncClient(base_url=base_url, timeout=timeout)

    async def get_flows(self, namespace: str, since_minutes: int = 10) -> ToolResult:
        try:
            resp = await self._client.get(
                "/api/v1/flows",
                params={"namespace": namespace, "since": f"{since_minutes}m", "limit": 100},
            )
            resp.raise_for_status()
            return ToolResult(tool="hubble.get_flows", query=namespace, data=resp.json())
        except httpx.HTTPError as exc:
            return ToolResult(tool="hubble.get_flows", query=namespace, data={}, error=str(exc))

    async def get_policy_violations(self, namespace: str) -> ToolResult:
        try:
            resp = await self._client.get(
                "/api/v1/flows",
                params={"namespace": namespace, "verdict": "DROPPED", "limit": 50},
            )
            resp.raise_for_status()
            return ToolResult(tool="hubble.get_policy_violations", query=namespace, data=resp.json())
        except httpx.HTTPError as exc:
            return ToolResult(tool="hubble.get_policy_violations", query=namespace, data={}, error=str(exc))

    async def aclose(self) -> None:
        await self._client.aclose()


class MockHubbleClient:
    """Returns canned fixture data — used in CI and any local dev without a live cluster."""

    def __init__(self, fixture_dir: Path = _FIXTURE_DIR) -> None:
        self._dir = fixture_dir

    def _load(self, filename: str) -> dict:  # type: ignore[type-arg]
        path = self._dir / filename
        return json.loads(path.read_text()) if path.exists() else {"flows": []}

    async def get_flows(self, namespace: str, since_minutes: int = 10) -> ToolResult:
        return ToolResult(tool="hubble.get_flows", query=namespace, data=self._load("hubble_flows.json"))

    async def get_policy_violations(self, namespace: str) -> ToolResult:
        return ToolResult(tool="hubble.get_policy_violations", query=namespace, data=self._load("hubble_violations.json"))
