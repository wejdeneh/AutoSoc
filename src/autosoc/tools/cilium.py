import json
from pathlib import Path

import httpx

from .base import ToolResult

_FIXTURE_DIR = Path(__file__).parent.parent.parent.parent / "tests" / "fixtures" / "tool_responses"


class CiliumClient:
    """Read-only Cilium client via the Cilium daemon API (cilium-agent exposes :9090/v1)."""

    def __init__(self, base_url: str, timeout: float = 10.0) -> None:
        self._client = httpx.AsyncClient(base_url=base_url, timeout=timeout)

    async def get_network_policies(self, namespace: str) -> ToolResult:
        try:
            resp = await self._client.get("/v1/policy", params={"namespace": namespace})
            resp.raise_for_status()
            return ToolResult(tool="cilium.get_network_policies", query=namespace, data=resp.json())
        except httpx.HTTPError as exc:
            return ToolResult(tool="cilium.get_network_policies", query=namespace, data={}, error=str(exc))

    async def get_endpoints(self, namespace: str) -> ToolResult:
        try:
            resp = await self._client.get("/v1/endpoints", params={"namespace": namespace})
            resp.raise_for_status()
            return ToolResult(tool="cilium.get_endpoints", query=namespace, data=resp.json())
        except httpx.HTTPError as exc:
            return ToolResult(tool="cilium.get_endpoints", query=namespace, data={}, error=str(exc))

    async def aclose(self) -> None:
        await self._client.aclose()


class MockCiliumClient:
    def __init__(self, fixture_dir: Path = _FIXTURE_DIR) -> None:
        self._dir = fixture_dir

    def _load(self, filename: str) -> dict:  # type: ignore[type-arg]
        path = self._dir / filename
        return json.loads(path.read_text()) if path.exists() else {"policies": []}

    async def get_network_policies(self, namespace: str) -> ToolResult:
        return ToolResult(
            tool="cilium.get_network_policies", query=namespace, data=self._load("cilium_policies.json")
        )

    async def get_endpoints(self, namespace: str) -> ToolResult:
        return ToolResult(
            tool="cilium.get_endpoints", query=namespace, data=self._load("cilium_endpoints.json")
        )
