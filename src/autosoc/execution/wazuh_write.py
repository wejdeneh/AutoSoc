import logging

logger = logging.getLogger(__name__)

class WazuhExecutionClient:
    """Client for applying write operations via Wazuh Active Response."""

    async def kill_process(self, target: str) -> None:
        """Kills a specific process on a Wazuh agent."""
        logger.info("WAZUH: Killing process %s", target)
        # In a real implementation:
        # await self._client.put("/active-response", json={"command": "firewall-drop", "custom": True, "arguments": [target]})


class MockWazuhExecutionClient(WazuhExecutionClient):
    """Mock for testing without a real Wazuh manager."""
    pass
