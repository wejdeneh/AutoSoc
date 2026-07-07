from dataclasses import dataclass

from .base import (
    CiliumClientProtocol,
    HubbleClientProtocol,
    PrometheusClientProtocol,
    TheHiveClientProtocol,
    WazuhClientProtocol,
)
from .cilium import MockCiliumClient
from .hubble import MockHubbleClient
from .prometheus import MockPrometheusClient
from .thehive import MockTheHiveClient
from .wazuh import MockWazuhClient


@dataclass
class ToolClients:
    hubble: HubbleClientProtocol
    wazuh: WazuhClientProtocol
    prometheus: PrometheusClientProtocol
    thehive: TheHiveClientProtocol
    cilium: CiliumClientProtocol


def make_mock_clients() -> ToolClients:
    """All-mock bundle — used in CI and local dev without a live cluster."""
    return ToolClients(
        hubble=MockHubbleClient(),
        wazuh=MockWazuhClient(),
        prometheus=MockPrometheusClient(),
        thehive=MockTheHiveClient(),
        cilium=MockCiliumClient(),
    )
