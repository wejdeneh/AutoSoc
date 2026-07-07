import logging
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from ..models import ProposedAction

logger = logging.getLogger(__name__)


@dataclass
class ApprovalRequest:
    alert_id: str
    severity: str
    proposed_action: ProposedAction
    approval_token: str
    approve_url: str
    deny_url: str


class NotifierProtocol(Protocol):
    async def send(self, request: ApprovalRequest) -> None: ...


class WebhookNotifier:
    """Generic webhook notifier with a Slack-compatible payload shape.

    Works as a plain JSON webhook and as a Slack incoming webhook — Slack ignores
    extra fields it doesn't understand, so the same payload serves both.
    """

    def __init__(self, webhook_url: str, timeout: float = 5.0) -> None:
        self._url = webhook_url
        self._timeout = timeout

    async def send(self, request: ApprovalRequest) -> None:
        if not self._url:
            logger.warning("No approval webhook URL configured — skipping notification for %s", request.alert_id)
            return

        payload = self._build_payload(request)
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            try:
                resp = await client.post(self._url, json=payload)
                resp.raise_for_status()
            except httpx.HTTPError as exc:
                # Notification failure must not prevent the audit record from being written.
                logger.error("Approval notification failed for %s: %s", request.alert_id, exc)

    def _build_payload(self, req: ApprovalRequest) -> dict[str, Any]:
        text = (
            f":rotating_light: *[AutoSOC] {req.severity} — {req.alert_id}*\n"
            f"Proposed: `{req.proposed_action.action_type}` on `{req.proposed_action.target}`\n"
            f"Rationale: {req.proposed_action.rationale}"
        )
        return {
            "text": text,
            "blocks": [
                {"type": "section", "text": {"type": "mrkdwn", "text": text}},
                {
                    "type": "actions",
                    "elements": [
                        {
                            "type": "button",
                            "text": {"type": "plain_text", "text": "✅ Approve"},
                            "style": "primary",
                            "url": req.approve_url,
                        },
                        {
                            "type": "button",
                            "text": {"type": "plain_text", "text": "❌ Deny"},
                            "style": "danger",
                            "url": req.deny_url,
                        },
                    ],
                },
            ],
        }


class NoOpNotifier:
    """Used in tests and when no webhook URL is configured."""

    async def send(self, request: ApprovalRequest) -> None:
        pass
