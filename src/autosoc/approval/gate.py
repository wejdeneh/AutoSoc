import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Any

from ..models import ProposedAction


@dataclass(frozen=True)
class ApprovalToken:
    token: str
    alert_id: str
    expires_at: float


def sign_action(
    action: ProposedAction,
    alert_id: str,
    secret: str,
    ttl_seconds: int = 600,
) -> ApprovalToken:
    """HMAC-SHA256 sign a proposed action and return a time-limited token.

    The token encodes what is being approved (action_type + target) so the execution
    gate can verify the human approved exactly the action that will run — not a
    substituted one.
    """
    expires_at = time.time() + ttl_seconds
    payload = json.dumps(
        {
            "alert_id": alert_id,
            "action_type": action.action_type,
            "target": action.target,
            "expires_at": expires_at,
        },
        sort_keys=True,
    )
    sig = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return ApprovalToken(token=f"{payload}|{sig}", alert_id=alert_id, expires_at=expires_at)


def verify_token(token_str: str, secret: str) -> dict[str, Any]:
    """Verify signature and expiry. Returns the payload dict or raises ValueError."""
    try:
        payload_str, sig = token_str.rsplit("|", 1)
    except ValueError:
        raise ValueError("Malformed approval token")

    expected = hmac.new(secret.encode(), payload_str.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        raise ValueError("Invalid approval token signature")

    payload: dict[str, Any] = json.loads(payload_str)
    if time.time() > payload["expires_at"]:
        raise ValueError("Approval token has expired")

    return payload
