import pytest

from autosoc.approval.gate import ApprovalToken, sign_action, verify_token
from autosoc.models import ProposedAction

_SECRET = "test-secret-abc123"
_ACTION = ProposedAction(
    action_type="isolate_pod",
    target="suspicious-pod-xyz",
    rationale="Cryptominer detected",
)


def test_sign_returns_approval_token() -> None:
    token = sign_action(_ACTION, "alert-001", _SECRET)
    assert isinstance(token, ApprovalToken)
    assert token.alert_id == "alert-001"
    assert "|" in token.token  # payload|signature format


def test_verify_valid_token_returns_payload() -> None:
    token = sign_action(_ACTION, "alert-001", _SECRET, ttl_seconds=300)
    payload = verify_token(token.token, _SECRET)
    assert payload["alert_id"] == "alert-001"
    assert payload["action_type"] == "isolate_pod"
    assert payload["target"] == "suspicious-pod-xyz"


def test_verify_wrong_secret_raises() -> None:
    token = sign_action(_ACTION, "alert-001", _SECRET)
    with pytest.raises(ValueError, match="Invalid approval token signature"):
        verify_token(token.token, "wrong-secret")


def test_verify_expired_token_raises() -> None:
    token = sign_action(_ACTION, "alert-001", _SECRET, ttl_seconds=-1)
    with pytest.raises(ValueError, match="expired"):
        verify_token(token.token, _SECRET)


def test_verify_malformed_token_raises() -> None:
    with pytest.raises(ValueError, match="Malformed"):
        verify_token("not-a-valid-token", _SECRET)


def test_token_payload_includes_action_type_and_target() -> None:
    """The payload must encode exactly what is being approved to prevent substitution."""
    token = sign_action(_ACTION, "alert-001", _SECRET)
    payload = verify_token(token.token, _SECRET)
    assert payload["action_type"] == _ACTION.action_type
    assert payload["target"] == _ACTION.target


def test_tampered_payload_fails_verification() -> None:
    token = sign_action(_ACTION, "alert-001", _SECRET)
    # Tamper by modifying the payload portion before the signature
    payload_part, sig = token.token.rsplit("|", 1)
    tampered = payload_part.replace("isolate_pod", "no_action") + "|" + sig
    with pytest.raises(ValueError, match="Invalid approval token signature"):
        verify_token(tampered, _SECRET)
