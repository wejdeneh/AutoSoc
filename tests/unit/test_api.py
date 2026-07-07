from pathlib import Path

from fastapi.testclient import TestClient

from autosoc.api.app import app
from autosoc.approval.gate import sign_action
from autosoc.models import ProposedAction

client = TestClient(app)


def test_approve_get_renders_html(tmp_path: Path) -> None:
    from autosoc.api.app import get_settings
    from autosoc.config import Settings

    app.dependency_overrides[get_settings] = lambda: Settings(
        audit_log_path=str(tmp_path / "audit.jsonl"), approval_token_secret="test-secret"
    )

    action = ProposedAction(action_type="isolate_pod", target="pod-1", rationale="test")
    token = sign_action(action, "alert-1", "test-secret").token
    response = client.get(f"/approve?token={token}")
    assert response.status_code == 200
    assert "Confirm Approve" in response.text
    assert "isolate_pod" in response.text

    app.dependency_overrides.clear()




def test_approve_post_success(tmp_path: Path) -> None:
    # We must patch get_settings to use tmp_path for the audit log
    from autosoc.api.app import get_settings
    from autosoc.config import Settings

    app.dependency_overrides[get_settings] = lambda: Settings(
        audit_log_path=str(tmp_path / "audit.jsonl"), approval_token_secret="test-secret"
    )

    action = ProposedAction(action_type="isolate_pod", target="pod-1", rationale="test")
    token = sign_action(action, "alert-1", "test-secret").token

    response = client.post("/approve", data={"token": token})
    assert response.status_code == 200
    assert response.json()["status"] == "success"

    # Second time should fail (single-use)
    response2 = client.post("/approve", data={"token": token})
    assert response2.status_code == 409

    app.dependency_overrides.clear()


def test_deny_post_success(tmp_path: Path) -> None:
    from autosoc.api.app import get_settings
    from autosoc.config import Settings

    app.dependency_overrides[get_settings] = lambda: Settings(
        audit_log_path=str(tmp_path / "audit.jsonl"), approval_token_secret="test-secret"
    )

    action = ProposedAction(action_type="isolate_pod", target="pod-1", rationale="test")
    token = sign_action(action, "alert-1", "test-secret").token

    response = client.post("/deny", data={"token": token})
    assert response.status_code == 200
    assert response.json()["status"] == "success"

    # Second time should fail (single-use)
    response2 = client.post("/deny", data={"token": token})
    assert response2.status_code == 409

    app.dependency_overrides.clear()
