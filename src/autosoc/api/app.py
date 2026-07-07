import html
from typing import Any

from fastapi import Depends, FastAPI, Form, HTTPException
from fastapi.responses import HTMLResponse

from ..approval.gate import verify_token
from ..audit.logger import AuditLogger
from ..config import Settings
from ..execution.executor import ActionExecutor
from ..execution.kubernetes import MockKubernetesExecutionClient
from ..execution.wazuh_write import MockWazuhExecutionClient

app = FastAPI(title="AutoSOC Execution Webhook")


def get_settings() -> Settings:
    return Settings()


def get_audit_logger(settings: Settings = Depends(get_settings)) -> AuditLogger:
    return AuditLogger(settings.audit_log_path)


def get_executor(audit: AuditLogger = Depends(get_audit_logger)) -> ActionExecutor:
    return ActionExecutor(
        audit_logger=audit,
        k8s_client=MockKubernetesExecutionClient(),
        wazuh_client=MockWazuhExecutionClient(),
    )


def _render_confirmation(token: str, action_type: str, target: str, is_approve: bool) -> HTMLResponse:
    title = "Approve" if is_approve else "Deny"
    color = "#10b981" if is_approve else "#ef4444"
    endpoint = "/approve" if is_approve else "/deny"

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head><title>{title} Action</title></head>
    <body style="font-family: sans-serif; background: #111; color: #fff; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0;">
      <div style="background: #222; padding: 2rem; border-radius: 8px; text-align: center; max-width: 400px; border: 1px solid #333;">
        <h2>Confirm {title}</h2>
        <p style="color: #aaa;">You are about to <strong>{title.lower()}</strong> the following remediation action:</p>
        <div style="background: #000; padding: 1rem; border-radius: 4px; margin: 1rem 0; font-family: monospace; color: #0ea5e9;">
          {action_type} <br/> <span style="color: #fff;">{target}</span>
        </div>
        <form method="POST" action="{endpoint}">
          <input type="hidden" name="token" value="{html.escape(token)}" />
          <button type="submit" style="background: {color}; color: #fff; border: none; padding: 0.75rem 1.5rem; border-radius: 4px; font-weight: bold; cursor: pointer; width: 100%;">
            Confirm {title}
          </button>
        </form>
      </div>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)


@app.get("/approve")
async def approve_get(token: str, settings: Settings = Depends(get_settings)) -> HTMLResponse:
    try:
        payload = verify_token(token, settings.approval_token_secret)
        return _render_confirmation(token, payload["action_type"], payload["target"], is_approve=True)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@app.get("/deny")
async def deny_get(token: str, settings: Settings = Depends(get_settings)) -> HTMLResponse:
    try:
        payload = verify_token(token, settings.approval_token_secret)
        return _render_confirmation(token, payload["action_type"], payload["target"], is_approve=False)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@app.post("/approve")
async def approve_post(
    token: str = Form(...),
    settings: Settings = Depends(get_settings),
    audit: AuditLogger = Depends(get_audit_logger),
    executor: ActionExecutor = Depends(get_executor),
) -> dict[str, Any]:
    try:
        payload = verify_token(token, settings.approval_token_secret)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid token: {e}") from e

    if audit.has_token_been_used(token):
        raise HTTPException(status_code=409, detail="Token has already been used.")

    await executor.execute(
        alert_id=payload.get("alert_id", "unknown"),
        token=token,
        action_type=payload["action_type"],
        target=payload["target"],
    )
    return {"status": "success", "message": f"Action {payload['action_type']} executed on {payload['target']}"}


@app.post("/deny")
async def deny_post(
    token: str = Form(...),
    settings: Settings = Depends(get_settings),
    audit: AuditLogger = Depends(get_audit_logger),
    executor: ActionExecutor = Depends(get_executor),
) -> dict[str, Any]:
    try:
        payload = verify_token(token, settings.approval_token_secret)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid token: {e}") from e

    if audit.has_token_been_used(token):
        raise HTTPException(status_code=409, detail="Token has already been used.")

    executor.record_denial(
        alert_id=payload.get("alert_id", "unknown"),
        token=token,
        action_type=payload["action_type"],
        target=payload["target"],
    )
    return {"status": "success", "message": "Action denied and logged."}
