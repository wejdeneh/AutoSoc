from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="AUTOSOC_",
        env_file=".env",
        extra="ignore",
    )

    anthropic_api_key: str = Field(default="", description="Anthropic API key")
    # Keep swappable — some evaluators or cost-sensitive CI runs use a smaller model.
    model: str = "claude-sonnet-4-5-20251101"

    hubble_url: str = "http://hubble-relay:4245"
    wazuh_url: str = "http://wazuh-manager:55000"
    wazuh_user: str = "wazuh-wui"
    wazuh_password: str = ""
    prometheus_url: str = "http://prometheus:9090"
    thehive_url: str = "http://thehive:9000"
    thehive_api_key: str = ""

    audit_log_path: str = "audit.jsonl"

    approval_webhook_url: str = ""
    # Tokens expire after 10 minutes — long enough for on-call response,
    # short enough to limit the replay window if a notification is intercepted.
    approval_token_secret: str = "dev-secret-change-me"
    approval_token_ttl_seconds: int = 600

    max_investigation_iterations: int = 5

    # When True, swaps the LLM for a deterministic keyword classifier.
    # CI always runs in dry_run mode so tests cost $0 and never hit the API.
    dry_run: bool = False


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
