"""Shared pytest configuration and fixtures."""
import os

# Ensure tests always run in dry-run mode — no API calls, no cost.
os.environ.setdefault("AUTOSOC_DRY_RUN", "true")
os.environ.setdefault("AUTOSOC_ANTHROPIC_API_KEY", "dry-run")
os.environ.setdefault("AUTOSOC_APPROVAL_TOKEN_SECRET", "test-secret-abc123")
os.environ.setdefault("AUTOSOC_APPROVAL_WEBHOOK_URL", "http://localhost:8000")
