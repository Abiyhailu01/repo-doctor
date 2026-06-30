"""Runtime configuration loaded from environment / .env file."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


def _require(key: str) -> str:
    val = os.getenv(key)
    if not val:
        raise EnvironmentError(f"Required environment variable {key!r} is not set. See .env.example.")
    return val


def _optional(key: str, default: str = "") -> str:
    return os.getenv(key, default)


class Config:
    github_token: str = _optional("GITHUB_TOKEN")
    github_repo: str = _optional("GITHUB_REPO")       # "owner/repo"
    anthropic_api_key: str = _optional("ANTHROPIC_API_KEY")
    snyk_token: str = _optional("SNYK_TOKEN")
    slack_webhook_url: str = _optional("SLACK_WEBHOOK_URL")
    claude_model: str = _optional("CLAUDE_MODEL", "claude-sonnet-4-6")

    @classmethod
    def require_github(cls) -> "Config":
        _require("GITHUB_TOKEN")
        _require("GITHUB_REPO")
        return cls

    @classmethod
    def require_anthropic(cls) -> "Config":
        _require("ANTHROPIC_API_KEY")
        return cls
