"""Git repository introspection helpers."""

from __future__ import annotations

import subprocess
from pathlib import Path


def _git(cmd: list[str], cwd: Path) -> str:
    result = subprocess.run(
        ["git", *cmd],
        capture_output=True,
        text=True,
        cwd=cwd,
    )
    return result.stdout.strip()


def current_branch(repo: Path) -> str:
    return _git(["rev-parse", "--abbrev-ref", "HEAD"], repo) or "unknown"


def current_commit(repo: Path) -> str:
    return _git(["rev-parse", "--short", "HEAD"], repo) or "unknown"


def repo_name(repo: Path) -> str:
    remote = _git(["remote", "get-url", "origin"], repo)
    if remote:
        name = remote.rstrip("/").split("/")[-1]
        return name.removesuffix(".git")
    return repo.name


def default_branch(repo: Path) -> str:
    result = _git(["symbolic-ref", "refs/remotes/origin/HEAD"], repo)
    if result:
        return result.split("/")[-1]
    return "main"
