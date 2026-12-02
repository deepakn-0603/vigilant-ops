"""Tests for local and GitHub-backed recent commit history."""

import subprocess
from types import SimpleNamespace

import httpx
from pydantic import SecretStr

from app.agent import tools
from app.config import settings


def test_check_git_history_uses_local_git_when_repository_is_unconfigured(
    monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "default_github_repo", None)
    monkeypatch.setattr(settings, "github_token", None)
    monkeypatch.setattr(
        tools.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout="local commits"),
    )

    assert tools.check_git_history() == "local commits"


def test_check_git_history_uses_github_when_repo_is_configured(monkeypatch) -> None:
    commits = [
        {
            "sha": "0123456789abcdef",
            "commit": {
                "author": {"name": "Example Author", "date": "2026-11-27T08:00:00Z"},
                "message": "Fix connection pool\n\nAdditional details",
            },
        }
    ]
    monkeypatch.setattr(settings, "default_github_repo", "owner/project")
    monkeypatch.setattr(settings, "github_token", SecretStr("github-test-token"))
    request = {}

    def fake_get(url, **kwargs):
        request["url"] = url
        request.update(kwargs)
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: commits,
        )

    monkeypatch.setattr(tools.httpx, "get", fake_get)

    history = tools.check_git_history()

    assert request["url"] == "https://api.github.com/repos/owner/project/commits"
    assert request["params"] == {"per_page": 5}
    assert request["headers"]["Authorization"] == "Bearer github-test-token"
    assert history == (
        "0123456789ab | Example Author | 2026-11-27T08:00:00Z | "
        "Fix connection pool"
    )


def test_check_git_history_falls_back_to_github_when_git_is_missing(
    monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "default_github_repo", "owner/project")
    monkeypatch.setattr(settings, "github_token", None)
    monkeypatch.setattr(
        tools.subprocess,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(FileNotFoundError("git")),
    )
    request = httpx.Request("GET", "https://api.github.com/repos/owner/project/commits")
    response = httpx.Response(
        200,
        request=request,
        json=[
            {
                "sha": "abcdef0123456789",
                "commit": {
                    "author": {"name": "Author", "date": "2026-11-27T08:00:00Z"},
                    "message": "GitHub fallback commit",
                },
            }
        ],
    )
    requested = {}

    def fake_get(url, **kwargs):
        requested["url"] = url
        requested.update(kwargs)
        return response

    monkeypatch.setattr(tools.httpx, "get", fake_get)

    history = tools.check_git_history()

    assert "GitHub fallback commit" in history
    assert requested["params"] == {"per_page": 5}
    assert requested["headers"]["Accept"] == "application/vnd.github+json"


def test_check_git_history_returns_safe_fallback_when_unavailable(monkeypatch) -> None:
    monkeypatch.setattr(settings, "default_github_repo", None)
    monkeypatch.setattr(settings, "github_token", None)
    monkeypatch.setattr(
        tools.subprocess,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(OSError("git unavailable")),
    )

    assert tools.check_git_history() == tools.GITHUB_HISTORY_FALLBACK


def test_check_git_history_returns_safe_fallback_when_github_fails(
    monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "default_github_repo", "owner/project")
    monkeypatch.setattr(settings, "github_token", None)
    monkeypatch.setattr(
        tools.httpx,
        "get",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            httpx.ConnectError("network unavailable")
        ),
    )

    assert tools.check_git_history() == tools.GITHUB_HISTORY_FALLBACK


def test_check_git_history_fetches_commit_diff_and_scrubs_secrets(
    monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "default_github_repo", None)
    monkeypatch.setattr(settings, "github_token", None)
    requested_urls: list[str] = []

    def fake_get(url, **kwargs):
        requested_urls.append(url)
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {
                "sha": "9f2c1ab000000000",
                "commit": {
                    "author": {"name": "Dev", "date": "2026-11-28T00:00:00Z"},
                    "message": "Update DB config",
                },
                "files": [
                    {
                        "filename": "app/config.py",
                        "status": "modified",
                        "patch": "+DATABASE_URL=redis://:secretpass@redis:6379",
                    }
                ],
            },
        )

    monkeypatch.setattr(tools.httpx, "get", fake_get)

    history = tools.check_git_history(
        repository="acme/checkout-api",
        commit_sha="9f2c1ab000000000",
        include_diffs=True,
    )

    assert requested_urls == [
        "https://api.github.com/repos/acme/checkout-api/commits/9f2c1ab000000000"
    ]
    assert "[modified] app/config.py" in history
    assert "secretpass" not in history
    assert "redis://:[REDACTED]@redis:6379" in history


def test_check_git_history_handles_git_timeout(monkeypatch) -> None:
    monkeypatch.setattr(settings, "default_github_repo", None)
    monkeypatch.setattr(settings, "github_token", None)

    def raise_timeout(*args, **kwargs):
        assert kwargs.get("timeout") == 5
        raise subprocess.TimeoutExpired(cmd="git", timeout=5)

    monkeypatch.setattr(tools.subprocess, "run", raise_timeout)

    assert tools.check_git_history() == tools.GITHUB_HISTORY_FALLBACK
