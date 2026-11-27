"""Deterministic local evidence-gathering tools."""

import subprocess
from pathlib import Path

import httpx

from app.config import settings
from app.guardrails.scrubber import scrub_sensitive_data
from app.knowledge.runbooks import search_runbooks

LOG_FILE = Path(__file__).resolve().parents[2] / "logs" / "app.log"
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
GITHUB_HISTORY_FALLBACK = (
    "No recent Git history available in containerized environment."
)


def read_recent_logs(max_lines: int = 100) -> str:
    """Return the most recent application log lines."""
    if max_lines < 1:
        raise ValueError("max_lines must be greater than zero")

    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not LOG_FILE.exists():
        LOG_FILE.touch()
        return (
            "No local application log entries recorded yet; rely on alert payload "
            "and GitHub commit diff."
        )

    with LOG_FILE.open("r", encoding="utf-8") as log_file:
        recent_logs = "".join(log_file.readlines()[-max_lines:])
    return scrub_sensitive_data(recent_logs)


def search_past_runbooks(query: str) -> str:
    """Search the local incident post-mortems for related evidence."""
    matches = search_runbooks(query)
    if not matches:
        return "No relevant past incident runbooks found."

    return "\n\n".join(
        f"Runbook: {match['title']} (similarity: {match['similarity']:.3f})\n"
        f"Incident: {match['incident']}\n"
        f"Resolution: {match['resolution']}"
        for match in matches
    )


def check_git_history() -> str:
    """Return recent local commits, preferring configured GitHub history."""
    if settings.default_github_repo:
        return _fetch_github_history(settings.default_github_repo)

    try:
        result = subprocess.run(
            ["git", "log", "-n", "5", "--stat"],
            cwd=REPOSITORY_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
    except (FileNotFoundError, subprocess.SubprocessError, OSError):
        return _fetch_github_history(settings.default_github_repo)

    if result.returncode == 0:
        return result.stdout.strip() or "No commits found in Git history."
    return _fetch_github_history(settings.default_github_repo)


def _fetch_github_history(repository: str | None) -> str:
    """Fetch and format the latest five commits when Git history is unavailable."""
    if not repository:
        return GITHUB_HISTORY_FALLBACK

    owner, separator, repo = repository.partition("/")
    if not separator or not owner.strip() or not repo.strip() or "/" in repo:
        return GITHUB_HISTORY_FALLBACK

    headers = {"Accept": "application/vnd.github+json"}
    if settings.github_token:
        headers["Authorization"] = (
            f"Bearer {settings.github_token.get_secret_value()}"
        )

    try:
        response = httpx.get(
            f"https://api.github.com/repos/{owner}/{repo}/commits",
            params={"per_page": 5},
            headers=headers,
            timeout=10.0,
        )
        response.raise_for_status()
        commits = response.json()
    except (httpx.HTTPError, ValueError):
        return GITHUB_HISTORY_FALLBACK

    if not isinstance(commits, list) or not commits:
        return GITHUB_HISTORY_FALLBACK

    formatted_commits = []
    for item in commits[:5]:
        if not isinstance(item, dict):
            continue
        sha = item.get("sha")
        commit = item.get("commit")
        if not isinstance(sha, str) or not isinstance(commit, dict):
            continue
        author = commit.get("author")
        author = author if isinstance(author, dict) else {}
        author_name = author.get("name")
        author_name = author_name if isinstance(author_name, str) else "Unknown author"
        commit_date = author.get("date")
        commit_date = commit_date if isinstance(commit_date, str) else "Unknown date"
        message = commit.get("message")
        message = (
            message.splitlines()[0]
            if isinstance(message, str) and message
            else "No commit message"
        )
        formatted_commits.append(
            f"{sha[:12]} | {author_name} | {commit_date} | {message}"
        )

    if not formatted_commits:
        return GITHUB_HISTORY_FALLBACK
    return "\n".join(formatted_commits)
