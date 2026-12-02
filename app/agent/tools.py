"""Deterministic local evidence-gathering tools."""

import subprocess
from pathlib import Path
from typing import Any

import httpx

from app.config import settings
from app.guardrails.scrubber import scrub_sensitive_data
from app.knowledge.runbooks import search_runbooks

LOG_FILE = Path(__file__).resolve().parents[2] / "logs" / "app.log"
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
GITHUB_HISTORY_FALLBACK = (
    "No recent Git history available in containerized environment."
)
_MAX_PATCH_CHARS = 500
_MAX_TOTAL_DIFF_CHARS = 2000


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


def check_git_history(
    repository: str | None = None,
    commit_sha: str | None = None,
    include_diffs: bool = False,
) -> str:
    """Return recent local commits or GitHub commits/diffs, always scrubbed."""
    target_repo = repository or settings.default_github_repo
    if target_repo:
        return _fetch_github_history(
            target_repo,
            commit_sha=commit_sha,
            include_diffs=include_diffs,
        )

    try:
        result = subprocess.run(
            ["git", "log", "-n", "5", "--stat"],
            cwd=REPOSITORY_ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
    except (FileNotFoundError, subprocess.SubprocessError, OSError):
        return _fetch_github_history(
            target_repo,
            commit_sha=commit_sha,
            include_diffs=include_diffs,
        )

    if result.returncode == 0:
        output = result.stdout.strip()
        return scrub_sensitive_data(output) if output else "No commits found in Git history."
    return _fetch_github_history(
        target_repo,
        commit_sha=commit_sha,
        include_diffs=include_diffs,
    )


def _github_headers() -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json"}
    if settings.github_token:
        headers["Authorization"] = (
            f"Bearer {settings.github_token.get_secret_value()}"
        )
    return headers


def _format_commit_patch(commit_detail: dict[str, Any]) -> str:
    """Format compact, scrubbed file patches from a GitHub commit detail payload."""
    files = commit_detail.get("files")
    if not isinstance(files, list) or not files:
        return ""
    snippets: list[str] = []
    total_chars = 0
    for file_info in files[:5]:
        if not isinstance(file_info, dict):
            continue
        filename = file_info.get("filename")
        status = file_info.get("status") or "modified"
        patch = file_info.get("patch")
        if not isinstance(filename, str):
            continue
        line = f"  [{status}] {filename}"
        if isinstance(patch, str) and patch.strip():
            trimmed = patch.strip()[:_MAX_PATCH_CHARS]
            if len(patch.strip()) > _MAX_PATCH_CHARS:
                trimmed += "\n  ... (diff truncated)"
            line += f"\n{trimmed}"
        if total_chars + len(line) > _MAX_TOTAL_DIFF_CHARS:
            break
        snippets.append(line)
        total_chars += len(line)
    return "\n".join(snippets)


def _fetch_commit_detail(
    owner: str,
    repo: str,
    sha: str,
    headers: dict[str, str],
) -> dict[str, Any] | None:
    try:
        response = httpx.get(
            f"https://api.github.com/repos/{owner}/{repo}/commits/{sha}",
            headers=headers,
            timeout=10.0,
        )
        response.raise_for_status()
        payload = response.json()
    except (httpx.HTTPError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def _format_commit_line(item: dict[str, Any]) -> str | None:
    sha = item.get("sha")
    commit = item.get("commit")
    if not isinstance(sha, str) or not isinstance(commit, dict):
        return None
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
    return f"{sha[:12]} | {author_name} | {commit_date} | {message}"


def _fetch_github_history(
    repository: str | None,
    *,
    commit_sha: str | None = None,
    include_diffs: bool = False,
) -> str:
    """Fetch and format recent GitHub commits and optional file diffs."""
    if not repository:
        return GITHUB_HISTORY_FALLBACK

    owner, separator, repo = repository.partition("/")
    if not separator or not owner.strip() or not repo.strip() or "/" in repo:
        return GITHUB_HISTORY_FALLBACK

    headers = _github_headers()

    if commit_sha:
        detail = _fetch_commit_detail(owner, repo, commit_sha, headers)
        if detail is not None:
            summary_line = _format_commit_line(detail)
            patch_text = _format_commit_patch(detail)
            combined = summary_line or f"Commit {commit_sha[:12]}"
            if patch_text:
                combined = f"{combined}\n{patch_text}"
            return scrub_sensitive_data(combined)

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
    for index, item in enumerate(commits[:5]):
        if not isinstance(item, dict):
            continue
        line = _format_commit_line(item)
        if not line:
            continue
        if include_diffs and index < 2 and isinstance(item.get("sha"), str):
            detail = _fetch_commit_detail(owner, repo, item["sha"], headers)
            if detail is not None:
                patch_text = _format_commit_patch(detail)
                if patch_text:
                    line = f"{line}\n{patch_text}"
        formatted_commits.append(line)

    if not formatted_commits:
        return GITHUB_HISTORY_FALLBACK
    return scrub_sensitive_data("\n".join(formatted_commits))
