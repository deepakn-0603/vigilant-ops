"""Deterministic local evidence-gathering tools."""

import subprocess
from pathlib import Path

from app.guardrails.scrubber import scrub_sensitive_data
from app.knowledge.runbooks import search_runbooks

LOG_FILE = Path(__file__).resolve().parents[2] / "logs" / "app.log"
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]


def read_recent_logs(max_lines: int = 100) -> str:
    """Return the most recent application log lines."""
    if max_lines < 1:
        raise ValueError("max_lines must be greater than zero")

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
    """Return the five most recent commit summaries and file statistics."""
    result = subprocess.run(
        ["git", "log", "-n", "5", "--stat"],
        cwd=REPOSITORY_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        detail = result.stderr.strip() or "git log returned a non-zero exit code"
        return f"Git history unavailable (exit {result.returncode}): {detail}"
    return result.stdout.strip() or "No commits found in Git history."
