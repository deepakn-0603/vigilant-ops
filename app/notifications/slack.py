"""Slack Block Kit notifications for completed incident RCA reports."""

import httpx

from app.config import settings
from app.schemas import RCAReport


def build_rca_blocks(report: RCAReport) -> list[dict[str, object]]:
    """Create a concise Slack Block Kit layout for an RCA report."""
    confidence = f"{report.confidence_score:.0%}"
    return [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": "Incident RCA complete",
                "emoji": True,
            },
        },
        {
            "type": "section",
            "fields": [
                {
                    "type": "mrkdwn",
                    "text": f"*Affected Service*\n{report.affected_service}",
                },
                {
                    "type": "mrkdwn",
                    "text": f"*Confidence Score*\n{confidence}",
                },
            ],
        },
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"*Root Cause*\n{report.root_cause}"},
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*Suggested Remediation*\n{report.suggested_fix}",
            },
        },
    ]


def notify_slack(
    report: RCAReport,
    webhook_url: str | None = None,
) -> bool:
    """Post the RCA to Slack; return False without making a request if disabled."""
    configured_url = webhook_url
    if configured_url is None and settings.slack_webhook_url is not None:
        configured_url = settings.slack_webhook_url.get_secret_value()
    if not configured_url:
        return False

    response = httpx.post(
        configured_url,
        json={"blocks": build_rca_blocks(report)},
        timeout=10.0,
    )
    response.raise_for_status()
    return True
