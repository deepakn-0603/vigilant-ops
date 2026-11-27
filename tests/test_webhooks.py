"""Tests for authenticated GitHub webhooks and Slack RCA notifications."""

import hashlib
import hmac
import json

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app import database, main
from app.notifications import slack
from app.schemas import RCAReport


def _failure_payload() -> dict[str, object]:
    return {
        "action": "completed",
        "repository": {
            "name": "incident-service",
            "full_name": "acme/incident-service",
        },
        "workflow_run": {
            "name": "Deploy",
            "display_title": "Deploy production",
            "conclusion": "failure",
            "head_branch": "main",
            "head_sha": "abc123def456",
            "html_url": "https://github.com/acme/incident-service/actions/runs/42",
        },
    }


def _report() -> RCAReport:
    return RCAReport(
        root_cause="The deployment used an invalid database host.",
        confidence_score=0.92,
        affected_service="acme/incident-service",
        evidence=["The workflow failed its database readiness probe."],
        suggested_fix="Roll back the deployment and restore the valid database host.",
    )


def test_failed_workflow_creates_incident_and_runs_agent(monkeypatch, tmp_path) -> None:
    called: list[object] = []
    notifications: list[RCAReport] = []
    log_file = tmp_path / "logs" / "app.log"
    monkeypatch.setattr(main, "LOG_FILE", log_file)
    monkeypatch.setattr(main, "run_agent", lambda alert: (called.append(alert), _report())[1])
    monkeypatch.setattr(main, "notify_slack", notifications.append)
    monkeypatch.setattr(main.settings, "github_webhook_secret", None)
    monkeypatch.setattr(main.settings, "slack_webhook_url", None)

    with TestClient(main.app) as client:
        response = client.post(
            "/webhooks/github",
            headers={"X-GitHub-Event": "workflow_run"},
            json=_failure_payload(),
        )

    assert response.status_code == 202
    result = response.json()
    assert result["status"] == "OPEN"
    assert len(called) == 1
    alert = called[0]
    assert alert.affected_service == "acme/incident-service"
    assert "branch=main" in alert.error_message
    assert "commit=abc123def456" in alert.error_message
    assert "Deploy production" in alert.error_message
    incident = database.get_incident(result["incident_id"])
    assert incident is not None
    assert incident["status"] == "AWAITING_APPROVAL"
    assert incident["rca_report"] == _report().model_dump(mode="json")
    assert notifications == [_report()]
    log_record = json.loads(log_file.read_text(encoding="utf-8").splitlines()[-1])
    assert log_record["level"] == "ERROR"
    assert log_record["event"] == "github_workflow_failure"
    assert log_record["repository"] == "acme/incident-service"
    assert log_record["workflow"] == "Deploy"
    assert log_record["branch"] == "main"
    assert log_record["commit_sha"] == "abc123def456"
    assert log_record["failure_url"] == (
        "https://github.com/acme/incident-service/actions/runs/42"
    )


def test_push_and_non_failure_workflow_are_acknowledged_without_incident(
    monkeypatch,
) -> None:
    monkeypatch.setattr(main.settings, "github_webhook_secret", None)
    with TestClient(main.app) as client:
        push = client.post(
            "/webhooks/github",
            headers={"X-GitHub-Event": "push"},
            json={"ref": "refs/heads/main", "after": "abc", "commits": []},
        )
        successful_run = _failure_payload()
        successful_run["workflow_run"]["conclusion"] = "success"
        successful = client.post(
            "/webhooks/github",
            headers={"X-GitHub-Event": "workflow_run"},
            json=successful_run,
        )

    assert push.status_code == 202
    assert push.json()["status"] == "ignored"
    assert successful.status_code == 202
    assert successful.json()["status"] == "ignored"


def test_github_ping_and_zen_payloads_are_verified_with_http_200(monkeypatch) -> None:
    monkeypatch.setattr(main.settings, "github_webhook_secret", None)
    expected = {
        "status": "pong",
        "message": "GitHub webhook verified",
    }

    with TestClient(main.app) as client:
        ping = client.post(
            "/webhooks/github",
            headers={"X-GitHub-Event": "ping"},
            json={},
        )
        zen = client.post(
            "/webhooks/github",
            json={"zen": "Keep it logically awesome."},
        )

    assert ping.status_code == 200
    assert ping.json() == expected
    assert zen.status_code == 200
    assert zen.json() == expected


def test_webhook_rejects_invalid_signature_when_secret_configured(monkeypatch) -> None:
    monkeypatch.setattr(
        main.settings,
        "github_webhook_secret",
        SecretStr("test-webhook-secret"),
    )
    body = json.dumps(_failure_payload()).encode()

    with TestClient(main.app) as client:
        response = client.post(
            "/webhooks/github",
            content=body,
            headers={
                "Content-Type": "application/json",
                "X-GitHub-Event": "workflow_run",
                "X-Hub-Signature-256": "sha256=invalid",
            },
        )

    assert response.status_code == 401


def test_webhook_accepts_valid_signature_and_infers_event(monkeypatch) -> None:
    monkeypatch.setattr(
        main.settings,
        "github_webhook_secret",
        SecretStr("test-webhook-secret"),
    )
    monkeypatch.setattr(main.settings, "slack_webhook_url", None)
    monkeypatch.setattr(main, "run_agent", lambda _alert: _report())
    body = json.dumps(_failure_payload()).encode()
    signature = hmac.new(
        b"test-webhook-secret",
        body,
        hashlib.sha256,
    ).hexdigest()

    with TestClient(main.app) as client:
        response = client.post(
            "/webhooks/github",
            content=body,
            headers={
                "Content-Type": "application/json",
                "X-Hub-Signature-256": f"sha256={signature}",
            },
        )

    assert response.status_code == 202
    assert (
        database.get_incident(response.json()["incident_id"])["status"]
        == "AWAITING_APPROVAL"
    )


def test_slack_notification_uses_block_kit_and_is_optional(monkeypatch) -> None:
    report = _report()
    monkeypatch.setattr(slack.settings, "slack_webhook_url", None)
    assert slack.notify_slack(report) is False

    sent: list[dict[str, object]] = []

    def fake_post(url, *, json, timeout):
        sent.append({"url": url, "json": json, "timeout": timeout})
        return httpx.Response(200, request=httpx.Request("POST", url))

    monkeypatch.setattr(slack.httpx, "post", fake_post)
    assert slack.notify_slack(report, webhook_url="https://hooks.slack.test/secret")
    request = sent[0]
    blocks = request["json"]["blocks"]
    text = json.dumps(blocks)
    assert "Affected Service" in text
    assert "92%" in text
    assert report.root_cause in text
    assert report.suggested_fix in text


def test_slack_http_errors_are_not_silently_discarded(monkeypatch) -> None:
    monkeypatch.setattr(
        slack.httpx,
        "post",
        lambda *_args, **_kwargs: httpx.Response(
            500,
            request=httpx.Request("POST", "https://hooks.slack.test"),
        ),
    )

    with pytest.raises(httpx.HTTPStatusError):
        slack.notify_slack(_report(), webhook_url="https://hooks.slack.test")


def test_empty_webhook_settings_are_treated_as_unset() -> None:
    from app.config import Settings

    settings = Settings(slack_webhook_url="", github_webhook_secret="")

    assert settings.slack_webhook_url is None
    assert settings.github_webhook_secret is None
