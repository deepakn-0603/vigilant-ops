"""HTTP and event-stream tests for the incident command center."""

from fastapi.testclient import TestClient
from fastapi import HTTPException
import pytest

from app import database, main
from app.agent import tools
from app import mock_service
from app.schemas import AlertPayload


def test_command_center_streams_rca_and_resolves_incident(monkeypatch) -> None:
    alert = AlertPayload(
        affected_service="session-cache",
        error_message="Redis Memory Spike",
    )
    monkeypatch.setitem(main.SCENARIOS, "redis_memory_spike", lambda: alert)

    def fake_stream_agent(_alert):
        yield {
            "type": "step",
            "step": 1,
            "message": "Scrubbed 1 sensitive value from logs",
            "latency_ms": 3.2,
            "kind": "success",
        }
        yield {
            "type": "report",
            "report": {
                "root_cause": "Redis reached its configured memory limit.",
                "confidence_score": 0.91,
                "affected_service": "session-cache",
                "evidence": ["The Redis log reports an OOM write rejection."],
                "suggested_fix": "Review cache TTLs and memory limits.",
            },
        }

    monkeypatch.setattr(main, "stream_agent", fake_stream_agent)
    with TestClient(main.app) as client:
        page = client.get("/")
        assert page.status_code == 200
        assert "Incident command" in page.text
        assert "Recent Incidents History" in page.text

        started = client.post(
            "/incidents",
            json={"scenario": "redis_memory_spike"},
        )
        assert started.status_code == 202
        incident_id = started.json()["incident_id"]

        events = client.get(f"/incidents/{incident_id}/events")
        assert events.status_code == 200
        assert "event: step" in events.text
        assert "Scrubbed 1 sensitive value" in events.text
        assert "event: report" in events.text
        assert "Redis reached its configured memory limit." in events.text
        assert (
            'event: complete\ndata: {"status":"AWAITING_APPROVAL"}' in events.text
        )

        approval = client.post(f"/incidents/{incident_id}/approve")
        assert approval.status_code == 200
        assert approval.json()["status"] == "RESOLVED"
        assert approval.json()["approved_by"] == "@guest-operator"
        incidents = client.get("/incidents")
        persisted = next(
            item for item in incidents.json() if item["id"] == incident_id
        )
        assert persisted["status"] == "RESOLVED"
        assert persisted["resolved_at"] is not None
        assert persisted["approved_by"] == "@guest-operator"
        assert persisted["rca_report"]["root_cause"] == (
            "Redis reached its configured memory limit."
        )


def test_rollback_cannot_be_approved_before_rca(monkeypatch) -> None:
    incident_id = "pending-approval-test"
    database.create_incident(
        incident_id,
        "orders-api",
        {"event": "incident", "data": {"service": "orders-api"}},
    )

    with pytest.raises(HTTPException) as error:
        main.approve_rollback(incident_id)

    assert error.value.status_code == 409


def test_chaos_scenarios_write_distinct_logs_and_scrub_fake_credentials(
    tmp_path, monkeypatch
) -> None:
    log_file = tmp_path / "app.log"
    monkeypatch.setattr(mock_service, "LOG_FILE", log_file)
    monkeypatch.setattr(tools, "LOG_FILE", log_file)

    alerts = [
        mock_service.simulate_db_crash(),
        mock_service.simulate_bad_git_commit_deploy(),
        mock_service.simulate_redis_memory_spike(),
    ]
    raw_logs = log_file.read_text(encoding="utf-8")
    scrubbed_logs = tools.read_recent_logs()

    assert len({alert.error_message for alert in alerts}) == 3
    assert "AKIAIOSFODNN7EXAMPLE" in raw_logs
    assert "[REDACTED_SECRET]" in scrubbed_logs
    assert "[REDACTED_TOKEN]" in scrubbed_logs
    assert "AKIAIOSFODNN7EXAMPLE" not in scrubbed_logs
    assert "demo-token-for-scrubber" not in scrubbed_logs
