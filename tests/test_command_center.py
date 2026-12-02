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

        unauth_approval = client.post(f"/incidents/{incident_id}/approve")
        assert unauth_approval.status_code == 401

        guest = client.post("/auth/guest")
        assert guest.status_code == 200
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


def test_redact_preview_endpoint_and_zero_leak_lab_ui() -> None:
    dirty = (
        "ERROR redis://:supersecret@cache.prod:6379 "
        "aws=AKIAIOSFODNN7EXAMPLE "
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig123 "
        "owner=oncall@acme.com"
    )
    with TestClient(main.app) as client:
        page = client.get("/")
        preview = client.post("/api/redact-preview", json={"raw_text": dirty})

    assert page.status_code == 200
    assert "Zero-Leak Lab" in page.text
    assert "Load Sample Dirty Payload" in page.text
    assert "Preview Redaction Diff" in page.text
    assert "Architecture &amp; Evals" in page.text
    assert "5.00 / 5" in page.text
    assert "Copy Fix" in page.text

    assert preview.status_code == 200
    payload = preview.json()
    assert payload["redacted_count"] >= 4
    assert "supersecret" not in payload["scrubbed_text"]
    assert "AKIAIOSFODNN7EXAMPLE" not in payload["scrubbed_text"]
    assert "oncall@acme.com" not in payload["scrubbed_text"]
    assert "redis://:[REDACTED]@cache.prod:6379" in payload["scrubbed_text"]


def test_custom_payload_rca_and_sse_after_cursor_resumption(
    tmp_path, monkeypatch
) -> None:
    log_file = tmp_path / "logs" / "app.log"
    monkeypatch.setattr(main, "LOG_FILE", log_file)
    monkeypatch.setattr(tools, "LOG_FILE", log_file)
    captured_alerts: list[AlertPayload] = []

    def fake_stream_agent(alert: AlertPayload):
        captured_alerts.append(alert)
        yield {"type": "step", "step": 1, "message": "Scrubbed 1 sensitive values from logs", "latency_ms": 1.0, "kind": "success"}
        yield {
            "type": "report",
            "report": {
                "root_cause": "Pool exhausted by slow query.",
                "confidence_score": 0.89,
                "affected_service": alert.affected_service,
                "evidence": ["PoolAcquireTimeoutError"],
                "suggested_fix": "Add statement timeout.",
            },
        }

    monkeypatch.setattr(main, "stream_agent", fake_stream_agent)
    with TestClient(main.app) as client:
        started = client.post(
            "/incidents",
            json={
                "scenario": "custom_payload",
                "service_name": "payments-api",
                "raw_logs": "PoolAcquireTimeoutError key=AKIAIOSFODNN7EXAMPLE",
            },
        )
        assert started.status_code == 202
        incident_id = started.json()["incident_id"]

        resumed = client.get(f"/incidents/{incident_id}/events?after=2")

    assert len(captured_alerts) == 1
    assert "AKIAIOSFODNN7EXAMPLE" not in captured_alerts[0].error_message
    assert "event: incident" not in resumed.text
    assert "event: report" in resumed.text
    assert "id: " in resumed.text
