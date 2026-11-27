"""Persistence tests for SQLite-backed incidents."""

from datetime import datetime

from fastapi.testclient import TestClient

from app import database, main


def test_incident_round_trip_persists_trace_report_and_resolution() -> None:
    incident_id = "persisted-incident"
    initial_trace = {
        "event": "incident",
        "data": {"service": "orders-api"},
    }
    report = {
        "root_cause": "The connection pool was exhausted.",
        "confidence_score": 0.9,
        "affected_service": "orders-api",
        "evidence": ["PoolAcquireTimeoutError"],
        "suggested_fix": "Reduce connection hold times.",
    }
    created = database.create_incident(
        incident_id,
        "orders-api",
        initial_trace,
    )
    assert created["status"] == "OPEN"

    database.update_incident(
        incident_id,
        status="ANALYZING",
        event={"event": "status", "data": {"status": "ANALYZING"}},
    )
    database.update_incident(
        incident_id,
        status="AWAITING_APPROVAL",
        rca_report=report,
        event={"event": "report", "data": {"report": report}},
    )

    resolved = database.update_incident(
        incident_id,
        status="RESOLVED",
        expected_status="AWAITING_APPROVAL",
        resolved=True,
        event={"event": "resolved", "data": {"status": "RESOLVED"}},
    )
    assert resolved

    loaded = database.get_incident(incident_id)
    assert loaded is not None
    assert loaded["id"] == incident_id
    assert loaded["service_name"] == "orders-api"
    assert loaded["status"] == "RESOLVED"
    assert loaded["rca_report"] == report
    assert [event["event"] for event in loaded["trace_events"]] == [
        "incident",
        "status",
        "report",
        "resolved",
    ]
    assert datetime.fromisoformat(loaded["created_at"])
    assert datetime.fromisoformat(loaded["resolved_at"])
    database.initialize_database()
    assert database.get_incident(incident_id)["rca_report"] == report
    assert database.list_incidents()[0]["id"] == incident_id
    assert not database.update_incident(
        incident_id,
        status="RESOLVED",
        expected_status="AWAITING_APPROVAL",
    )


def test_incidents_endpoint_returns_persisted_records(monkeypatch) -> None:
    monkeypatch.setattr(
        main,
        "stream_agent",
        lambda _alert: iter(
            [
                {
                    "type": "report",
                    "report": {
                        "root_cause": "A test incident.",
                        "confidence_score": 0.8,
                        "affected_service": "checkout-api",
                        "evidence": ["Synthetic test evidence"],
                        "suggested_fix": "Apply the test fix.",
                    },
                }
            ]
        ),
    )

    with TestClient(main.app) as client:
        started = client.post(
            "/incidents",
            json={"scenario": "bad_git_commit_deploy"},
        )
        response = client.get("/incidents")

    assert started.status_code == 202
    assert response.status_code == 200
    incident = next(
        item
        for item in response.json()
        if item["id"] == started.json()["incident_id"]
    )
    assert incident["service_name"] == "checkout-api"
    assert incident["status"] == "AWAITING_APPROVAL"
    assert incident["rca_report"]["root_cause"] == "A test incident."
