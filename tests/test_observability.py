"""Tests for WAL persistence, FAILED status transitions, health, metrics, and async SSE."""

import sqlite3
import time

from fastapi.testclient import TestClient

from app import database, main


def test_sqlite_uses_wal_mode_and_migrates_legacy_check_constraint(tmp_path, monkeypatch) -> None:
    legacy_db = tmp_path / "legacy.db"
    conn = sqlite3.connect(legacy_db)
    conn.execute(
        """
        CREATE TABLE incidents (
            id TEXT PRIMARY KEY,
            service_name TEXT NOT NULL,
            status TEXT NOT NULL CHECK (
                status IN ('OPEN', 'ANALYZING', 'AWAITING_APPROVAL', 'RESOLVED')
            ),
            created_at TEXT NOT NULL,
            resolved_at TEXT,
            trace_events TEXT NOT NULL DEFAULT '[]',
            rca_report TEXT,
            approved_by TEXT
        )
        """
    )
    conn.execute(
        "INSERT INTO incidents (id, service_name, status, created_at) "
        "VALUES ('legacy-1', 'orders-api', 'OPEN', '2026-11-01T00:00:00Z')"
    )
    conn.commit()
    conn.close()

    monkeypatch.setattr(database, "DB_PATH", legacy_db)
    database.initialize_database()

    with database._connection() as migrated:
        mode = migrated.execute("PRAGMA journal_mode").fetchone()[0]
    assert mode.lower() == "wal"

    updated = database.update_incident(
        "legacy-1",
        status="FAILED",
        event={"event": "analysis_error", "data": {"message": "LLM failure"}},
    )
    assert updated is True
    loaded = database.get_incident("legacy-1")
    assert loaded is not None
    assert loaded["status"] == "FAILED"


def test_failed_investigation_sets_failed_status_and_streams_complete_event(
    monkeypatch,
) -> None:
    def broken_stream(_alert):
        raise RuntimeError("Groq 429 rate limit")

    monkeypatch.setattr(main, "stream_agent", broken_stream)
    monkeypatch.setitem(
        main.SCENARIOS,
        "db_pool_exhaustion",
        lambda: main.AlertPayload(
            affected_service="orders-api",
            error_message="Pool exhausted",
        ),
    )

    with TestClient(main.app) as client:
        started = client.post("/incidents", json={"scenario": "db_pool_exhaustion"})
        assert started.status_code == 202
        incident_id = started.json()["incident_id"]

        events = client.get(f"/incidents/{incident_id}/events")
        assert events.status_code == 200
        assert "event: analysis_error" in events.text
        assert 'event: complete\ndata: {"status":"FAILED"}' in events.text

    persisted = database.get_incident(incident_id)
    assert persisted is not None
    assert persisted["status"] == "FAILED"


def test_health_and_metrics_endpoints(monkeypatch) -> None:
    database.create_incident(
        "metrics-resolved",
        "orders-api",
        {"event": "incident", "data": {"service": "orders-api"}},
    )
    database.update_incident(
        "metrics-resolved",
        status="AWAITING_APPROVAL",
        rca_report={
            "root_cause": "Pool exhausted",
            "confidence_score": 0.9,
            "affected_service": "orders-api",
            "evidence": ["Timeout"],
            "suggested_fix": "Increase pool",
        },
        event={
            "event": "step",
            "data": {
                "step": 1,
                "message": "Scrubbed 2 sensitive values from logs",
                "scrubbed_count": 2,
                "latency_ms": 10.0,
            },
        },
    )
    database.update_incident(
        "metrics-resolved",
        status="RESOLVED",
        resolved=True,
        event={
            "event": "step",
            "data": {
                "step": 2,
                "message": "Generating structured RCA",
                "latency_ms": 90.0,
            },
        },
    )
    database.create_incident(
        "metrics-failed",
        "checkout-api",
        {"event": "incident", "data": {"service": "checkout-api"}},
    )
    database.update_incident("metrics-failed", status="FAILED")

    with TestClient(main.app) as client:
        health = client.get("/health")
        metrics = client.get("/metrics")

    assert health.status_code == 200
    assert health.json() == {
        "status": "ok",
        "db": "connected",
        "version": main.app.version,
    }
    assert metrics.status_code == 200
    payload = metrics.json()
    assert payload["total_incidents"] == 2
    assert payload["incidents_by_status"]["RESOLVED"] == 1
    assert payload["incidents_by_status"]["FAILED"] == 1
    assert payload["average_rca_latency_ms"] == 100.0
    assert payload["total_scrubbed_secrets"] == 2

    monkeypatch.setattr(
        database,
        "check_health",
        lambda: (_ for _ in ()).throw(sqlite3.OperationalError("db locked")),
    )
    with TestClient(main.app) as client:
        unhealthy = client.get("/health")
    assert unhealthy.status_code == 503
    assert unhealthy.json()["db"] == "disconnected"


def test_sse_stream_closes_cleanly_on_max_duration(monkeypatch) -> None:
    database.create_incident(
        "stalled-incident",
        "orders-api",
        {"event": "incident", "data": {"service": "orders-api"}},
    )
    database.update_incident("stalled-incident", status="ANALYZING")
    monkeypatch.setattr(main, "_SSE_POLL_INTERVAL_SECONDS", 0.01)
    monkeypatch.setattr(main, "_SSE_MAX_DURATION_SECONDS", 0.03)

    started = time.monotonic()
    with TestClient(main.app) as client:
        response = client.get("/incidents/stalled-incident/events")
    elapsed = time.monotonic() - started

    assert response.status_code == 200
    assert "Event stream timed out waiting for completion." in response.text
    assert elapsed < 2.0


def test_expanded_runbooks_and_resolved_incident_indexing() -> None:
    from app.knowledge.runbooks import search_runbooks

    kafka = search_runbooks("Kafka max.poll.interval.ms rebalance consumer lag", max_results=1)
    k8s = search_runbooks("CrashLoopBackOff exit code 137 OOMKilled memory limit", max_results=1)
    env = search_runbooks("required environment variable SMTP_RELAY_HOST not set startup", max_results=1)

    assert kafka[0]["title"] == "Kafka Consumer Lag"
    assert k8s[0]["title"] == "Kubernetes CrashLoopBackOff (OOMKilled)"
    assert env[0]["title"] == "Missing Required Environment Variable"

    database.create_incident("resolved-rb-1", "payment-router", {"event": "incident", "data": {}})
    database.update_incident(
        "resolved-rb-1",
        status="RESOLVED",
        resolved=True,
        rca_report={
            "root_cause": "Stale DNS SRV cache in payment-router sidecar",
            "confidence_score": 0.94,
            "affected_service": "payment-router",
            "evidence": ["SRV lookup failed"],
            "suggested_fix": "Flush Envoy DNS cache and lower TTL to 15s",
        },
    )

    learned = search_runbooks("payment-router Envoy DNS SRV cache stale", max_results=2)
    assert any("Resolved Incident (payment-router)" == item["title"] for item in learned)
