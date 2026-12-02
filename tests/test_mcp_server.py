"""Tests for the 4-tool MCP server, annotations, rate limits, and FastAPI metadata."""

import asyncio

from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest

from app import database, main, mcp_server
from app.agent import tools


def test_mcp_registers_the_four_expected_tools_with_annotations() -> None:
    tools_list = asyncio.run(mcp_server.mcp.list_tools())
    by_name = {tool.name: tool for tool in tools_list}

    assert set(by_name) == {
        "list_recent_incidents",
        "inspect_sanitized_logs",
        "trigger_rca_investigation",
        "approve_or_reject_rollback",
    }
    assert by_name["list_recent_incidents"].annotations.readOnlyHint is True
    assert by_name["inspect_sanitized_logs"].annotations.readOnlyHint is True
    assert by_name["trigger_rca_investigation"].annotations.readOnlyHint is False
    assert by_name["approve_or_reject_rollback"].annotations.destructiveHint is True


def test_list_recent_incidents_returns_full_sanitized_rca(
    tmp_path,
    monkeypatch,
) -> None:
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "incidents.db")
    database.initialize_database()
    incident_id = "mcp-list-test"
    database.create_incident(
        incident_id,
        "orders-api",
        {"event": "incident", "data": {"service": "orders-api"}},
    )
    database.update_incident(
        incident_id,
        status="AWAITING_APPROVAL",
        rca_report={
            "root_cause": "Token AKIAIOSFODNN7EXAMPLE leaked in a test log.",
            "confidence_score": 0.9,
            "affected_service": "orders-api",
            "evidence": ["Saw Bearer top.secret.token in headers"],
            "suggested_fix": "Rotate AKIAIOSFODNN7EXAMPLE credentials",
        },
    )

    incidents = mcp_server.list_recent_incidents()

    assert len(incidents) == 1
    assert incidents[0]["id"] == incident_id
    assert incidents[0]["rca_status"] == "READY"
    assert incidents[0]["confidence_score"] == 0.9
    assert "AKIAIOSFODNN7EXAMPLE" not in incidents[0]["root_cause"]
    assert "[REDACTED_SECRET]" in incidents[0]["root_cause"]
    assert incidents[0]["evidence"] == ["Saw [REDACTED_TOKEN] in headers"]
    assert "[REDACTED_SECRET]" in incidents[0]["suggested_fix"]


def test_inspect_sanitized_logs_supports_filtering_and_legacy_mocks(
    tmp_path,
    monkeypatch,
) -> None:
    log_file = tmp_path / "app.log"
    log_file.write_text(
        "2026-12-01 ERROR [orders-api] timeout ghp_0123456789abcdefghijklmnopqrstuvwxyz\n"
        "2026-12-01 ERROR [session-cache] redis OOM\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(tools, "LOG_FILE", log_file)

    filtered = mcp_server.inspect_sanitized_logs(max_lines=10, service_filter="orders-api")
    assert "orders-api" in filtered
    assert "session-cache" not in filtered
    assert "ghp_0123456789" not in filtered
    assert "[REDACTED_TOKEN]" in filtered

    monkeypatch.setattr(
        mcp_server,
        "read_recent_logs",
        lambda: "API key: [REDACTED_SECRET]",
    )
    assert mcp_server.inspect_sanitized_logs() == "API key: [REDACTED_SECRET]"


def test_trigger_rca_investigation_writes_logs_and_returns_full_rca(
    tmp_path,
    monkeypatch,
) -> None:
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "incidents.db")
    monkeypatch.setattr(tools, "LOG_FILE", tmp_path / "logs" / "app.log")
    database.initialize_database()
    report = {
        "root_cause": "The connection pool limit was too low.",
        "confidence_score": 0.91,
        "affected_service": "orders-api",
        "evidence": ["PoolAcquireTimeoutError"],
        "suggested_fix": "Increase the pool limit.",
    }
    monkeypatch.setattr(
        mcp_server,
        "stream_agent",
        lambda _alert: iter(
            [
                {"type": "step", "step": 1, "message": "Gathered evidence"},
                {"type": "report", "report": report},
            ]
        ),
    )

    result = mcp_server.trigger_rca_investigation(
        "orders-api",
        "Database pool exhausted; credential AKIAIOSFODNN7EXAMPLE",
    )

    incident = database.get_incident(result["incident_id"])
    assert result["status"] == "AWAITING_APPROVAL"
    assert result["root_cause"] == "The connection pool limit was too low."
    assert result["confidence_score"] == 0.91
    assert result["evidence"] == ["PoolAcquireTimeoutError"]
    assert result["suggested_fix"] == "Increase the pool limit."
    assert incident is not None
    assert incident["status"] == "AWAITING_APPROVAL"
    assert "AKIAIOSFODNN7EXAMPLE" not in incident["trace_events"][0]["data"]["error"]
    assert incident["rca_report"] == report
    written_logs = (tmp_path / "logs" / "app.log").read_text(encoding="utf-8")
    assert "orders-api" in written_logs
    assert "AKIAIOSFODNN7EXAMPLE" not in written_logs


def test_approve_or_reject_rollback_updates_status_and_audit_trail(
    tmp_path,
    monkeypatch,
) -> None:
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "incidents.db")
    database.initialize_database()

    database.create_incident("inc-approve", "orders-api", {"event": "incident", "data": {}})
    database.update_incident("inc-approve", status="AWAITING_APPROVAL")
    approved = mcp_server.approve_or_reject_rollback(
        "inc-approve",
        "APPROVED",
        reason="Verified pool metrics recovered",
    )
    assert approved["status"] == "RESOLVED"
    assert approved["approved_by"] == "mcp-copilot-operator"
    assert database.get_incident("inc-approve")["status"] == "RESOLVED"

    database.create_incident("inc-reject", "checkout-api", {"event": "incident", "data": {}})
    database.update_incident("inc-reject", status="AWAITING_APPROVAL")
    rejected = mcp_server.approve_or_reject_rollback(
        "inc-reject",
        "REJECTED",
        reason="False positive caused by AKIAIOSFODNN7EXAMPLE test",
    )
    assert rejected["status"] == "OPEN"
    assert "[REDACTED_SECRET]" in rejected["reason"]
    assert database.get_incident("inc-reject")["status"] == "OPEN"

    with pytest.raises(ValueError):
        mcp_server.approve_or_reject_rollback("inc-reject", "APPROVED")


def test_mcp_info_endpoint_lists_transport_and_four_tools() -> None:
    with TestClient(main.app) as client:
        response = client.get("/mcp/info")

    assert response.status_code == 200
    payload = response.json()
    assert payload["server_url"] == "/mcp"
    assert payload["transport"] == "Streamable HTTP"
    assert len(payload["tools"]) == 4
    assert {tool["name"] for tool in payload["tools"]} == {
        "list_recent_incidents",
        "inspect_sanitized_logs",
        "trigger_rca_investigation",
        "approve_or_reject_rollback",
    }


def test_mcp_streamable_http_endpoint_lists_tools_and_enforces_optional_token(
    monkeypatch,
) -> None:
    headers = {
        "accept": "application/json, text/event-stream",
        "content-type": "application/json",
    }
    monkeypatch.setattr(main.settings, "mcp_auth_token", None)
    main.mcp_rate_limiter.reset()

    with TestClient(main.app) as client:
        initialized = client.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            },
        )
        session_id = initialized.headers.get("mcp-session-id")
        listed = client.post(
            "/mcp",
            headers={
                **headers,
                "mcp-session-id": session_id or "",
                "mcp-protocol-version": "2025-03-26",
            },
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {},
            },
        )

    assert initialized.status_code == 200
    assert session_id
    assert listed.status_code == 200
    assert all(
        name in listed.text
        for name in (
            "list_recent_incidents",
            "inspect_sanitized_logs",
            "trigger_rca_investigation",
            "approve_or_reject_rollback",
        )
    )

    monkeypatch.setattr(main.settings, "mcp_auth_token", SecretStr("mcp-secret-token"))
    with TestClient(main.app) as client:
        unauth = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "pytest", "version": "1.0"}}})
    assert unauth.status_code == 401


def test_incident_rate_limiter_returns_429_when_exhausted(monkeypatch) -> None:
    tight_limiter = main.TokenBucketRateLimiter(capacity=1.0, refill_per_second=0.01)
    monkeypatch.setattr(main, "incident_rate_limiter", tight_limiter)
    monkeypatch.setattr(main, "_process_incident", lambda *_args: None)

    with TestClient(main.app) as client:
        first = client.post("/incidents", json={"scenario": "db_pool_exhaustion"})
        second = client.post("/incidents", json={"scenario": "db_pool_exhaustion"})

    assert first.status_code == 202
    assert second.status_code == 429
    assert "Retry-After" in second.headers
