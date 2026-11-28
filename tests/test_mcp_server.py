"""Tests for the MCP server tools and FastAPI endpoint metadata."""

import asyncio

from fastapi.testclient import TestClient

from app import database, main, mcp_server


def test_mcp_registers_the_three_expected_tools() -> None:
    tools = asyncio.run(mcp_server.mcp.list_tools())

    assert {tool.name for tool in tools} == {
        "list_recent_incidents",
        "inspect_sanitized_logs",
        "trigger_rca_investigation",
    }


def test_list_recent_incidents_returns_sanitized_rca_status(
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
            "evidence": ["synthetic evidence"],
            "suggested_fix": "rotate credentials",
        },
    )

    incidents = mcp_server.list_recent_incidents()

    assert len(incidents) == 1
    assert incidents[0]["id"] == incident_id
    assert incidents[0]["rca_status"] == "READY"
    assert "AKIAIOSFODNN7EXAMPLE" not in incidents[0]["root_cause"]
    assert "[REDACTED_SECRET]" in incidents[0]["root_cause"]


def test_inspect_sanitized_logs_uses_scrubbed_log_tool(monkeypatch) -> None:
    monkeypatch.setattr(
        mcp_server,
        "read_recent_logs",
        lambda: "API key: [REDACTED_SECRET]",
    )

    assert mcp_server.inspect_sanitized_logs() == "API key: [REDACTED_SECRET]"


def test_trigger_rca_investigation_persists_sanitized_incident(
    tmp_path,
    monkeypatch,
) -> None:
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "incidents.db")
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
    assert incident is not None
    assert incident["status"] == "AWAITING_APPROVAL"
    assert (
        "AKIAIOSFODNN7EXAMPLE"
        not in incident["trace_events"][0]["data"]["error"]
    )
    assert incident["rca_report"] == report


def test_mcp_info_endpoint_lists_transport_and_tools() -> None:
    with TestClient(main.app) as client:
        response = client.get("/mcp/info")

    assert response.status_code == 200
    payload = response.json()
    assert payload["server_url"] == "/mcp"
    assert payload["transport"] == "Streamable HTTP"
    assert len(payload["tools"]) == 3


def test_mcp_streamable_http_endpoint_lists_tools() -> None:
    headers = {
        "accept": "application/json, text/event-stream",
        "content-type": "application/json",
    }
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
        )
    )
