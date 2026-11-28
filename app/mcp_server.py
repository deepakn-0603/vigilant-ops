"""MCP tools for incident visibility and RCA investigations."""

import logging
import os
from uuid import uuid4

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette

from app import database
from app.agent.graph import stream_agent
from app.agent.tools import read_recent_logs
from app.guardrails.scrubber import scrub_sensitive_data
from app.schemas import AlertPayload, RCAReport

logger = logging.getLogger(__name__)


def _configured_allowed_hosts() -> list[str]:
    allowed_hosts = [
        "localhost",
        "localhost:*",
        "127.0.0.1",
        "127.0.0.1:*",
        "testserver",
        "testserver:*",
    ]
    configured_hosts = os.getenv("MCP_ALLOWED_HOSTS", "")
    allowed_hosts.extend(
        host.strip() for host in configured_hosts.split(",") if host.strip()
    )
    return allowed_hosts


def list_recent_incidents(limit: int = 5) -> list[dict[str, object]]:
    """List recent incidents with status and a sanitized RCA summary."""
    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100")

    incidents = database.list_incidents(limit)
    return [
        {
            "id": incident["id"],
            "service_name": scrub_sensitive_data(incident["service_name"]),
            "status": incident["status"],
            "rca_status": "READY" if incident["rca_report"] else "PENDING",
            "created_at": incident["created_at"],
            "resolved_at": incident["resolved_at"],
            "root_cause": (
                scrub_sensitive_data(incident["rca_report"]["root_cause"])
                if incident["rca_report"]
                else None
            ),
            "approved_by": incident["approved_by"],
        }
        for incident in incidents
    ]


def inspect_sanitized_logs() -> str:
    """Read recent application logs after the PII and secret scrubber runs."""
    return read_recent_logs()


def trigger_rca_investigation(
    service_name: str,
    error_summary: str,
) -> dict[str, str]:
    """Create an incident, run its RCA investigation, and return its ID and status."""
    service = service_name.strip()
    summary = error_summary.strip()
    if not service or len(service) > 200:
        raise ValueError("service_name must contain 1 to 200 characters")
    if not summary or len(summary) > 4000:
        raise ValueError("error_summary must contain 1 to 4000 characters")

    safe_service = scrub_sensitive_data(service)
    safe_summary = scrub_sensitive_data(summary)
    alert = AlertPayload(affected_service=safe_service, error_message=safe_summary)
    incident_id = uuid4().hex
    database.create_incident(
        incident_id,
        safe_service,
        {
            "event": "incident",
            "data": {
                "incident_id": incident_id,
                "service": safe_service,
                "error": safe_summary,
                "source": "mcp",
            },
        },
    )
    database.update_incident(
        incident_id,
        status="ANALYZING",
        event={"event": "status", "data": {"status": "ANALYZING"}},
    )

    try:
        report_received = False
        for event in stream_agent(alert):
            event_type = event.get("type")
            event_data = {
                key: value for key, value in event.items() if key != "type"
            }
            if event_type == "report":
                report = RCAReport.model_validate(event.get("report"))
                report_data = report.model_dump(mode="json")
                database.update_incident(
                    incident_id,
                    status="AWAITING_APPROVAL",
                    rca_report=report_data,
                    event={"event": "report", "data": {"report": report_data}},
                )
                database.append_trace_event(
                    incident_id,
                    {
                        "event": "complete",
                        "data": {"status": "AWAITING_APPROVAL"},
                    },
                )
                report_received = True
            else:
                database.append_trace_event(
                    incident_id,
                    {
                        "event": str(event_type or "step"),
                        "data": event_data,
                    },
                )
        if not report_received:
            raise RuntimeError("Investigation completed without an RCA report")
    except Exception as error:
        logger.exception("MCP-triggered incident %s failed during RCA", incident_id)
        database.update_incident(
            incident_id,
            status="OPEN",
            event={
                "event": "analysis_error",
                "data": {
                    "message": "Agent analysis failed. Check server logs for details."
                },
            },
        )
        database.append_trace_event(
            incident_id,
            {"event": "complete", "data": {"status": "OPEN"}},
        )
        raise RuntimeError(
            f"Incident {incident_id} was recorded, but RCA analysis failed."
        ) from error

    return {"incident_id": incident_id, "status": "AWAITING_APPROVAL"}


def create_mcp_server() -> FastMCP:
    """Create a fresh FastMCP instance with all VigilantOps tools registered."""
    server = FastMCP(
        "VigilantOps SRE MCP",
        streamable_http_path="/mcp",
        transport_security=TransportSecuritySettings(
            allowed_hosts=_configured_allowed_hosts()
        ),
    )
    server.add_tool(list_recent_incidents)
    server.add_tool(inspect_sanitized_logs)
    server.add_tool(trigger_rca_investigation)
    return server


mcp = create_mcp_server()


def create_mcp_asgi_app() -> Starlette:
    """Build the MCP transport ASGI application."""
    return mcp.streamable_http_app()
