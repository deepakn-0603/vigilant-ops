"""MCP tools for incident visibility, RCA investigations, and rollback approvals."""

from datetime import datetime, timezone
import logging
import os
from typing import Annotated, Any, Literal
from uuid import uuid4

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from pydantic import Field
from starlette.applications import Starlette

from app import database
from app.agent import tools as agent_tools
from app.agent.graph import stream_agent
from app.agent.tools import read_recent_logs
from app.guardrails.scrubber import scrub_rca_report, scrub_sensitive_data
from app.notifications.slack import notify_slack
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


def list_recent_incidents(
    limit: Annotated[
        int,
        Field(description="Maximum number of recent incidents to return (1-100).", ge=1, le=100),
    ] = 5,
) -> list[dict[str, object]]:
    """List recent incidents with status and full sanitized RCA details."""
    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100")

    incidents = database.list_incidents(limit)
    results: list[dict[str, object]] = []
    for incident in incidents:
        report = incident.get("rca_report")
        results.append(
            {
                "id": incident["id"],
                "service_name": scrub_sensitive_data(incident["service_name"]),
                "status": incident["status"],
                "rca_status": "READY" if report else "PENDING",
                "created_at": incident["created_at"],
                "resolved_at": incident["resolved_at"],
                "root_cause": (
                    scrub_sensitive_data(report["root_cause"])
                    if isinstance(report, dict) and report.get("root_cause")
                    else None
                ),
                "confidence_score": (
                    report.get("confidence_score")
                    if isinstance(report, dict)
                    else None
                ),
                "evidence": (
                    [scrub_sensitive_data(str(item)) for item in report.get("evidence", [])]
                    if isinstance(report, dict)
                    else []
                ),
                "suggested_fix": (
                    scrub_sensitive_data(report["suggested_fix"])
                    if isinstance(report, dict) and report.get("suggested_fix")
                    else None
                ),
                "approved_by": incident["approved_by"],
            }
        )
    return results


def inspect_sanitized_logs(
    max_lines: Annotated[
        int,
        Field(description="Maximum recent log lines to inspect (1-500).", ge=1, le=500),
    ] = 50,
    service_filter: Annotated[
        str | None,
        Field(description="Optional service name substring to filter sanitized log lines."),
    ] = None,
) -> str:
    """Read recent application logs after PII/secret redaction and optional service filtering."""
    if not 1 <= max_lines <= 500:
        raise ValueError("max_lines must be between 1 and 500")

    try:
        logs = read_recent_logs(max_lines=max_lines)
    except TypeError:
        logs = read_recent_logs()

    if service_filter and service_filter.strip():
        needle = service_filter.strip().lower()
        matching = [line for line in logs.splitlines() if needle in line.lower()]
        if not matching:
            return f"No sanitized log lines matched service filter '{service_filter.strip()}'."
        return "\n".join(matching)
    return logs


def trigger_rca_investigation(
    service_name: Annotated[
        str,
        Field(description="Affected service or repository identifier (1-200 chars)."),
    ],
    error_summary: Annotated[
        str,
        Field(description="Error message or stack trace summary to investigate (1-4000 chars)."),
    ],
) -> dict[str, object]:
    """Create an incident, persist its sanitized context, run RCA, and return the full report."""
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

    agent_tools.LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with agent_tools.LOG_FILE.open("a", encoding="utf-8") as log_file:
        log_file.write(
            f"{datetime.now(timezone.utc).isoformat()} ERROR [{safe_service}] "
            f"{safe_summary}\n\n"
        )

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

    safe_report: RCAReport | None = None
    try:
        for event in stream_agent(alert):
            event_type = event.get("type")
            event_data = {
                key: value for key, value in event.items() if key != "type"
            }
            if event_type == "report":
                validated = RCAReport.model_validate(event.get("report"))
                safe_report = scrub_rca_report(validated)
                report_data = safe_report.model_dump(mode="json")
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
            else:
                database.append_trace_event(
                    incident_id,
                    {
                        "event": str(event_type or "step"),
                        "data": event_data,
                    },
                )
        if safe_report is None:
            raise RuntimeError("Investigation completed without an RCA report")
    except Exception as error:
        logger.exception("MCP-triggered incident %s failed during RCA", incident_id)
        database.update_incident(
            incident_id,
            status="FAILED",
            event={
                "event": "analysis_error",
                "data": {
                    "message": "Agent analysis failed. Check server logs for details."
                },
            },
        )
        database.append_trace_event(
            incident_id,
            {"event": "complete", "data": {"status": "FAILED"}},
        )
        raise RuntimeError(
            f"Incident {incident_id} was recorded, but RCA analysis failed."
        ) from error

    try:
        notify_slack(safe_report)
    except Exception:
        logger.warning("Slack notification failed after MCP RCA for %s", incident_id)

    return {
        "incident_id": incident_id,
        "status": "AWAITING_APPROVAL",
        "affected_service": safe_report.affected_service,
        "root_cause": safe_report.root_cause,
        "confidence_score": safe_report.confidence_score,
        "evidence": safe_report.evidence,
        "suggested_fix": safe_report.suggested_fix,
    }


def approve_or_reject_rollback(
    incident_id: Annotated[
        str,
        Field(description="Identifier of an incident currently in AWAITING_APPROVAL status."),
    ],
    decision: Annotated[
        Literal["APPROVED", "REJECTED"],
        Field(description="Rollback decision: APPROVED resolves the incident; REJECTED keeps it OPEN."),
    ],
    reason: Annotated[
        str | None,
        Field(description="Optional operator rationale recorded in the audit trail."),
    ] = None,
) -> dict[str, object]:
    """Approve or reject a suggested rollback for an investigated incident with audit attribution."""
    clean_id = incident_id.strip()
    if not clean_id:
        raise ValueError("incident_id must not be empty")

    incident = database.get_incident(clean_id)
    if incident is None:
        raise ValueError(f"Incident '{clean_id}' was not found")
    if incident["status"] != "AWAITING_APPROVAL":
        raise ValueError(
            f"Incident '{clean_id}' cannot be decided while status is {incident['status']}"
        )

    approved_by = "mcp-copilot-operator"
    safe_reason = (
        scrub_sensitive_data(reason.strip())
        if isinstance(reason, str) and reason.strip()
        else None
    )
    if decision == "APPROVED":
        new_status: database.IncidentStatus = "RESOLVED"
        resolved = True
        event_name = "resolved"
        message = "Rollback approved and simulated via MCP."
    else:
        new_status = "OPEN"
        resolved = False
        event_name = "rollback_rejected"
        message = "Rollback rejected via MCP; incident reopened for manual remediation."

    updated = database.update_incident(
        clean_id,
        status=new_status,
        resolved=resolved,
        expected_status="AWAITING_APPROVAL",
        approved_by=approved_by,
        event={
            "event": event_name,
            "data": {
                "incident_id": clean_id,
                "status": new_status,
                "decision": decision,
                "approved_by": approved_by,
                "reason": safe_reason,
                "message": message,
            },
        },
    )
    if not updated:
        raise ValueError(f"Incident '{clean_id}' state changed concurrently; retry decision")

    return {
        "incident_id": clean_id,
        "decision": decision,
        "status": new_status,
        "approved_by": approved_by,
        "reason": safe_reason,
        "message": message,
    }


def create_mcp_server() -> FastMCP:
    """Create a FastMCP instance with all four VigilantOps SRE tools registered."""
    server = FastMCP(
        "VigilantOps SRE MCP",
        streamable_http_path="/mcp",
        transport_security=TransportSecuritySettings(
            allowed_hosts=_configured_allowed_hosts()
        ),
    )
    server.add_tool(
        list_recent_incidents,
        annotations=ToolAnnotations(
            title="List Recent Incidents",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    server.add_tool(
        inspect_sanitized_logs,
        annotations=ToolAnnotations(
            title="Inspect Sanitized Logs",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    server.add_tool(
        trigger_rca_investigation,
        annotations=ToolAnnotations(
            title="Trigger RCA Investigation",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        ),
    )
    server.add_tool(
        approve_or_reject_rollback,
        annotations=ToolAnnotations(
            title="Approve or Reject Rollback",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=False,
        ),
    )
    return server


mcp = create_mcp_server()


def get_mcp_metadata() -> dict[str, Any]:
    """Build browser-friendly /mcp/info metadata directly from registered tools."""
    return {
        "name": mcp.name,
        "server_url": "/mcp",
        "transport": "Streamable HTTP",
        "tools": [
            {
                "name": tool.name,
                "description": (tool.description or "").strip(),
                "annotations": (
                    tool.annotations.model_dump(exclude_none=True)
                    if tool.annotations is not None
                    else {}
                ),
            }
            for tool in mcp._tool_manager.list_tools()
        ],
    }


def create_mcp_asgi_app() -> Starlette:
    """Build the MCP transport ASGI application."""
    return mcp.streamable_http_app()
