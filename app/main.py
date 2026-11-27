"""FastAPI entry point and incident streaming API."""

import hashlib
import hmac
import json
import logging
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse

from app.agent.graph import run_agent, stream_agent
from app.config import settings
from app import database
from app.guardrails.scrubber import scrub_sensitive_data
from app.mock_service import (
    simulate_bad_git_commit_deploy,
    simulate_db_crash,
    simulate_redis_memory_spike,
)
from app.notifications.slack import notify_slack
from app.schemas import AlertPayload, IncidentTrigger, RCAReport

logger = logging.getLogger(__name__)
app = FastAPI(title="Incident Response Agent", version="0.1.0")
TEMPLATE_FILE = Path(__file__).resolve().parent / "templates" / "index.html"
LOG_FILE = Path(__file__).resolve().parents[1] / "logs" / "app.log"
SCENARIOS = {
    "db_pool_exhaustion": simulate_db_crash,
    "bad_git_commit_deploy": simulate_bad_git_commit_deploy,
    "redis_memory_spike": simulate_redis_memory_spike,
}
SCENARIO_SERVICES = {
    "db_pool_exhaustion": "orders-api",
    "bad_git_commit_deploy": "checkout-api",
    "redis_memory_spike": "session-cache",
}


@app.get("/", include_in_schema=False)
def command_center() -> FileResponse:
    """Serve the single-file SRE command center."""
    return FileResponse(TEMPLATE_FILE)


@app.post("/incidents", status_code=202)
def start_incident(
    trigger: IncidentTrigger,
    background_tasks: BackgroundTasks,
) -> dict[str, str]:
    """Start a chaos scenario and queue its live investigation."""
    incident_id = uuid4().hex
    initial_event = {
        "event": "incident",
        "data": {
            "incident_id": incident_id,
            "service": SCENARIO_SERVICES[trigger.scenario],
            "error": f"Chaos scenario started: {trigger.scenario}",
            "scenario": trigger.scenario,
        },
    }
    incident = database.create_incident(
        incident_id,
        SCENARIO_SERVICES[trigger.scenario],
        initial_event,
    )
    background_tasks.add_task(_process_incident, incident_id, trigger.scenario)
    return {"incident_id": incident_id, "status": incident["status"]}


@app.get("/incidents")
def recent_incidents() -> list[dict[str, Any]]:
    """Return recent persisted incidents for the command-center history panel."""
    return database.list_incidents()


@app.get("/incidents/{incident_id}/events")
def incident_events(incident_id: str) -> StreamingResponse:
    """Stream sanitized progress and RCA events using Server-Sent Events."""
    _get_incident(incident_id)
    return StreamingResponse(
        _incident_event_stream(incident_id),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/incidents/{incident_id}/approve")
def approve_rollback(incident_id: str) -> dict[str, str]:
    """Simulate applying the suggested rollback and resolve the incident."""
    incident = _get_incident(incident_id)
    if incident["status"] != "AWAITING_APPROVAL":
        raise HTTPException(
            status_code=409,
            detail=f"Incident cannot be approved while status is {incident['status']}",
        )
    message = "Rollback approved and simulated successfully."
    updated = database.update_incident(
        incident_id,
        status="RESOLVED",
        resolved=True,
        expected_status="AWAITING_APPROVAL",
        event={
            "event": "resolved",
            "data": {
                "incident_id": incident_id,
                "status": "RESOLVED",
                "message": message,
            },
        },
    )
    if not updated:
        current = database.get_incident(incident_id)
        if current is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        raise HTTPException(
            status_code=409,
            detail=f"Incident cannot be approved while status is {current['status']}",
        )
    return {
        "incident_id": incident_id,
        "status": "RESOLVED",
        "message": message,
    }


@app.post("/simulate/db-crash", response_model=RCAReport)
def simulate_database_crash() -> RCAReport:
    """Preserve the original synchronous database crash endpoint."""
    alert = simulate_db_crash()
    incident_id = uuid4().hex
    database.create_incident(
        incident_id,
        alert.affected_service,
        {
            "event": "incident",
            "data": {
                "incident_id": incident_id,
                "service": alert.affected_service,
                "error": alert.error_message,
                "scenario": "db_pool_exhaustion",
            },
        },
    )
    database.update_incident(
        incident_id,
        status="ANALYZING",
        event={"event": "step", "data": {"message": "Generating structured RCA"}},
    )
    try:
        report = run_agent(alert)
        database.update_incident(
            incident_id,
            status="AWAITING_APPROVAL",
            rca_report=report.model_dump(mode="json"),
            event={
                "event": "report",
                "data": {"report": report.model_dump(mode="json")},
            },
        )
        database.append_trace_event(
            incident_id,
            {
                "event": "complete",
                "data": {"status": "AWAITING_APPROVAL"},
            },
        )
        _notify_slack(report)
        return report
    except (ValueError, RuntimeError) as error:
        database.update_incident(
            incident_id,
            status="OPEN",
            event={
                "event": "complete",
                "data": {"status": "OPEN", "message": "Analysis failed"},
            },
        )
        raise HTTPException(status_code=503, detail=str(error)) from error


@app.post("/webhooks/github", status_code=202)
async def github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
) -> dict[str, str]:
    """Accept GitHub push and workflow-run events; investigate failed workflows."""
    raw_body = await request.body()
    secret = settings.github_webhook_secret
    if secret is not None:
        signature = request.headers.get("X-Hub-Signature-256", "")
        expected_signature = "sha256=" + hmac.new(
            secret.get_secret_value().encode("utf-8"),
            raw_body,
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(signature, expected_signature):
            raise HTTPException(status_code=401, detail="Invalid GitHub webhook signature")

    try:
        payload = json.loads(raw_body)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from error
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Expected a GitHub event object")

    event_type = request.headers.get("X-GitHub-Event", "").lower()
    if event_type == "ping" or "zen" in payload:
        return JSONResponse(
            status_code=200,
            content={
                "status": "pong",
                "message": "GitHub webhook verified",
            },
        )
    if not event_type:
        event_type = (
            "workflow_run"
            if isinstance(payload.get("workflow_run"), dict)
            else "push"
            if "commits" in payload or "after" in payload
            else ""
        )
    if event_type == "push":
        return {
            "status": "ignored",
            "message": "Push event accepted; it does not include a workflow conclusion.",
        }
    if event_type != "workflow_run":
        raise HTTPException(status_code=400, detail="Unsupported GitHub event")

    workflow = payload.get("workflow_run")
    repository = payload.get("repository")
    if not isinstance(workflow, dict) or not isinstance(repository, dict):
        raise HTTPException(
            status_code=400,
            detail="workflow_run and repository objects are required",
        )
    if workflow.get("conclusion") != "failure":
        return {"status": "ignored", "message": "Workflow run did not fail."}

    repository_name = repository.get("full_name") or repository.get("name")
    push_ref = payload.get("ref")
    fallback_branch = (
        push_ref.removeprefix("refs/heads/")
        if isinstance(push_ref, str)
        else None
    )
    branch = workflow.get("head_branch") or fallback_branch
    commit_sha = workflow.get("head_sha") or payload.get("after")
    workflow_name = workflow.get("name") or "GitHub Actions workflow"
    failure_detail = workflow.get("display_title") or workflow.get("display_name")
    run_url = workflow.get("html_url")
    if not all(
        isinstance(value, str) and value.strip()
        for value in (repository_name, branch, commit_sha)
    ):
        raise HTTPException(
            status_code=400,
            detail="Failed workflow must include repository, branch, and commit SHA",
        )
    summary = (
        f"GitHub Actions workflow failed: {workflow_name}; "
        f"repository={repository_name}; branch={branch}; commit={commit_sha}; "
        f"failure_summary={failure_detail or 'workflow concluded with failure'}"
    )
    if isinstance(run_url, str) and run_url:
        summary += f"; run_url={run_url}"

    incident_id = uuid4().hex
    alert = AlertPayload(
        affected_service=repository_name,
        error_message=scrub_sensitive_data(summary),
    )
    database.create_incident(
        incident_id,
        alert.affected_service,
        {
            "event": "incident",
            "data": {
                "incident_id": incident_id,
                "service": alert.affected_service,
                "error": alert.error_message,
                "scenario": "github_workflow_failure",
            },
        },
    )
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with LOG_FILE.open("a", encoding="utf-8") as log_file:
        log_file.write(
            json.dumps(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "level": "ERROR",
                    "event": "github_workflow_failure",
                    "repository": repository_name,
                    "workflow": workflow_name,
                    "branch": branch,
                    "commit_sha": commit_sha,
                    "failure_url": run_url or "",
                },
                separators=(",", ":"),
            )
            + "\n"
        )
    background_tasks.add_task(_process_github_incident, incident_id, alert)
    return {"incident_id": incident_id, "status": "OPEN"}


def _process_incident(incident_id: str, scenario: str) -> None:
    try:
        alert = SCENARIOS[scenario]()
        database.update_incident(
            incident_id,
            status="ANALYZING",
            event={
                "event": "incident",
                "data": {
                    "service": alert.affected_service,
                    "error": alert.error_message,
                    "scenario": scenario,
                },
            },
        )
        received_report = False
        for event in stream_agent(alert):
            event_type = event.pop("type")
            if event_type == "report":
                report = RCAReport.model_validate(event["report"])
                report_json = report.model_dump(mode="json")
                received_report = True
                database.update_incident(
                    incident_id,
                    status="AWAITING_APPROVAL",
                    rca_report=report_json,
                    event={"event": event_type, "data": event},
                )
                database.append_trace_event(
                    incident_id,
                    {
                        "event": "complete",
                        "data": {"status": "AWAITING_APPROVAL"},
                    },
                )
                _notify_slack(report, incident_id)
            else:
                database.append_trace_event(
                    incident_id,
                    {"event": event_type, "data": event},
                )
        if not received_report:
            raise RuntimeError("Incident analysis completed without an RCA report")
    except Exception:
        logger.exception("Incident %s failed during analysis", incident_id)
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


def _process_github_incident(
    incident_id: str,
    alert: AlertPayload,
) -> None:
    """Run RCA for a failed GitHub Actions workflow and publish its result."""
    try:
        database.update_incident(
            incident_id,
            status="ANALYZING",
            event={"event": "status", "data": {"status": "ANALYZING"}},
        )
        report = run_agent(alert)
        report_json = report.model_dump(mode="json")
        database.update_incident(
            incident_id,
            status="AWAITING_APPROVAL",
            rca_report=report_json,
            event={"event": "report", "data": {"report": report_json}},
        )
        database.append_trace_event(
            incident_id,
            {"event": "complete", "data": {"status": "AWAITING_APPROVAL"}},
        )
        _notify_slack(report, incident_id)
    except Exception:
        logger.exception("GitHub incident %s failed during RCA", incident_id)
        database.update_incident(
            incident_id,
            status="OPEN",
            event={
                "event": "analysis_error",
                "data": {"message": "Agent analysis failed."},
            },
        )
        database.append_trace_event(
            incident_id,
            {"event": "complete", "data": {"status": "OPEN"}},
        )


def _notify_slack(report: RCAReport, incident_id: str | None = None) -> None:
    try:
        notify_slack(report)
    except (httpx.HTTPError, ValueError):
        logger.exception("Slack notification failed after RCA completion")
        if incident_id is not None:
            database.append_trace_event(
                incident_id,
                {
                    "event": "notification_error",
                    "data": {
                        "message": "RCA completed, but its Slack notification failed."
                    },
                },
            )


def _get_incident(incident_id: str) -> dict[str, Any]:
    incident = database.get_incident(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


def _incident_event_stream(incident_id: str) -> Iterator[str]:
    cursor = 0
    while True:
        incident = database.get_incident(incident_id)
        if incident is None:
            return
        events = incident["trace_events"][cursor:]
        cursor += len(events)
        if not events:
            complete = any(
                event.get("event") == "complete"
                for event in incident["trace_events"]
            )
            if incident["status"] in {"AWAITING_APPROVAL", "RESOLVED"} or complete:
                return
            yield ": keep-alive\n\n"
            time.sleep(0.5)
            continue
        for item in events:
            yield (
                f"event: {item['event']}\n"
                f"data: {json.dumps(item['data'], separators=(',', ':'))}\n\n"
            )
