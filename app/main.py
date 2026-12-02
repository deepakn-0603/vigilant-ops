"""FastAPI entry point and incident streaming API."""

import asyncio
from collections import OrderedDict
import hashlib
import hmac
import json
import logging
import re
import secrets
from threading import Lock
import time
from contextlib import asynccontextmanager
from collections.abc import AsyncGenerator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlencode
from uuid import uuid4

import httpx
from fastapi import BackgroundTasks, FastAPI, HTTPException, Query, Request
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from starlette.routing import Mount

from app.agent.graph import run_agent, stream_agent
from app.config import settings
from app import database
from app.guardrails.scrubber import scrub_rca_report, scrub_sensitive_data
from app.mock_service import (
    simulate_bad_git_commit_deploy,
    simulate_db_crash,
    simulate_redis_memory_spike,
)
from app.mcp_server import create_mcp_asgi_app, get_mcp_metadata, mcp
from app.notifications.slack import notify_slack
from app.schemas import AlertPayload, IncidentTrigger, RCAReport, RedactPreviewRequest

_REDACTION_BADGE_RE = re.compile(
    r"\[REDACTED(?:_(?:SECRET|TOKEN|DB_URI|EMAIL|IP|PRIVATE_KEY|WEBHOOK))?\]"
)

logger = logging.getLogger(__name__)

_MAX_WEBHOOK_BYTES = 256 * 1024
_MAX_WEBHOOK_DELIVERIES = 2048
_WEBHOOK_DELIVERIES: OrderedDict[str, float] = OrderedDict()
_WEBHOOK_DELIVERY_LOCK = Lock()


class TokenBucketRateLimiter:
    """Thread-safe in-memory per-client token bucket rate limiter."""

    def __init__(self, capacity: float, refill_per_second: float) -> None:
        self.capacity = capacity
        self.refill_per_second = refill_per_second
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = Lock()

    def allow(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            tokens, last_updated = self._buckets.get(key, (self.capacity, now))
            elapsed = max(0.0, now - last_updated)
            tokens = min(self.capacity, tokens + elapsed * self.refill_per_second)
            if tokens >= 1.0:
                self._buckets[key] = (tokens - 1.0, now)
                return True, 0
            retry_after = max(1, int((1.0 - tokens) / self.refill_per_second) + 1)
            self._buckets[key] = (tokens, now)
            return False, retry_after

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


incident_rate_limiter = TokenBucketRateLimiter(capacity=20.0, refill_per_second=1.0)
mcp_rate_limiter = TokenBucketRateLimiter(capacity=60.0, refill_per_second=2.0)


def clear_webhook_deliveries() -> None:
    """Clear recorded webhook delivery IDs (primarily for tests)."""
    with _WEBHOOK_DELIVERY_LOCK:
        _WEBHOOK_DELIVERIES.clear()


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncGenerator[None, None]:
    mcp._session_manager = None
    mcp_mount.app = mcp.streamable_http_app()
    async with mcp.session_manager.run():
        yield


app = FastAPI(
    title="Incident Response Agent",
    version="0.1.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next):
    """Apply optional MCP bearer auth and token-bucket rate limits."""
    path = request.url.path
    method = request.method.upper()
    client_ip = request.client.host if request.client else "unknown"

    is_mcp_transport = (path == "/mcp" or path.startswith("/mcp/")) and path != "/mcp/info"
    if is_mcp_transport:
        if settings.mcp_auth_token is not None:
            auth_header = request.headers.get("Authorization", "")
            expected = f"Bearer {settings.mcp_auth_token.get_secret_value()}"
            if not hmac.compare_digest(auth_header, expected):
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Valid MCP Bearer token required"},
                )
        allowed, retry_after = mcp_rate_limiter.allow(f"{client_ip}:mcp")
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={"detail": "MCP rate limit exceeded. Retry shortly."},
                headers={"Retry-After": str(retry_after)},
            )
    elif method == "POST" and (path == "/incidents" or path.startswith("/simulate/")):
        allowed, retry_after = incident_rate_limiter.allow(f"{client_ip}:incidents")
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={"detail": "Incident trigger rate limit exceeded. Retry shortly."},
                headers={"Retry-After": str(retry_after)},
            )

    return await call_next(request)
mcp_asgi_app = create_mcp_asgi_app()
TEMPLATE_FILE = Path(__file__).resolve().parent / "templates" / "index.html"
LOG_FILE = Path(__file__).resolve().parents[1] / "logs" / "app.log"
SESSION_COOKIE = "vigilantops_session"
OAUTH_STATE_COOKIE = "vigilantops_oauth_state"
SESSION_MAX_AGE = 60 * 60 * 24 * 14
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


@app.get("/health", include_in_schema=False)
def health_check() -> Response:
    """Verify SQLite connectivity for container and load-balancer probes."""
    try:
        connected = database.check_health()
    except Exception:
        logger.exception("Health check database query failed")
        connected = False
    if not connected:
        return JSONResponse(
            status_code=503,
            content={"status": "error", "db": "disconnected", "version": app.version},
        )
    return JSONResponse(
        status_code=200,
        content={"status": "ok", "db": "connected", "version": app.version},
    )


@app.get("/metrics", include_in_schema=False)
def operational_metrics() -> dict[str, Any]:
    """Return lightweight operational counters for incidents, latency, and redactions."""
    return database.get_metrics()


@app.get("/mcp/info", include_in_schema=False)
def mcp_info() -> dict[str, Any]:
    """Describe the MCP endpoint and its available tools for browser visitors."""
    return get_mcp_metadata()


@app.get("/auth/github")
def github_login(request: Request) -> Response:
    """Begin GitHub OAuth with a signed, short-lived CSRF state cookie."""
    if not settings.github_client_id:
        raise HTTPException(status_code=503, detail="GitHub OAuth is not configured")
    state = secrets.token_urlsafe(32)
    state_cookie = _oauth_state_serializer().dumps({"state": state})
    authorize_url = "https://github.com/login/oauth/authorize?" + urlencode(
        {
            "client_id": settings.github_client_id,
            "scope": "read:user",
            "state": state,
        }
    )
    response = RedirectResponse(authorize_url, status_code=302)
    response.set_cookie(
        OAUTH_STATE_COOKIE,
        state_cookie,
        max_age=600,
        httponly=True,
        secure=_request_is_https(request),
        samesite="lax",
        path="/auth/github",
    )
    return response


@app.get("/auth/github/callback")
def github_callback(
    request: Request,
    code: str,
    state: str,
) -> Response:
    """Exchange the OAuth code and establish a signed operator session."""
    state_cookie = request.cookies.get(OAUTH_STATE_COOKIE)
    if not _valid_oauth_state(state_cookie, state):
        raise HTTPException(status_code=400, detail="Invalid or expired OAuth state")
    if not settings.github_client_id or not settings.github_client_secret:
        raise HTTPException(status_code=503, detail="GitHub OAuth is not configured")

    try:
        token_response = httpx.post(
            "https://github.com/login/oauth/access_token",
            data={
                "client_id": settings.github_client_id,
                "client_secret": settings.github_client_secret.get_secret_value(),
                "code": code,
            },
            headers={"Accept": "application/json"},
            timeout=10.0,
        )
        token_response.raise_for_status()
        token_data = token_response.json()
        access_token = (
            token_data.get("access_token")
            if isinstance(token_data, dict)
            else None
        )
        if not isinstance(access_token, str) or not access_token:
            raise HTTPException(status_code=502, detail="GitHub OAuth token exchange failed")

        profile_response = httpx.get(
            "https://api.github.com/user",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {access_token}",
            },
            timeout=10.0,
        )
        profile_response.raise_for_status()
        profile = profile_response.json()
    except HTTPException:
        raise
    except (httpx.HTTPError, ValueError) as error:
        logger.exception("GitHub OAuth request failed")
        raise HTTPException(status_code=502, detail="GitHub OAuth request failed") from error

    login = profile.get("login") if isinstance(profile, dict) else None
    avatar_url = profile.get("avatar_url") if isinstance(profile, dict) else None
    if not isinstance(login, str) or not login:
        raise HTTPException(status_code=502, detail="GitHub profile did not include a login")
    operator = {
        "username": f"@{login}",
        "avatar_url": avatar_url if isinstance(avatar_url, str) else None,
    }
    response = RedirectResponse("/", status_code=302)
    _set_session_cookie(response, request, operator)
    response.delete_cookie(OAUTH_STATE_COOKIE, path="/auth/github")
    return response


@app.post("/auth/guest")
def guest_login(request: Request) -> JSONResponse:
    """Start a one-click demo operator session."""
    operator = {"username": "@guest-operator", "avatar_url": None}
    response = JSONResponse({"authenticated": True, "operator": operator})
    _set_session_cookie(response, request, operator)
    return response


@app.post("/auth/logout", status_code=204)
def logout() -> Response:
    """Clear the current operator session."""
    response = Response(status_code=204)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


@app.get("/auth/me")
def current_operator(request: Request) -> dict[str, Any]:
    """Return the current signed-in operator, if one is present."""
    operator = _operator_from_request(request)
    return {"authenticated": operator is not None, "operator": operator}


@app.post("/api/redact-preview")
def redact_preview(payload: RedactPreviewRequest) -> dict[str, Any]:
    """Preview PII and secret redaction on user-supplied logs without persisting them."""
    scrubbed = scrub_sensitive_data(payload.raw_text)
    tags = _REDACTION_BADGE_RE.findall(scrubbed)
    return {
        "raw_text": payload.raw_text,
        "scrubbed_text": scrubbed,
        "redacted_count": len(tags),
        "redacted_tags": sorted(set(tags)),
    }


@app.post("/incidents", status_code=202)
def start_incident(
    trigger: IncidentTrigger,
    background_tasks: BackgroundTasks,
) -> dict[str, str]:
    """Start a chaos scenario or Zero-Leak Lab custom payload investigation."""
    incident_id = uuid4().hex
    if trigger.scenario == "custom_payload":
        raw_logs = (trigger.raw_logs or "").strip()
        service = scrub_sensitive_data(
            (trigger.service_name or "custom-lab-service").strip()
        )
        first_line = scrub_sensitive_data(raw_logs.splitlines()[0][:240])
        initial_event = {
            "event": "incident",
            "data": {
                "incident_id": incident_id,
                "service": service,
                "error": f"Zero-Leak Lab payload: {first_line}",
                "scenario": "custom_payload",
            },
        }
        incident = database.create_incident(incident_id, service, initial_event)
        background_tasks.add_task(
            _process_custom_incident,
            incident_id,
            service,
            raw_logs,
        )
        return {"incident_id": incident_id, "status": incident["status"]}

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
def incident_events(
    incident_id: str,
    request: Request,
    after: int = Query(default=0, ge=0),
) -> StreamingResponse:
    """Stream sanitized progress and RCA events using Server-Sent Events."""
    _get_incident(incident_id)
    start_cursor = after
    if start_cursor == 0:
        last_event_id = request.headers.get("Last-Event-ID", "").strip()
        if last_event_id.isdigit():
            start_cursor = int(last_event_id)
    return StreamingResponse(
        _incident_event_stream(incident_id, start_cursor=start_cursor),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/incidents/{incident_id}/approve")
def approve_rollback(
    incident_id: str,
    request: Request = None,
) -> dict[str, str]:
    """Simulate applying the suggested rollback and resolve the incident."""
    incident = _get_incident(incident_id)
    if incident["status"] != "AWAITING_APPROVAL":
        raise HTTPException(
            status_code=409,
            detail=f"Incident cannot be approved while status is {incident['status']}",
        )
    if request is not None:
        operator = _operator_from_request(request)
        if operator is None:
            raise HTTPException(
                status_code=401,
                detail="Operator sign-in or guest demo session required to approve rollback",
            )
        approved_by = operator["username"]
    else:
        approved_by = "@guest-operator"
    message = "Rollback approved and simulated successfully."
    updated = database.update_incident(
        incident_id,
        status="RESOLVED",
        resolved=True,
        expected_status="AWAITING_APPROVAL",
        approved_by=approved_by,
        event={
            "event": "resolved",
            "data": {
                "incident_id": incident_id,
                "status": "RESOLVED",
                "message": message,
                "approved_by": approved_by,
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
        "approved_by": approved_by,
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
        report = scrub_rca_report(run_agent(alert))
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
            status="FAILED",
            event={
                "event": "complete",
                "data": {"status": "FAILED", "message": "Analysis failed"},
            },
        )
        raise HTTPException(status_code=503, detail=str(error)) from error


@app.post("/webhooks/github", status_code=202)
async def github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
) -> dict[str, str]:
    """Accept GitHub push and workflow-run events; investigate failed workflows."""
    content_length = request.headers.get("Content-Length")
    if content_length is not None:
        try:
            if int(content_length) > _MAX_WEBHOOK_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail="Webhook payload exceeds 256 KB limit",
                )
        except ValueError:
            pass

    raw_body = await request.body()
    if len(raw_body) > _MAX_WEBHOOK_BYTES:
        raise HTTPException(
            status_code=413,
            detail="Webhook payload exceeds 256 KB limit",
        )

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
    elif (
        settings.environment.strip().lower() == "production"
        and not settings.allow_unsigned_webhooks
    ):
        raise HTTPException(
            status_code=403,
            detail="GitHub webhook signature verification is required in production",
        )

    delivery_id = request.headers.get("X-GitHub-Delivery", "").strip()
    if delivery_id:
        with _WEBHOOK_DELIVERY_LOCK:
            if delivery_id in _WEBHOOK_DELIVERIES:
                raise HTTPException(
                    status_code=409,
                    detail="Duplicate X-GitHub-Delivery replay rejected",
                )
            _WEBHOOK_DELIVERIES[delivery_id] = time.monotonic()
            while len(_WEBHOOK_DELIVERIES) > _MAX_WEBHOOK_DELIVERIES:
                _WEBHOOK_DELIVERIES.popitem(last=False)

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
    safe_repo = scrub_sensitive_data(repository_name)
    safe_workflow = scrub_sensitive_data(str(workflow_name))
    safe_branch = scrub_sensitive_data(branch)
    safe_commit = scrub_sensitive_data(commit_sha)
    safe_detail = scrub_sensitive_data(
        str(failure_detail or "workflow concluded with failure")
    )
    safe_url = scrub_sensitive_data(run_url) if isinstance(run_url, str) and run_url else ""

    summary = (
        f"GitHub Actions workflow failed: {safe_workflow}; "
        f"repository={safe_repo}; branch={safe_branch}; commit={safe_commit}; "
        f"failure_summary={safe_detail}"
    )
    if safe_url:
        summary += f"; run_url={safe_url}"

    incident_id = uuid4().hex
    alert = AlertPayload(
        affected_service=safe_repo,
        error_message=scrub_sensitive_data(summary),
        repository=safe_repo,
        commit_sha=commit_sha.strip(),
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
                    "repository": safe_repo,
                    "workflow": safe_workflow,
                    "branch": safe_branch,
                    "commit_sha": safe_commit,
                    "failure_url": safe_url,
                },
                separators=(",", ":"),
            )
            + "\n"
        )
    background_tasks.add_task(_process_github_incident, incident_id, alert)
    return {"incident_id": incident_id, "status": "OPEN"}


def _run_streamed_rca(
    incident_id: str,
    alert: AlertPayload,
    scenario_label: str,
) -> None:
    """Execute stream_agent for an alert and persist sanitized trace and RCA events."""
    database.update_incident(
        incident_id,
        status="ANALYZING",
        event={
            "event": "incident",
            "data": {
                "service": alert.affected_service,
                "error": alert.error_message,
                "scenario": scenario_label,
            },
        },
    )
    received_report = False
    for event in stream_agent(alert):
        event_type = event.pop("type")
        if event_type == "report":
            report = scrub_rca_report(RCAReport.model_validate(event["report"]))
            report_json = report.model_dump(mode="json")
            event["report"] = report_json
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


def _mark_incident_failed(incident_id: str) -> None:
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


def _process_incident(incident_id: str, scenario: str) -> None:
    try:
        alert = SCENARIOS[scenario]()
        _run_streamed_rca(incident_id, alert, scenario)
    except Exception:
        logger.exception("Incident %s failed during analysis", incident_id)
        _mark_incident_failed(incident_id)


def _process_custom_incident(
    incident_id: str,
    service: str,
    raw_logs: str,
) -> None:
    """Persist raw custom lab logs to app.log so the scrubber processes them live."""
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with LOG_FILE.open("a", encoding="utf-8") as log_file:
            log_file.write(
                f"{datetime.now(timezone.utc).isoformat()} ERROR [{service}] "
                f"{raw_logs}\n\n"
            )
        summary = scrub_sensitive_data(raw_logs.splitlines()[0][:500]) or "Custom incident"
        alert = AlertPayload(affected_service=service, error_message=summary)
        _run_streamed_rca(incident_id, alert, "custom_payload")
    except Exception:
        logger.exception("Custom incident %s failed during analysis", incident_id)
        _mark_incident_failed(incident_id)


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
        report = scrub_rca_report(run_agent(alert))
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


def _notify_slack(report: RCAReport, incident_id: str | None = None) -> None:
    try:
        notify_slack(scrub_rca_report(report))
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


def _session_serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(
        settings.session_secret.get_secret_value(),
        salt="vigilantops-operator-session",
    )


def _oauth_state_serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(
        settings.session_secret.get_secret_value(),
        salt="vigilantops-oauth-state",
    )


def _valid_oauth_state(cookie_value: str | None, state: str) -> bool:
    if not cookie_value:
        return False
    try:
        state_data = _oauth_state_serializer().loads(cookie_value, max_age=600)
    except (BadSignature, SignatureExpired):
        return False
    return isinstance(state_data, dict) and hmac.compare_digest(
        str(state_data.get("state", "")),
        state,
    )


def _request_is_https(request: Request) -> bool:
    return request.url.scheme == "https" or (
        request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
        == "https"
    )


def _set_session_cookie(
    response: Response,
    request: Request,
    operator: dict[str, str | None],
) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        _session_serializer().dumps(operator),
        max_age=SESSION_MAX_AGE,
        httponly=True,
        secure=_request_is_https(request),
        samesite="lax",
        path="/",
    )


def _operator_from_request(request: Request | None) -> dict[str, str | None] | None:
    if request is None:
        return None
    session_cookie = request.cookies.get(SESSION_COOKIE)
    if not session_cookie:
        return None
    try:
        operator = _session_serializer().loads(
            session_cookie,
            max_age=SESSION_MAX_AGE,
        )
    except (BadSignature, SignatureExpired):
        return None
    if not isinstance(operator, dict):
        return None
    username = operator.get("username")
    avatar_url = operator.get("avatar_url")
    if not isinstance(username, str) or not username:
        return None
    return {
        "username": username,
        "avatar_url": avatar_url if isinstance(avatar_url, str) else None,
    }


def _get_incident(incident_id: str) -> dict[str, Any]:
    incident = database.get_incident(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


_SSE_POLL_INTERVAL_SECONDS = 0.5
_SSE_MAX_DURATION_SECONDS = 120.0


async def _incident_event_stream(
    incident_id: str,
    max_duration_seconds: float | None = None,
    start_cursor: int = 0,
) -> AsyncGenerator[str, None]:
    cursor = max(0, start_cursor)
    started_at = time.monotonic()
    timeout_seconds = (
        _SSE_MAX_DURATION_SECONDS
        if max_duration_seconds is None
        else max_duration_seconds
    )
    while True:
        incident = await asyncio.to_thread(database.get_incident, incident_id)
        if incident is None:
            return
        events = incident["trace_events"][cursor:]
        if events:
            for item in events:
                cursor += 1
                yield (
                    f"id: {cursor}\n"
                    f"event: {item['event']}\n"
                    f"data: {json.dumps(item['data'], separators=(',', ':'))}\n\n"
                )
            continue
        complete = any(
            event.get("event") == "complete"
            for event in incident["trace_events"]
        )
        if (
            incident["status"] in {"AWAITING_APPROVAL", "RESOLVED", "FAILED"}
            or complete
        ):
            return
        if time.monotonic() - started_at >= timeout_seconds:
            yield (
                "event: analysis_error\n"
                'data: {"message":"Event stream timed out waiting for completion."}\n\n'
            )
            return
        yield ": keep-alive\n\n"
        await asyncio.sleep(_SSE_POLL_INTERVAL_SECONDS)


mcp_mount = Mount("/", app=mcp_asgi_app)
app.router.routes.append(mcp_mount)
