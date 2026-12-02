"""SQLite persistence for incident records and their event traces."""

import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Literal

DB_PATH = Path(__file__).resolve().parents[1] / "incidents.db"
IncidentStatus = Literal[
    "OPEN",
    "ANALYZING",
    "AWAITING_APPROVAL",
    "RESOLVED",
    "FAILED",
]
VALID_STATUSES = {
    "OPEN",
    "ANALYZING",
    "AWAITING_APPROVAL",
    "RESOLVED",
    "FAILED",
}
_SCRUBBED_MESSAGE_RE = re.compile(r"\bScrubbed\s+(\d+)\s+sensitive\s+values\b")


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 10000")
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute("PRAGMA synchronous = NORMAL")
    return connection


@contextmanager
def _connection() -> Iterator[sqlite3.Connection]:
    connection = _connect()
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _create_incidents_table(connection: sqlite3.Connection, table_name: str = "incidents") -> None:
    connection.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {table_name} (
            id TEXT PRIMARY KEY,
            service_name TEXT NOT NULL,
            status TEXT NOT NULL CHECK (
                status IN ('OPEN', 'ANALYZING', 'AWAITING_APPROVAL', 'RESOLVED', 'FAILED')
            ),
            created_at TEXT NOT NULL,
            resolved_at TEXT,
            trace_events TEXT NOT NULL DEFAULT '[]',
            rca_report TEXT,
            approved_by TEXT
        )
        """
    )


def initialize_database() -> None:
    """Create or migrate the incidents table and enable WAL persistence."""
    with _connection() as connection:
        _create_incidents_table(connection)
        columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(incidents)").fetchall()
        }
        if "approved_by" not in columns:
            connection.execute("ALTER TABLE incidents ADD COLUMN approved_by TEXT")

        table_row = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'incidents'"
        ).fetchone()
        table_sql = table_row["sql"] if table_row is not None else ""
        if "'FAILED'" not in table_sql:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("DROP TABLE IF EXISTS incidents_migrated")
            _create_incidents_table(connection, "incidents_migrated")
            connection.execute(
                """
                INSERT INTO incidents_migrated (
                    id, service_name, status, created_at, resolved_at,
                    trace_events, rca_report, approved_by
                )
                SELECT
                    id, service_name, status, created_at, resolved_at,
                    trace_events, rca_report, approved_by
                FROM incidents
                """
            )
            connection.execute("DROP TABLE incidents")
            connection.execute("ALTER TABLE incidents_migrated RENAME TO incidents")

        connection.execute(
            "CREATE INDEX IF NOT EXISTS incidents_created_at_idx "
            "ON incidents(created_at DESC)"
        )


def check_health() -> bool:
    """Verify SQLite connectivity with a lightweight read query."""
    with _connection() as connection:
        row = connection.execute("SELECT 1").fetchone()
    return row is not None and row[0] == 1


def get_metrics() -> dict[str, Any]:
    """Compute operational incident, latency, and PII-redaction metrics."""
    status_counts = {
        "OPEN": 0,
        "ANALYZING": 0,
        "AWAITING_APPROVAL": 0,
        "RESOLVED": 0,
        "FAILED": 0,
    }
    rca_latencies_ms: list[float] = []
    total_scrubbed_secrets = 0

    with _connection() as connection:
        rows = connection.execute(
            "SELECT status, trace_events, rca_report FROM incidents"
        ).fetchall()

    for row in rows:
        status = row["status"]
        if status in status_counts:
            status_counts[status] += 1
        events = json.loads(row["trace_events"])
        incident_latency_ms = 0.0
        has_step_latency = False
        for event in events:
            if not isinstance(event, dict):
                continue
            data = event.get("data")
            if not isinstance(data, dict):
                continue
            if event.get("event") == "step":
                latency = data.get("latency_ms")
                if isinstance(latency, (int, float)):
                    incident_latency_ms += float(latency)
                    has_step_latency = True
                scrubbed = data.get("scrubbed_count")
                if isinstance(scrubbed, int):
                    total_scrubbed_secrets += scrubbed
                else:
                    message = data.get("message")
                    if isinstance(message, str):
                        match = _SCRUBBED_MESSAGE_RE.search(message)
                        if match:
                            total_scrubbed_secrets += int(match.group(1))
        if has_step_latency and row["rca_report"] is not None:
            rca_latencies_ms.append(incident_latency_ms)

    average_latency = (
        round(sum(rca_latencies_ms) / len(rca_latencies_ms), 2)
        if rca_latencies_ms
        else 0.0
    )
    return {
        "total_incidents": len(rows),
        "incidents_by_status": status_counts,
        "average_rca_latency_ms": average_latency,
        "total_scrubbed_secrets": total_scrubbed_secrets,
    }


def _decode_incident(row: sqlite3.Row) -> dict[str, Any]:
    incident = dict(row)
    incident["trace_events"] = json.loads(incident["trace_events"])
    incident["rca_report"] = (
        json.loads(incident["rca_report"]) if incident["rca_report"] else None
    )
    return incident


def create_incident(
    incident_id: str,
    service_name: str,
    initial_event: dict[str, Any],
) -> dict[str, Any]:
    """Persist a newly opened incident with its first trace event."""
    created_at = datetime.now(timezone.utc).isoformat()
    with _connection() as connection:
        connection.execute(
            """
            INSERT INTO incidents (
                id, service_name, status, created_at, trace_events, rca_report
            ) VALUES (?, ?, 'OPEN', ?, ?, NULL)
            """,
            (
                incident_id,
                service_name,
                created_at,
                json.dumps([initial_event], separators=(",", ":")),
            ),
        )
        row = connection.execute(
            "SELECT * FROM incidents WHERE id = ?", (incident_id,)
        ).fetchone()
    if row is None:
        raise RuntimeError(f"Failed to create incident {incident_id}")
    return _decode_incident(row)


def get_incident(incident_id: str) -> dict[str, Any] | None:
    """Return one incident with decoded trace and report JSON."""
    with _connection() as connection:
        row = connection.execute(
            "SELECT * FROM incidents WHERE id = ?", (incident_id,)
        ).fetchone()
    return _decode_incident(row) if row is not None else None


def list_incidents(limit: int = 100) -> list[dict[str, Any]]:
    """Return recent incidents, newest first."""
    if limit < 1:
        raise ValueError("limit must be greater than zero")
    with _connection() as connection:
        rows = connection.execute(
            "SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
    return [_decode_incident(row) for row in rows]


def append_trace_event(incident_id: str, event: dict[str, Any]) -> bool:
    """Append one named SSE event to an incident's durable trace."""
    with _connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT trace_events FROM incidents WHERE id = ?", (incident_id,)
        ).fetchone()
        if row is None:
            return False
        events = json.loads(row["trace_events"])
        events.append(event)
        connection.execute(
            "UPDATE incidents SET trace_events = ? WHERE id = ?",
            (json.dumps(events, separators=(",", ":")), incident_id),
        )
    return True


def update_incident(
    incident_id: str,
    *,
    status: IncidentStatus,
    event: dict[str, Any] | None = None,
    rca_report: dict[str, Any] | None = None,
    resolved: bool = False,
    expected_status: IncidentStatus | None = None,
    approved_by: str | None = None,
) -> bool:
    """Atomically update incident status, optional report, and trace event."""
    if status not in VALID_STATUSES:
        raise ValueError(f"Unsupported incident status: {status}")
    resolved_at = datetime.now(timezone.utc).isoformat() if resolved else None
    with _connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT trace_events, status FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()
        if row is None:
            return False
        if expected_status is not None and row["status"] != expected_status:
            return False
        events = json.loads(row["trace_events"])
        if event is not None:
            events.append(event)
        connection.execute(
            """
            UPDATE incidents
            SET status = ?,
                trace_events = ?,
                rca_report = COALESCE(?, rca_report),
                resolved_at = COALESCE(?, resolved_at),
                approved_by = COALESCE(?, approved_by)
            WHERE id = ?
            """,
            (
                status,
                json.dumps(events, separators=(",", ":")),
                (
                    json.dumps(rca_report, separators=(",", ":"))
                    if rca_report is not None
                    else None
                ),
                resolved_at,
                approved_by,
                incident_id,
            ),
        )
    return True


initialize_database()
