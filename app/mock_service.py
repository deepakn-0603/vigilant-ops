"""Simulated microservice failures used to exercise incident handling."""

from datetime import datetime, timezone
from pathlib import Path

from app.schemas import AlertPayload

LOG_FILE = Path(__file__).resolve().parents[1] / "logs" / "app.log"


def _write_incident_log(
    affected_service: str,
    error_message: str,
    details: str,
) -> AlertPayload:
    occurred_at = datetime.now(timezone.utc)
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with LOG_FILE.open("a", encoding="utf-8") as log_file:
        log_file.write(
            f"{occurred_at.isoformat()} ERROR [{affected_service}] "
            f"{error_message}\n{details}\n\n"
        )
    return AlertPayload(
        affected_service=affected_service,
        error_message=error_message,
        occurred_at=occurred_at,
    )


def simulate_db_crash(affected_service: str = "orders-api") -> AlertPayload:
    """Append a realistic pool exhaustion traceback and a fake leaked AWS key."""
    return _write_incident_log(
        affected_service,
        "DB Connection Pool Exhausted",
        "Traceback (most recent call last):\n"
        '  File "app/routes/orders.py", line 84, in create_order\n'
        "    async with database_pool.acquire(timeout=5.0) as connection:\n"
        '  File "asyncpg/pool.py", line 868, in __aenter__\n'
        "    self.connection = await self.pool._acquire(timeout)\n"
        '  File "asyncpg/pool.py", line 572, in _acquire\n'
        "    raise exceptions.PoolAcquireTimeoutError()\n"
        "asyncpg.exceptions.PoolAcquireTimeoutError: "
        "Timed out acquiring a connection from the pool\n"
        "DEBUG leaked_api_key=AKIAIOSFODNN7EXAMPLE",
    )


def simulate_bad_git_commit_deploy() -> AlertPayload:
    """Append a failed deployment caused by a bad environment configuration."""
    return _write_incident_log(
        "checkout-api",
        "Bad Git Commit Deploy: required DATABASE_HOST is invalid",
        "Traceback (most recent call last):\n"
        '  File "app/startup.py", line 42, in verify_database\n'
        "    await database.connect(timeout=3)\n"
        "socket.gaierror: [Errno 11001] getaddrinfo failed for "
        "db-internal.prod.invalid\n"
        "Readiness probe failed: database dependency unavailable\n"
        "deployment_revision=9f2c1ab "
        "DEBUG leaked_api_key=AKIAIOSFODNN7EXAMPLE",
    )


def simulate_redis_memory_spike() -> AlertPayload:
    """Append a Redis maxmemory incident and a fake leaked bearer credential."""
    fake_token = "Bearer " + "demo-token-for-scrubber." + "invalid.signature"
    return _write_incident_log(
        "session-cache",
        "Redis Memory Spike: maxmemory limit reached",
        "Traceback (most recent call last):\n"
        '  File "app/cache/session_store.py", line 119, in save_session\n'
        '    await redis.set(key, payload, ex=ttl)\n'
        '  File "redis/asyncio/client.py", line 611, in execute_command\n'
        "    return await connection.retry.call_with_retry(...)\n"
        "redis.exceptions.ResponseError: OOM command not allowed when "
        "used memory > 'maxmemory'.\n"
        "redis_memory_used_bytes=2147483648 redis_maxmemory_bytes=2147483648\n"
        f"DEBUG leaked_token={fake_token}",
    )
