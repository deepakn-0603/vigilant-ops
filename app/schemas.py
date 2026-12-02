"""Strict request, tool, and RCA response schemas."""

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class AlertPayload(BaseModel):
    """Incident details passed from the simulated service to the agent."""

    model_config = ConfigDict(extra="forbid", strict=True)

    affected_service: str = Field(min_length=1)
    error_message: str = Field(min_length=1)
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    repository: str | None = None
    commit_sha: str | None = None


class IncidentTrigger(BaseModel):
    """A supported chaos scenario or custom Zero-Leak Lab payload."""

    model_config = ConfigDict(extra="forbid", strict=True)

    scenario: Literal[
        "db_pool_exhaustion",
        "bad_git_commit_deploy",
        "redis_memory_spike",
        "custom_payload",
    ]
    service_name: str | None = Field(default=None, min_length=1, max_length=200)
    raw_logs: str | None = Field(default=None, min_length=1, max_length=10000)

    @model_validator(mode="after")
    def validate_custom_payload(self) -> "IncidentTrigger":
        if self.scenario == "custom_payload":
            if not self.raw_logs or not self.raw_logs.strip():
                raise ValueError("raw_logs is required when scenario='custom_payload'")
        return self


class RedactPreviewRequest(BaseModel):
    """Payload submitted to preview PII and secret redaction."""

    model_config = ConfigDict(extra="forbid", strict=True)

    raw_text: str = Field(min_length=1, max_length=10000)


class ToolStep(BaseModel):
    """Record of one deterministic evidence-gathering operation."""

    model_config = ConfigDict(extra="forbid", strict=True)

    tool_name: str = Field(min_length=1)
    input: str
    output: str
    latency_ms: float | None = Field(default=None, ge=0.0)


class RCAReport(BaseModel):
    """Structured root-cause analysis returned by the incident agent."""

    model_config = ConfigDict(extra="forbid", strict=True)

    root_cause: str = Field(min_length=1)
    confidence_score: float = Field(ge=0.0, le=1.0)
    affected_service: str = Field(min_length=1)
    evidence: list[str] = Field(min_length=1)
    suggested_fix: str = Field(min_length=1)
