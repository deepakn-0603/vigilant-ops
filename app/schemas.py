"""Strict request, tool, and RCA response schemas."""

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class AlertPayload(BaseModel):
    """Incident details passed from the simulated service to the agent."""

    model_config = ConfigDict(extra="forbid", strict=True)

    affected_service: str = Field(min_length=1)
    error_message: str = Field(min_length=1)
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class IncidentTrigger(BaseModel):
    """A supported chaos scenario launched from the command center."""

    model_config = ConfigDict(extra="forbid", strict=True)

    scenario: Literal[
        "db_pool_exhaustion",
        "bad_git_commit_deploy",
        "redis_memory_spike",
    ]


class ToolStep(BaseModel):
    """Record of one deterministic evidence-gathering operation."""

    model_config = ConfigDict(extra="forbid", strict=True)

    tool_name: str = Field(min_length=1)
    input: str
    output: str


class RCAReport(BaseModel):
    """Structured root-cause analysis returned by the incident agent."""

    model_config = ConfigDict(extra="forbid", strict=True)

    root_cause: str = Field(min_length=1)
    confidence_score: float = Field(ge=0.0, le=1.0)
    affected_service: str = Field(min_length=1)
    evidence: list[str] = Field(min_length=1)
    suggested_fix: str = Field(min_length=1)
