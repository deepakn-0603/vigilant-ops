"""Unit tests for parallel LangGraph execution, caching, and LLM fallback."""

import threading
import time

from langchain_core.runnables import RunnableLambda
from pydantic import ValidationError

from app.agent import graph as agent_graph
from app.schemas import AlertPayload, RCAReport


def _sample_report(root_cause: str = "Connection pool exhausted") -> RCAReport:
    return RCAReport(
        root_cause=root_cause,
        confidence_score=0.92,
        affected_service="orders-api",
        evidence=["PoolAcquireTimeoutError in logs"],
        suggested_fix="Increase max_size and add statement timeout.",
    )


class _FakeStructuredLLM:
    def __init__(self, handler):
        self._handler = handler

    def with_structured_output(self, _schema):
        return RunnableLambda(self._handler)


def test_build_agent_graph_caches_compiled_instance(monkeypatch) -> None:
    agent_graph.clear_graph_cache()
    monkeypatch.setattr(
        agent_graph,
        "_create_model",
        lambda _s: _FakeStructuredLLM(lambda _x: _sample_report()),
    )
    monkeypatch.setattr(agent_graph, "_create_fallback_model", lambda _s: None)
    settings = agent_graph.AgentSettings(
        llm_provider="groq",
        groq_api_key="test-key",
        google_api_key=None,
    )

    first = agent_graph.build_agent_graph(settings)
    second = agent_graph.build_agent_graph(settings)

    assert first is second


def test_parallel_evidence_gathering_and_distinct_step_latencies(
    monkeypatch,
) -> None:
    agent_graph.clear_graph_cache()
    barrier = threading.Barrier(2, timeout=2.0)

    def parallel_logs(max_lines: int = 100) -> str:
        barrier.wait()
        time.sleep(0.015)
        return "ERROR leaked=[REDACTED_SECRET] PoolAcquireTimeoutError"

    def parallel_git() -> str:
        barrier.wait()
        time.sleep(0.02)
        return "abc1234 | dev | Update pool timeout"

    monkeypatch.setattr(agent_graph, "read_recent_logs", parallel_logs)
    monkeypatch.setattr(agent_graph, "check_git_history", parallel_git)
    monkeypatch.setattr(
        agent_graph,
        "search_past_runbooks",
        lambda _q: "Runbook: DB Pool Exhaustion",
    )
    monkeypatch.setattr(
        agent_graph,
        "_create_model",
        lambda _s: _FakeStructuredLLM(lambda _x: _sample_report()),
    )
    monkeypatch.setattr(agent_graph, "_create_fallback_model", lambda _s: None)
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "test-groq-key")

    alert = AlertPayload(
        affected_service="orders-api",
        error_message="DB Connection Pool Exhausted",
    )
    events = list(agent_graph.stream_agent(alert))

    step_events = [e for e in events if e["type"] == "step"]
    report_events = [e for e in events if e["type"] == "report"]
    assert len(report_events) == 1
    assert report_events[0]["report"]["root_cause"] == "Connection pool exhausted"

    messages = {e["message"]: e for e in step_events}
    assert "Scrubbed 1 sensitive values from logs" in messages
    assert "Calling read_recent_logs" in messages
    assert "Calling check_git_history" in messages
    assert "Calling search_past_runbooks" in messages
    assert "Generating structured RCA" in messages

    scrub_latency = messages["Scrubbed 1 sensitive values from logs"]["latency_ms"]
    logs_latency = messages["Calling read_recent_logs"]["latency_ms"]
    assert scrub_latency != logs_latency
    assert messages["Scrubbed 1 sensitive values from logs"]["scrubbed_count"] == 1


def test_llm_retries_on_validation_error_and_falls_back_to_gemini(
    monkeypatch,
) -> None:
    agent_graph.clear_graph_cache()
    monkeypatch.setattr(agent_graph, "read_recent_logs", lambda: "Timeout log")
    monkeypatch.setattr(agent_graph, "check_git_history", lambda: "No git changes")
    monkeypatch.setattr(agent_graph, "search_past_runbooks", lambda _q: "Runbook match")

    primary_attempts = 0
    fallback_attempts = 0

    def failing_primary(_prompt_value):
        nonlocal primary_attempts
        primary_attempts += 1
        if primary_attempts == 1:
            raise ValidationError.from_exception_data("RCAReport", [])
        raise TimeoutError("Groq request timed out")

    def succeeding_fallback(_prompt_value):
        nonlocal fallback_attempts
        fallback_attempts += 1
        return _sample_report("Recovered via Gemini fallback")

    monkeypatch.setattr(
        agent_graph,
        "_create_model",
        lambda _s: _FakeStructuredLLM(failing_primary),
    )
    monkeypatch.setattr(
        agent_graph,
        "_create_fallback_model",
        lambda _s: _FakeStructuredLLM(succeeding_fallback),
    )
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "test-groq-key")
    monkeypatch.setenv("GEMINI_API_KEY", "test-gemini-key")

    report = agent_graph.run_agent(
        AlertPayload(affected_service="orders-api", error_message="Timeout")
    )

    assert primary_attempts == 2
    assert fallback_attempts == 1
    assert report.root_cause == "Recovered via Gemini fallback"


def test_create_model_sets_timeout_and_retries() -> None:
    settings = agent_graph.AgentSettings(
        llm_provider="groq",
        groq_api_key="test-groq-key",
        gemini_api_key="test-gemini-key",
    )

    groq_model = agent_graph._create_model(settings)
    gemini_model = agent_graph._create_fallback_model(settings)

    assert groq_model.request_timeout == 25.0
    assert groq_model.max_retries == 2
    assert gemini_model is not None
    assert gemini_model.timeout == 25.0
    assert gemini_model.max_retries == 2
