"""LangGraph workflow for gathering incident evidence and producing an RCA."""

from collections.abc import Iterator
import logging
import operator
import re
from threading import Lock
from time import perf_counter
from typing import Annotated, Any, TypedDict

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.exceptions import OutputParserException
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.runnables import RunnableConfig
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_groq import ChatGroq
from langgraph.graph import END, START, StateGraph
from pydantic import ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.agent.tools import (
    check_git_history,
    read_recent_logs,
    search_past_runbooks,
)
from app.guardrails.scrubber import scrub_rca_report, scrub_sensitive_data
from app.schemas import AlertPayload, RCAReport, ToolStep

logger = logging.getLogger(__name__)

_LLM_TIMEOUT_SECONDS = 25.0
_LLM_MAX_RETRIES = 2
_RECURSION_LIMIT = 10
_REDACTION_TAG_PATTERN = re.compile(
    r"\[REDACTED(?:_(?:SECRET|TOKEN|DB_URI|EMAIL|IP|PRIVATE_KEY|WEBHOOK))?\]"
)
_GRAPH_CACHE: dict[tuple[Any, ...], Any] = {}
_GRAPH_CACHE_LOCK = Lock()


class AgentSettings(BaseSettings):
    """LLM provider configuration loaded from environment or the root .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    llm_provider: str = "groq"
    groq_api_key: str | None = None
    google_api_key: str | None = None
    gemini_api_key: str | None = None

    @property
    def effective_google_api_key(self) -> str | None:
        return self.google_api_key or self.gemini_api_key


def _merge_dicts(
    left: dict[str, float],
    right: dict[str, float],
) -> dict[str, float]:
    return {**left, **right}


class IncidentState(TypedDict):
    alert: AlertPayload
    logs: str
    git_history: str
    runbooks: str
    tool_steps: Annotated[list[ToolStep], operator.add]
    step_latencies: Annotated[dict[str, float], _merge_dicts]
    report: RCAReport | None


def _create_model(settings: AgentSettings) -> BaseChatModel:
    provider = settings.llm_provider.lower()
    if provider == "groq":
        if not settings.groq_api_key:
            raise ValueError("GROQ_API_KEY is required when LLM_PROVIDER=groq")
        return ChatGroq(
            model="openai/gpt-oss-120b",
            temperature=0,
            api_key=settings.groq_api_key,
            timeout=_LLM_TIMEOUT_SECONDS,
            max_retries=_LLM_MAX_RETRIES,
        )
    if provider in {"google", "google_genai", "google-genai"}:
        google_key = settings.effective_google_api_key
        if not google_key:
            raise ValueError(
                "GOOGLE_API_KEY or GEMINI_API_KEY is required when LLM_PROVIDER selects Google"
            )
        return ChatGoogleGenerativeAI(
            model="gemini-2.5-flash",
            temperature=0,
            google_api_key=google_key,
            timeout=_LLM_TIMEOUT_SECONDS,
            max_retries=_LLM_MAX_RETRIES,
        )
    raise ValueError(f"Unsupported LLM_PROVIDER: {settings.llm_provider}")


def _create_fallback_model(settings: AgentSettings) -> BaseChatModel | None:
    """Create a Gemini fallback model when primary is Groq and a Google key exists."""
    if settings.llm_provider.lower() != "groq":
        return None
    google_key = settings.effective_google_api_key
    if not google_key:
        return None
    return ChatGoogleGenerativeAI(
        model="gemini-2.5-flash",
        temperature=0,
        google_api_key=google_key,
        timeout=_LLM_TIMEOUT_SECONDS,
        max_retries=_LLM_MAX_RETRIES,
    )


def _invoke_with_resilience(
    primary_chain: Any,
    fallback_chain: Any | None,
    payload: dict[str, str],
    config: RunnableConfig | None = None,
) -> RCAReport:
    """Invoke the primary structured LLM with schema-retry and Gemini fallback."""
    try:
        return primary_chain.invoke(payload, config=config)
    except (ValidationError, OutputParserException, ValueError) as validation_err:
        logger.warning(
            "Primary LLM structured output failed validation (%s); retrying once.",
            type(validation_err).__name__,
        )
        try:
            return primary_chain.invoke(payload, config=config)
        except Exception as retry_err:
            if fallback_chain is None:
                raise
            logger.warning(
                "Primary LLM retry failed (%s); falling back to Gemini.",
                type(retry_err).__name__,
            )
            return fallback_chain.invoke(payload, config=config)
    except Exception as primary_err:
        if fallback_chain is None:
            raise
        logger.warning(
            "Primary LLM call failed (%s); falling back to Gemini.",
            type(primary_err).__name__,
        )
        return fallback_chain.invoke(payload, config=config)


def clear_graph_cache() -> None:
    """Clear compiled LangGraph instances (primarily for test isolation)."""
    with _GRAPH_CACHE_LOCK:
        _GRAPH_CACHE.clear()


def _compile_agent_graph(configured: AgentSettings):
    """Compile the parallel evidence-to-RCA LangGraph workflow."""
    primary_structured = _create_model(configured).with_structured_output(RCAReport)
    fallback_model = _create_fallback_model(configured)
    fallback_structured = (
        fallback_model.with_structured_output(RCAReport)
        if fallback_model is not None
        else None
    )
    prompt = ChatPromptTemplate.from_messages(
        [
            (
                "system",
                "You are an incident response analyst. Use only the alert and supplied "
                "evidence. Give a cautious, actionable root-cause analysis. If git "
                "history has no relevant changes, say so rather than inventing them. "
                "Use matching past runbooks as supporting evidence, not proof that "
                "the current incident has the same cause.",
            ),
            (
                "human",
                "Alert: {alert}\n\nRecent application logs:\n{logs}\n\n"
                "Recent Git history:\n{git_history}\n\n"
                "Related past incident runbooks:\n{runbooks}",
            ),
        ]
    )
    primary_chain = prompt | primary_structured
    fallback_chain = (
        prompt | fallback_structured if fallback_structured is not None else None
    )

    def gather_logs(_state: IncidentState) -> dict[str, object]:
        started = perf_counter()
        logs = read_recent_logs()
        logs_ms = round(max((perf_counter() - started) * 1000, 0.1), 1)
        scrub_started = perf_counter()
        _REDACTION_TAG_PATTERN.findall(logs)
        scrub_ms = round(max((perf_counter() - scrub_started) * 1000, 0.1), 1)
        return {
            "logs": logs,
            "tool_steps": [
                ToolStep(
                    tool_name="read_recent_logs",
                    input="last 100 lines",
                    output=logs,
                    latency_ms=logs_ms,
                )
            ],
            "step_latencies": {
                "gather_logs": logs_ms,
                "scrub_logs": scrub_ms,
            },
        }

    def gather_git_history(state: IncidentState) -> dict[str, object]:
        started = perf_counter()
        alert = state["alert"]
        if alert.repository or alert.commit_sha:
            history = check_git_history(
                repository=alert.repository,
                commit_sha=alert.commit_sha,
                include_diffs=True,
            )
            git_input = (
                f"repo={alert.repository or 'default'} sha={alert.commit_sha or 'HEAD'}"
            )
        else:
            history = check_git_history()
            git_input = "git log -n 5 --stat"
        history = scrub_sensitive_data(history)
        latency_ms = round(max((perf_counter() - started) * 1000, 0.1), 1)
        return {
            "git_history": history,
            "tool_steps": [
                ToolStep(
                    tool_name="check_git_history",
                    input=git_input,
                    output=history,
                    latency_ms=latency_ms,
                )
            ],
            "step_latencies": {"gather_git_history": latency_ms},
        }

    def gather_runbooks(state: IncidentState) -> dict[str, object]:
        started = perf_counter()
        query = (
            f"{state['alert'].affected_service} "
            f"{state['alert'].error_message}\n{state['logs']}"
        )
        runbooks = search_past_runbooks(query)
        latency_ms = round(max((perf_counter() - started) * 1000, 0.1), 1)
        return {
            "runbooks": runbooks,
            "tool_steps": [
                ToolStep(
                    tool_name="search_past_runbooks",
                    input=query,
                    output=runbooks,
                    latency_ms=latency_ms,
                )
            ],
            "step_latencies": {"gather_runbooks": latency_ms},
        }

    def analyze(state: IncidentState, config: RunnableConfig) -> dict[str, object]:
        started = perf_counter()
        payload = {
            "alert": state["alert"].model_dump_json(),
            "logs": state["logs"],
            "git_history": state["git_history"],
            "runbooks": state["runbooks"],
        }
        report = scrub_rca_report(
            _invoke_with_resilience(
                primary_chain,
                fallback_chain,
                payload,
                config=config,
            )
        )
        latency_ms = round(max((perf_counter() - started) * 1000, 0.1), 1)
        return {
            "report": report,
            "step_latencies": {"analyze": latency_ms},
        }

    workflow = StateGraph(IncidentState)
    workflow.add_node("gather_logs", gather_logs)
    workflow.add_node("gather_git_history", gather_git_history)
    workflow.add_node("gather_runbooks", gather_runbooks)
    workflow.add_node("analyze", analyze)
    workflow.add_edge(START, "gather_logs")
    workflow.add_edge(START, "gather_git_history")
    workflow.add_edge("gather_logs", "gather_runbooks")
    workflow.add_edge("gather_git_history", "gather_runbooks")
    workflow.add_edge("gather_runbooks", "analyze")
    workflow.add_edge("analyze", END)
    return workflow.compile()


def build_agent_graph(settings: AgentSettings | None = None):
    """Return a cached compiled LangGraph workflow keyed by active settings."""
    configured = settings or AgentSettings()
    cache_key = (
        configured.llm_provider.lower(),
        configured.groq_api_key,
        configured.effective_google_api_key,
        id(_create_model),
        id(_create_fallback_model),
    )
    with _GRAPH_CACHE_LOCK:
        compiled = _GRAPH_CACHE.get(cache_key)
        if compiled is None:
            compiled = _compile_agent_graph(configured)
            _GRAPH_CACHE[cache_key] = compiled
        return compiled


def _initial_state(alert: AlertPayload) -> IncidentState:
    return {
        "alert": alert,
        "logs": "",
        "git_history": "",
        "runbooks": "",
        "tool_steps": [],
        "step_latencies": {},
        "report": None,
    }


def run_agent(
    alert: AlertPayload,
    callbacks: list[BaseCallbackHandler] | None = None,
) -> RCAReport:
    """Run the bounded parallel LangGraph workflow and return its validated report."""
    config: dict[str, object] = {"recursion_limit": _RECURSION_LIMIT}
    if callbacks:
        config["callbacks"] = callbacks
    result = build_agent_graph().invoke(_initial_state(alert), config=config)
    report = result["report"]
    if report is None:
        raise RuntimeError("Incident analysis completed without an RCA report")
    return report


def stream_agent(alert: AlertPayload) -> Iterator[dict[str, object]]:
    """Yield sanitized progress events while running the incident graph."""
    graph = build_agent_graph()
    state = _initial_state(alert)
    labels = {
        "gather_logs": "Calling read_recent_logs",
        "gather_git_history": "Calling check_git_history",
        "gather_runbooks": "Calling search_past_runbooks",
        "analyze": "Generating structured RCA",
    }
    step_number = 0
    last_finished = perf_counter()
    for update in graph.stream(
        state,
        config={"recursion_limit": _RECURSION_LIMIT},
        stream_mode="updates",
    ):
        for node_name, values in update.items():
            if node_name not in labels:
                continue
            fallback_ms = round(max((perf_counter() - last_finished) * 1000, 0.1), 1)
            last_finished = perf_counter()

            new_steps = values.get("tool_steps") or []
            new_latencies = values.get("step_latencies") or {}
            for key, value in values.items():
                if key == "tool_steps":
                    state["tool_steps"].extend(value)
                elif key == "step_latencies":
                    state["step_latencies"].update(value)
                else:
                    state[key] = value  # type: ignore[literal-required]

            node_latency = new_latencies.get(node_name, fallback_ms)
            step_number += 1
            if node_name == "gather_logs":
                redactions = len(_REDACTION_TAG_PATTERN.findall(state["logs"]))
                scrub_latency = new_latencies.get("scrub_logs", 0.1)
                yield {
                    "type": "step",
                    "step": step_number,
                    "message": f"Scrubbed {redactions} sensitive values from logs",
                    "latency_ms": scrub_latency,
                    "scrubbed_count": redactions,
                    "kind": "success",
                }
                step_number += 1
            step_event: dict[str, object] = {
                "type": "step",
                "step": step_number,
                "message": labels[node_name],
                "latency_ms": node_latency,
                "kind": "success",
            }
            if new_steps:
                step_event["tool_name"] = new_steps[-1].tool_name
            yield step_event
            if node_name == "analyze" and state["report"] is not None:
                yield {
                    "type": "report",
                    "report": state["report"].model_dump(mode="json"),
                }
