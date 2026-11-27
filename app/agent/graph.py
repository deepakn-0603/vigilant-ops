"""LangGraph workflow for gathering incident evidence and producing an RCA."""

from collections.abc import Iterator
import re
from time import perf_counter
from typing import TypedDict

from langchain_core.callbacks import BaseCallbackHandler

from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_groq import ChatGroq
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.prompts import ChatPromptTemplate
from langgraph.graph import END, START, StateGraph
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.agent.tools import (
    check_git_history,
    read_recent_logs,
    search_past_runbooks,
)
from app.schemas import AlertPayload, RCAReport, ToolStep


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


class IncidentState(TypedDict):
    alert: AlertPayload
    logs: str
    git_history: str
    runbooks: str
    tool_steps: list[ToolStep]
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
        )
    if provider in {"google", "google_genai", "google-genai"}:
        if not settings.google_api_key:
            raise ValueError(
                "GOOGLE_API_KEY is required when LLM_PROVIDER selects Google"
            )
        return ChatGoogleGenerativeAI(
            model="gemini-2.5-flash",
            temperature=0,
            google_api_key=settings.google_api_key,
        )
    raise ValueError(f"Unsupported LLM_PROVIDER: {settings.llm_provider}")


def build_agent_graph(settings: AgentSettings | None = None):
    """Build the evidence-to-RCA workflow; it runs three steps, under the limit of five."""
    configured = settings or AgentSettings()
    structured_model = _create_model(configured).with_structured_output(RCAReport)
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
    analysis_chain = prompt | structured_model

    def gather_logs(state: IncidentState) -> dict[str, object]:
        logs = read_recent_logs()
        return {
            "logs": logs,
            "tool_steps": [
                *state["tool_steps"],
                ToolStep(tool_name="read_recent_logs", input="last 100 lines", output=logs),
            ],
        }

    def gather_git_history(state: IncidentState) -> dict[str, object]:
        history = check_git_history()
        return {
            "git_history": history,
            "tool_steps": [
                *state["tool_steps"],
                ToolStep(
                    tool_name="check_git_history",
                    input="git log -n 5 --stat",
                    output=history,
                ),
            ],
        }

    def gather_runbooks(state: IncidentState) -> dict[str, object]:
        query = (
            f"{state['alert'].affected_service} "
            f"{state['alert'].error_message}\n{state['logs']}"
        )
        runbooks = search_past_runbooks(query)
        return {
            "runbooks": runbooks,
            "tool_steps": [
                *state["tool_steps"],
                ToolStep(
                    tool_name="search_past_runbooks",
                    input=query,
                    output=runbooks,
                ),
            ],
        }

    def analyze(state: IncidentState) -> dict[str, RCAReport]:
        report = analysis_chain.invoke(
            {
                "alert": state["alert"].model_dump_json(),
                "logs": state["logs"],
                "git_history": state["git_history"],
                "runbooks": state["runbooks"],
            }
        )
        return {"report": report}

    workflow = StateGraph(IncidentState)
    workflow.add_node("gather_logs", gather_logs)
    workflow.add_node("gather_git_history", gather_git_history)
    workflow.add_node("gather_runbooks", gather_runbooks)
    workflow.add_node("analyze", analyze)
    workflow.add_edge(START, "gather_logs")
    workflow.add_edge("gather_logs", "gather_git_history")
    workflow.add_edge("gather_git_history", "gather_runbooks")
    workflow.add_edge("gather_runbooks", "analyze")
    workflow.add_edge("analyze", END)
    return workflow.compile()


def run_agent(
    alert: AlertPayload,
    callbacks: list[BaseCallbackHandler] | None = None,
) -> RCAReport:
    """Run the bounded LangGraph workflow and return its validated report."""
    config: dict[str, object] = {"recursion_limit": 5}
    if callbacks:
        config["callbacks"] = callbacks
    result = build_agent_graph().invoke(
        {
            "alert": alert,
            "logs": "",
            "git_history": "",
            "runbooks": "",
            "tool_steps": [],
            "report": None,
        },
        config=config,
    )
    report = result["report"]
    if report is None:
        raise RuntimeError("Incident analysis completed without an RCA report")
    return report


def stream_agent(alert: AlertPayload) -> Iterator[dict[str, object]]:
    """Yield sanitized progress events while running the incident graph."""
    graph = build_agent_graph()
    state: IncidentState = {
        "alert": alert,
        "logs": "",
        "git_history": "",
        "runbooks": "",
        "tool_steps": [],
        "report": None,
    }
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
        config={"recursion_limit": 5},
        stream_mode="updates",
    ):
        for node_name, values in update.items():
            if node_name not in labels:
                continue
            latency_ms = round((perf_counter() - last_finished) * 1000, 1)
            last_finished = perf_counter()
            state.update(values)
            step_number += 1
            if node_name == "gather_logs":
                redactions = len(
                    re.findall(r"\[REDACTED_(?:SECRET|TOKEN|DB_URI|EMAIL|IP)\]", state["logs"])
                )
                yield {
                    "type": "step",
                    "step": step_number,
                    "message": f"Scrubbed {redactions} sensitive values from logs",
                    "latency_ms": latency_ms,
                    "kind": "success",
                }
                step_number += 1
            yield {
                "type": "step",
                "step": step_number,
                "message": labels[node_name],
                "latency_ms": latency_ms,
                "kind": "success",
            }
            if node_name == "analyze" and state["report"] is not None:
                yield {
                    "type": "report",
                    "report": state["report"].model_dump(mode="json"),
                }
