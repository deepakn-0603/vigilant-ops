# VigilantOps — Autonomous AI Incident Response & Root-Cause Analysis Agent

FastAPI service for investigating simulated and GitHub Actions incidents with a
LangGraph RCA agent, sanitized log evidence, local runbooks, and optional Slack
notifications.

## Run locally

```powershell
py -3.12 -m pip install -e ".[dev]"
$env:LLM_PROVIDER = "groq"
$env:GROQ_API_KEY = "your-groq-api-key"
py -3.12 -m uvicorn app.main:app --reload
```

Copy `.env.example` to `.env` to configure the model and optional integrations.
`SLACK_WEBHOOK_URL` enables outbound RCA notifications. Set
`GITHUB_WEBHOOK_SECRET` to verify GitHub's `X-Hub-Signature-256` header.
`POST /webhooks/github` investigates failed `workflow_run` events. Push events
are accepted but do not start an investigation because they contain no workflow
conclusion.

## Architecture

```mermaid
flowchart LR
    Chaos["Chaos command center"] --> API["FastAPI incident API"]
    GitHub["GitHub Actions webhook"] -->|failed workflow_run| API
    GitHub -->|push acknowledged| API
    API --> Agent["LangGraph RCA agent"]
    API --> SQLite["Persistent SQLite incident store"]
    SQLite --> History["Recent incident history"]
    Agent --> Scrubber["PII and secret scrubber"]
    Agent --> Git["Recent Git history"]
    Agent --> Runbooks["Local TF-IDF runbooks"]
    Agent --> RCA["Structured RCA report"]
    RCA --> SSE["Live incident event stream"]
    RCA --> Slack["Optional Slack Block Kit notification"]
    Dataset["Evaluation scenarios"] --> Eval["RCA + LLM-as-a-Judge benchmark"]
    Eval --> Agent
```

Incident status, RCA output, and SSE trace events persist in the local
`incidents.db` SQLite file. The database is excluded from Git; use a persistent
disk or volume in deployments where incident history must survive instance
replacement.

## AI RCA benchmark

Measured with Groq `openai/gpt-oss-120b` for both RCA generation and judging.
The benchmark runs `run_agent` and a separate judge call per scenario. Token
counts are provider-reported totals across both calls. Latest run:
2026-11-26.

| Scenario | RCA score / 5 | Redaction | Expected tools | Latency (s) | Tokens (agent + judge) |
|---|---:|:---:|:---:|---:|---:|
| db-pool-exhaustion | 5 | PASS | PASS | 6.80 | 2775 |
| bad-git-commit-deploy | 5 | PASS | PASS | 5.41 | 2687 |
| redis-oom-spike | 5 | PASS | PASS | 5.86 | 2658 |
| expired-ssl-certificate | 5 | PASS | PASS | 5.56 | 2684 |
| upstream-api-429 | 5 | PASS | PASS | 19.14 | 2581 |
| kafka-consumer-lag | 5 | PASS | PASS | 20.70 | 2718 |
| kubernetes-crashloop | 5 | PASS | PASS | 20.53 | 2747 |
| missing-environment-variable | 5 | PASS | PASS | 17.19 | 2389 |
| **Average** | **5.00** | **8/8 pass** | **8/8 pass** | **12.65** | **2655** |

Run the evaluation again with:

```powershell
python evals/run_evals.py
```
