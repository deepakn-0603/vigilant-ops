"""Local TF-IDF search index seeded with SRE runbooks and resolved incidents."""

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from app.guardrails.scrubber import scrub_sensitive_data

RUNBOOKS = [
    {
        "title": "DB Pool Exhaustion",
        "incident": (
            "The orders API exhausted its PostgreSQL connection pool during a "
            "traffic increase. Slow queries and connections held across external "
            "calls prevented workers from returning connections to the pool."
        ),
        "resolution": (
            "Set bounded connection and transaction timeouts, release connections "
            "before external calls, inspect slow queries, and size the pool against "
            "the database connection limit. Alert on pool wait time and saturation."
        ),
    },
    {
        "title": "Redis OOM",
        "incident": (
            "Redis reached its maxmemory limit after an unbounded cache key "
            "accumulated large values with no expiration. Writes began failing and "
            "cache-backed requests experienced elevated latency."
        ),
        "resolution": (
            "Identify high-memory keys, add TTLs and bounded value sizes, configure "
            "an eviction policy appropriate for the workload, and alert on memory "
            "headroom. Do not flush production data without verifying ownership."
        ),
    },
    {
        "title": "Bad Env Var Deploy",
        "incident": (
            "A release changed a required database host environment variable to an "
            "invalid value. New pods started but failed readiness checks because "
            "they could not resolve the database endpoint."
        ),
        "resolution": (
            "Roll back the affected deployment, validate required configuration at "
            "startup, compare the rendered environment with the last healthy "
            "revision, and add deployment smoke checks for dependency connectivity."
        ),
    },
    {
        "title": "Upstream Rate Limit 429",
        "incident": (
            "A burst of concurrent requests exceeded an upstream API quota. The "
            "provider returned HTTP 429 responses and immediate retries amplified "
            "load, increasing failures across dependent requests."
        ),
        "resolution": (
            "Honor Retry-After, use bounded exponential backoff with jitter, apply "
            "client-side concurrency limits and quota-aware rate limiting, and "
            "alert on upstream 429 rate. Avoid immediate unbounded retries."
        ),
    },
    {
        "title": "SSL Certificate Expiry",
        "incident": (
            "An expired TLS certificate caused clients and upstream health checks "
            "to reject HTTPS connections. The certificate renewal job had failed "
            "without an alert."
        ),
        "resolution": (
            "Renew and deploy the certificate, verify the full certificate chain "
            "from an external client, and alert on certificate expiry well in "
            "advance. Monitor the automated renewal job and its failures."
        ),
    },
    {
        "title": "Kafka Consumer Lag",
        "incident": (
            "Kafka consumer group lag climbed rapidly and triggered rebalance storms "
            "after slow downstream calls caused message handlers to exceed "
            "max.poll.interval.ms."
        ),
        "resolution": (
            "Reduce handler latency or isolate slow downstream dependencies, tune "
            "max.poll.interval.ms and max.poll.records, scale consumer replicas up "
            "to the topic partition count, and alert on consumer lag and rebalance rate."
        ),
    },
    {
        "title": "Kubernetes CrashLoopBackOff (OOMKilled)",
        "incident": (
            "Kubernetes pods entered CrashLoopBackOff with exit code 137 "
            "(OOMKilled) because container memory usage exceeded the configured "
            "memory limit during startup or cache warmup."
        ),
        "resolution": (
            "Profile heap and warmup allocations, bound in-memory caches, align "
            "container memory requests and limits with peak usage, and roll back "
            "any recent change that inflated memory footprint."
        ),
    },
    {
        "title": "Missing Required Environment Variable",
        "incident": (
            "New service replicas exited immediately with status 1 during startup "
            "configuration validation because a required environment variable or "
            "secret was omitted from the deployment manifest."
        ),
        "resolution": (
            "Restore the missing environment variable from the previous healthy "
            "revision or secrets manager, roll back the broken deployment, and add "
            "pre-deploy manifest schema checks for required configuration keys."
        ),
    },
]

_DOCUMENTS = [
    f"{runbook['title']}. {runbook['incident']} {runbook['resolution']}"
    for runbook in RUNBOOKS
]
_VECTORIZER = TfidfVectorizer(stop_words="english")
_DOCUMENT_VECTORS = _VECTORIZER.fit_transform(_DOCUMENTS)


def _resolved_incident_runbooks() -> list[dict[str, str]]:
    """Load resolved SQLite incidents as supplementary post-mortem runbooks."""
    try:
        from app import database

        incidents = database.list_incidents(limit=25)
    except Exception:
        return []

    dynamic: list[dict[str, str]] = []
    for incident in incidents:
        if incident.get("status") != "RESOLVED":
            continue
        report = incident.get("rca_report")
        if not isinstance(report, dict):
            continue
        root_cause = report.get("root_cause")
        suggested_fix = report.get("suggested_fix")
        if not isinstance(root_cause, str) or not isinstance(suggested_fix, str):
            continue
        service = scrub_sensitive_data(str(incident.get("service_name", "service")))
        dynamic.append(
            {
                "title": f"Resolved Incident ({service})",
                "incident": scrub_sensitive_data(root_cause),
                "resolution": scrub_sensitive_data(suggested_fix),
            }
        )
    return dynamic


def search_runbooks(query: str, max_results: int = 3) -> list[dict[str, str | float]]:
    """Return the most similar runbooks and past resolutions for an incident query."""
    if max_results < 1:
        raise ValueError("max_results must be greater than zero")
    if not query.strip():
        return []

    dynamic = _resolved_incident_runbooks()
    if not dynamic:
        corpus = RUNBOOKS
        query_vector = _VECTORIZER.transform([query])
        scores = cosine_similarity(query_vector, _DOCUMENT_VECTORS).ravel()
    else:
        corpus = [*RUNBOOKS, *dynamic]
        documents = [
            f"{item['title']}. {item['incident']} {item['resolution']}"
            for item in corpus
        ]
        vectorizer = TfidfVectorizer(stop_words="english")
        doc_vectors = vectorizer.fit_transform(documents)
        query_vector = vectorizer.transform([query])
        scores = cosine_similarity(query_vector, doc_vectors).ravel()

    ranked_indices = scores.argsort()[::-1][:max_results]

    return [
        {
            "title": corpus[index]["title"],
            "similarity": float(scores[index]),
            "incident": corpus[index]["incident"],
            "resolution": corpus[index]["resolution"],
        }
        for index in ranked_indices
        if scores[index] > 0
    ]
