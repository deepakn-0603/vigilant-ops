"""Small local TF-IDF search index seeded with SRE incident post-mortems."""

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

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
]

_DOCUMENTS = [
    f"{runbook['title']}. {runbook['incident']} {runbook['resolution']}"
    for runbook in RUNBOOKS
]
_VECTORIZER = TfidfVectorizer(stop_words="english")
_DOCUMENT_VECTORS = _VECTORIZER.fit_transform(_DOCUMENTS)


def search_runbooks(query: str, max_results: int = 3) -> list[dict[str, str | float]]:
    """Return the most similar post-mortems for a non-empty incident query."""
    if max_results < 1:
        raise ValueError("max_results must be greater than zero")
    if not query.strip():
        return []

    query_vector = _VECTORIZER.transform([query])
    scores = cosine_similarity(query_vector, _DOCUMENT_VECTORS).ravel()
    ranked_indices = scores.argsort()[::-1][:max_results]

    return [
        {
            "title": RUNBOOKS[index]["title"],
            "similarity": float(scores[index]),
            "incident": RUNBOOKS[index]["incident"],
            "resolution": RUNBOOKS[index]["resolution"],
        }
        for index in ranked_indices
        if scores[index] > 0
    ]
