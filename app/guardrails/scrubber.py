"""Redact secrets and personal information from incident evidence."""

import re

_REDACTIONS = (
    (
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|"
            r"rediss)://[^\s/:@]+:[^\s/@]+@[^\s?#]+(?:\?[^\s#]*)?",
            re.IGNORECASE,
        ),
        "[REDACTED_DB_URI]",
    ),
    (
        re.compile(
            r"\b(?:aws_secret_access_key|aws_secret_key|secret_access_key)"
            r"\b\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{20,})[\"']?",
            re.IGNORECASE,
        ),
        "[REDACTED_SECRET]",
    ),
    (
        re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
        "[REDACTED_SECRET]",
    ),
    (
        re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]+=*", re.IGNORECASE),
        "[REDACTED_TOKEN]",
    ),
    (
        re.compile(
            r"\beyJ[A-Za-z0-9_-]*\."
            r"[A-Za-z0-9_-]+\."
            r"[A-Za-z0-9_-]+\b"
        ),
        "[REDACTED_TOKEN]",
    ),
    (
        re.compile(
            r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
            re.IGNORECASE,
        ),
        "[REDACTED_EMAIL]",
    ),
    (
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
            r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
        ),
        "[REDACTED_IP]",
    ),
)


def scrub_sensitive_data(text: str) -> str:
    """Mask common credentials and PII while preserving surrounding log text."""
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text
