"""Redact secrets and personal information from incident evidence."""

import re

from app.schemas import RCAReport

_REDACTIONS = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
            r"-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|"
            r"rediss)://):[^\s/@]+(@[^\s?#]+(?:\?[^\s#]*)?)",
            re.IGNORECASE,
        ),
        r"\1:[REDACTED]\2",
    ),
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
            r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+",
            re.IGNORECASE,
        ),
        "[REDACTED_WEBHOOK]",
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
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|"
            r"github_pat_[A-Za-z0-9_]{20,}|"
            r"gsk_[A-Za-z0-9]{20,}|"
            r"AIza[0-9A-Za-z\-_]{30,}|"
            r"xox[baprs]-[A-Za-z0-9-]{10,}|"
            r"sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}|"
            r"sk_(?:live|test)_[A-Za-z0-9]{16,})\b"
        ),
        "[REDACTED_TOKEN]",
    ),
    (
        re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]+=*", re.IGNORECASE),
        "[REDACTED_TOKEN]",
    ),
    (
        re.compile(r"\bBasic\s+[A-Za-z0-9+/=]{8,}", re.IGNORECASE),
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
            r"([?&](?:sig|signature|X-Amz-Signature|X-Amz-Credential|"
            r"X-Amz-Security-Token|api_key|access_token|token)=)[^&\s]+",
            re.IGNORECASE,
        ),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        re.compile(
            r"\b(password|passwd|pwd|api_key|apikey|access_token|auth_token|"
            r"token|client_secret)\b(\s*[:=]\s*)([\"']?)"
            r"(?!\[REDACTED_)[A-Za-z0-9._~+/=-]{6,}\3",
            re.IGNORECASE,
        ),
        r"\1\2[REDACTED_SECRET]",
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


def scrub_rca_report(report: RCAReport) -> RCAReport:
    """Return a copy of an RCAReport with all text fields scrubbed."""
    return RCAReport(
        root_cause=scrub_sensitive_data(report.root_cause),
        confidence_score=report.confidence_score,
        affected_service=scrub_sensitive_data(report.affected_service),
        evidence=[scrub_sensitive_data(item) for item in report.evidence],
        suggested_fix=scrub_sensitive_data(report.suggested_fix),
    )
