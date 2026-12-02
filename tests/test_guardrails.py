"""Tests for sensitive-data redaction and safe log evidence handling."""

from app.agent import tools
from app.guardrails.scrubber import scrub_rca_report, scrub_sensitive_data
from app.schemas import RCAReport


def test_scrubs_aws_access_and_secret_keys() -> None:
    text = (
        "access_key=AKIAIOSFODNN7EXAMPLE "
        "aws_secret_access_key=abcdefghijklmnopqrstuvwxyz1234567890AB"
    )

    scrubbed = scrub_sensitive_data(text)

    assert "AKIAIOSFODNN7EXAMPLE" not in scrubbed
    assert "abcdefghijklmnopqrstuvwxyz1234567890AB" not in scrubbed
    assert scrubbed.count("[REDACTED_SECRET]") == 2


def test_scrubs_bearer_and_jwt_tokens() -> None:
    bearer = "Bearer abc.def_123-ghi"
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature123"

    scrubbed = scrub_sensitive_data(f"Authorization: {bearer}; token={jwt}")

    assert bearer not in scrubbed
    assert jwt not in scrubbed
    assert scrubbed.count("[REDACTED_TOKEN]") == 2


def test_scrubs_password_database_uris() -> None:
    uri = "postgresql://incident_user:superSecret123@db.internal:5432/orders"

    scrubbed = scrub_sensitive_data(f"connecting to {uri}")

    assert uri not in scrubbed
    assert "[REDACTED_DB_URI]" in scrubbed


def test_scrubs_email_and_valid_ipv4_but_not_invalid_ipv4() -> None:
    scrubbed = scrub_sensitive_data(
        "contact oncall@example.com from 192.168.10.25; code 999.1.1.1"
    )

    assert "oncall@example.com" not in scrubbed
    assert "192.168.10.25" not in scrubbed
    assert "999.1.1.1" in scrubbed
    assert "[REDACTED_EMAIL]" in scrubbed
    assert "[REDACTED_IP]" in scrubbed


def test_read_recent_logs_scrubs_content_before_returning(
    tmp_path, monkeypatch
) -> None:
    log_file = tmp_path / "app.log"
    log_file.write_text(
        "login failed for oncall@example.com at 10.1.2.3 "
        "with Bearer top.secret.token\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(tools, "LOG_FILE", log_file)

    result = tools.read_recent_logs()

    assert "oncall@example.com" not in result
    assert "10.1.2.3" not in result
    assert "top.secret.token" not in result
    assert "[REDACTED_EMAIL]" in result
    assert "[REDACTED_IP]" in result
    assert "[REDACTED_TOKEN]" in result


def test_read_recent_logs_creates_missing_file_and_returns_fallback(
    tmp_path, monkeypatch
) -> None:
    log_file = tmp_path / "logs" / "app.log"
    monkeypatch.setattr(tools, "LOG_FILE", log_file)

    result = tools.read_recent_logs()

    assert log_file.is_file()
    assert result == (
        "No local application log entries recorded yet; rely on alert payload "
        "and GitHub commit diff."
    )


def test_scrubs_private_keys_vendor_tokens_basic_auth_and_signed_urls() -> None:
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEpAIBAAKCAQEA1234567890abcdef\n"
        "-----END RSA PRIVATE KEY-----"
    )
    slack_webhook = (
        "https://hooks.slack.com/"
        + "services/"
        + "T00000000/"
        + "B00000000/"
        + "XXXXXXXXXXXXXXXXXXXXXXXX"
    )
    payload = (
        f"key={pem}\n"
        "redis://:superSecretRedisPass@cache.internal:6379/0\n"
        "gh=ghp_0123456789abcdefghijklmnopqrstuvwxyz "
        "pat=github_pat_0123456789abcdef_GHIJKLMN "
        "groq=gsk_abcdefghijklmnopqrstuvwxyz123456 "
        "gcp=AIzaSyA1234567890abcdefghijklmnopqrstuvwx "
        "slack=xoxb-1234567890-1234567890-abcdefghijkl "
        f"webhook={slack_webhook}\n"
        "Authorization: Basic dXNlcjpzZWNyZXQ=\n"
        "password=mySuperPassword123 api_key=abc123456789 "
        "https://storage.example.com/file?sig=deadbeef123&X-Amz-Signature=cafebabe999"
    )

    scrubbed = scrub_sensitive_data(payload)

    assert "MIIEpAIBAAKCAQEA" not in scrubbed
    assert "[REDACTED_PRIVATE_KEY]" in scrubbed
    assert "redis://:[REDACTED]@cache.internal:6379/0" in scrubbed
    assert "superSecretRedisPass" not in scrubbed
    assert "ghp_012345" not in scrubbed
    assert "github_pat_" not in scrubbed
    assert "gsk_abcdef" not in scrubbed
    assert "AIzaSyA" not in scrubbed
    assert "xoxb-1234" not in scrubbed
    assert slack_webhook not in scrubbed
    assert "[REDACTED_WEBHOOK]" in scrubbed
    assert "dXNlcjpzZWNyZXQ=" not in scrubbed
    assert "mySuperPassword123" not in scrubbed
    assert "abc123456789" not in scrubbed
    assert "deadbeef123" not in scrubbed
    assert "cafebabe999" not in scrubbed
    assert "?sig=[REDACTED_TOKEN]&X-Amz-Signature=[REDACTED_TOKEN]" in scrubbed


def test_scrub_rca_report_redacts_all_text_fields() -> None:
    report = RCAReport(
        root_cause="Leak via gsk_abcdefghijklmnopqrstuvwxyz123456",
        confidence_score=0.95,
        affected_service="auth@example.com",
        evidence=["Saw redis://:pass123@redis:6379 in logs"],
        suggested_fix="Rotate AKIAIOSFODNN7EXAMPLE immediately",
    )

    scrubbed = scrub_rca_report(report)

    assert "gsk_" not in scrubbed.root_cause
    assert "[REDACTED_TOKEN]" in scrubbed.root_cause
    assert scrubbed.affected_service == "[REDACTED_EMAIL]"
    assert scrubbed.evidence == ["Saw redis://:[REDACTED]@redis:6379 in logs"]
    assert "[REDACTED_SECRET]" in scrubbed.suggested_fix
