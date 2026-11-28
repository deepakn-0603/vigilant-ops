"""Tests for GitHub OAuth and demo operator sessions."""

from urllib.parse import parse_qs, urlparse
from uuid import uuid4

import httpx
from pydantic import SecretStr
from fastapi.testclient import TestClient

from app import database, main


def test_guest_operator_session_and_logout(monkeypatch) -> None:
    monkeypatch.setattr(main.settings, "github_client_id", None)
    with TestClient(main.app) as client:
        before = client.get("/auth/me")
        guest = client.post("/auth/guest")
        after = client.get("/auth/me")
        logout = client.post("/auth/logout")
        signed_out = client.get("/auth/me")

    assert before.json() == {"authenticated": False, "operator": None}
    assert guest.status_code == 200
    assert guest.json()["operator"]["username"] == "@guest-operator"
    assert "httponly" in guest.headers["set-cookie"].lower()
    assert after.json() == {
        "authenticated": True,
        "operator": {"username": "@guest-operator", "avatar_url": None},
    }
    assert logout.status_code == 204
    assert signed_out.json() == {"authenticated": False, "operator": None}


def test_github_oauth_callback_creates_signed_operator_session(monkeypatch) -> None:
    monkeypatch.setattr(main.settings, "github_client_id", "client-id")
    monkeypatch.setattr(
        main.settings,
        "github_client_secret",
        SecretStr("client-secret"),
    )
    requests: list[dict[str, object]] = []

    def fake_post(url, *, data, headers, timeout):
        requests.append({"url": url, "data": data, "headers": headers})
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={"access_token": "oauth-access-token"},
        )

    def fake_get(url, *, headers, timeout):
        requests.append({"url": url, "headers": headers})
        return httpx.Response(
            200,
            request=httpx.Request("GET", url),
            json={
                "login": "octocat",
                "avatar_url": "https://avatars.githubusercontent.com/u/1",
            },
        )

    monkeypatch.setattr(main.httpx, "post", fake_post)
    monkeypatch.setattr(main.httpx, "get", fake_get)

    with TestClient(main.app) as client:
        login = client.get("/auth/github", follow_redirects=False)
        authorization = parse_qs(urlparse(login.headers["location"]).query)
        callback = client.get(
            "/auth/github/callback",
            params={"code": "oauth-code", "state": authorization["state"][0]},
            follow_redirects=False,
        )
        current = client.get("/auth/me")
        incident_id = f"oauth-approval-{uuid4().hex}"
        database.create_incident(
            incident_id,
            "checkout-api",
            {"event": "incident", "data": {"service": "checkout-api"}},
        )
        database.update_incident(
            incident_id,
            status="AWAITING_APPROVAL",
        )
        approval = client.post(f"/incidents/{incident_id}/approve")
    approved_incident = database.get_incident(incident_id)

    assert authorization["client_id"] == ["client-id"]
    assert authorization["scope"] == ["read:user"]
    assert callback.status_code == 302
    assert callback.headers["location"] == "/"
    assert "httponly" in callback.headers["set-cookie"].lower()
    assert current.json() == {
        "authenticated": True,
        "operator": {
            "username": "@octocat",
            "avatar_url": "https://avatars.githubusercontent.com/u/1",
        },
    }
    assert requests[1]["headers"]["Authorization"] == "Bearer oauth-access-token"
    assert approval.status_code == 200
    assert approval.json()["approved_by"] == "@octocat"
    assert approved_incident["approved_by"] == "@octocat"


def test_github_oauth_rejects_invalid_state(monkeypatch) -> None:
    monkeypatch.setattr(main.settings, "github_client_id", "client-id")
    monkeypatch.setattr(
        main.settings,
        "github_client_secret",
        SecretStr("client-secret"),
    )

    with TestClient(main.app) as client:
        response = client.get(
            "/auth/github/callback",
            params={"code": "oauth-code", "state": "forged-state"},
        )

    assert response.status_code == 400


def test_github_oauth_reports_unconfigured_provider(monkeypatch) -> None:
    monkeypatch.setattr(main.settings, "github_client_id", None)

    with TestClient(main.app) as client:
        response = client.get("/auth/github")

    assert response.status_code == 503
