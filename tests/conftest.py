"""Isolate persistent application storage for each test."""

import pytest

from app import database


@pytest.fixture(autouse=True)
def isolated_incident_database(tmp_path, monkeypatch):
    database_path = tmp_path / "incidents.db"
    monkeypatch.setattr(database, "DB_PATH", database_path)
    database.initialize_database()
