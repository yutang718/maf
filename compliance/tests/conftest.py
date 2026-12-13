import os
import sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

os.environ.setdefault("GOVERN_MASTER_KEY", Fernet.generate_key().decode())


@pytest.fixture
def db_url(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'govern.db'}"
    monkeypatch.setenv("GOVERN_DATABASE_URL", url)
    monkeypatch.setenv("GOVERN_EVIDENCE_DIR", str(tmp_path / "evidence"))
    from govern.config import get_settings
    from govern.db import reset_engine
    get_settings.cache_clear()
    reset_engine()
    yield url
    reset_engine()
    get_settings.cache_clear()


@pytest.fixture
def db(db_url):
    from govern.main import init_database
    from govern.db import new_session
    init_database()
    session = new_session()
    yield session
    session.close()


@pytest.fixture
def client(db_url):
    from fastapi.testclient import TestClient
    from govern.main import app
    with TestClient(app) as c:
        yield c


@pytest.fixture
def admin(client):
    return client
