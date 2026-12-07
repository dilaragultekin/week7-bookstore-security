from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import main
from main import app

client = TestClient(app)
STATIC = Path(__file__).parent / "static"


def test_search_books():
    r = client.get("/books", params={"q": "Python"})
    assert r.status_code == 200
    assert any("Python" in b["title"] for b in r.json())


def test_get_book():
    r = client.get("/books/1")
    assert r.status_code == 200
    assert "title" in r.json()


def test_add_and_list_reviews():
    client.post("/reviews", json={"book_id": 1, "text": "Great read"})
    r = client.get("/reviews/1")
    assert r.status_code == 200
    assert "Great read" in r.json()


# --- Fix 1 (SAST): SQL injection in GET /books -------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        "' OR '1'='1",
        "zzz' UNION SELECT 1, name, sql FROM sqlite_master --",
        "'; DROP TABLE books; --",
    ],
)
def test_search_books_sql_injection_returns_nothing(payload):
    r = client.get("/books", params={"q": payload})
    assert r.status_code == 200
    assert r.json() == []
    # the table is still there and intact
    assert len(client.get("/books").json()) == 3


def test_search_books_partial_match_still_works():
    titles = [b["title"] for b in client.get("/books", params={"q": "Code"}).json()]
    assert titles == ["Clean Code"]


# --- Fix 2 (Secrets): no credentials in source --------------------------------------------


def test_no_hardcoded_secrets_in_source():
    source = Path(main.__file__).read_text(encoding="utf-8")
    assert "sk-live-" not in source
    assert "supersecret-admin-token" not in source


def test_secrets_are_read_from_environment(monkeypatch):
    import importlib

    monkeypatch.setenv("BOOKSTORE_API_KEY", "from-env-key")
    monkeypatch.setenv("BOOKSTORE_ADMIN_TOKEN", "from-env-token")
    reloaded = importlib.reload(main)
    try:
        assert reloaded.API_KEY == "from-env-key"
        assert reloaded.SECRET_TOKEN == "from-env-token"
    finally:
        monkeypatch.delenv("BOOKSTORE_API_KEY")
        monkeypatch.delenv("BOOKSTORE_ADMIN_TOKEN")
        importlib.reload(main)


# --- Fix 3 (SCA): outdated dependency ------------------------------------------------------


def test_requests_is_not_the_vulnerable_version():
    import requests

    major, minor, *_ = (int(p) for p in requests.__version__.split("."))
    assert (major, minor) >= (2, 33)


# --- Fix 4 (SAST): CORS ----------------------------------------------------------------------


def test_cors_rejects_unknown_origin():
    r = client.get("/books", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in r.headers


def test_cors_allows_own_frontend():
    r = client.get("/books", headers={"Origin": "http://localhost:8000"})
    assert r.headers["access-control-allow-origin"] == "http://localhost:8000"


# --- Fix 5 (XSS): review text is rendered as text ---------------------------------------


def test_frontend_never_uses_innerhtml():
    assert "innerHTML" not in (STATIC / "app.js").read_text(encoding="utf-8")
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert "innerHTML" not in html
    assert "<script>" not in html  # no inline script, so CSP can forbid inline code
    assert "Content-Security-Policy" in html


def test_xss_payload_is_returned_as_plain_data():
    payload = "<img src=x onerror=alert(document.cookie)>"
    client.post("/reviews", json={"book_id": 2, "text": payload})
    assert client.get("/reviews/2").json() == [payload]  # stored as data; app.js uses textContent
