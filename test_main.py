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
