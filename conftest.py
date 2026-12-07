"""Every test gets its own temporary SQLite file, so tests never touch bookstore.db."""

import pytest

import main


@pytest.fixture(autouse=True)
def isolated_db(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "test_bookstore.db")
    main.init_db()
    yield
