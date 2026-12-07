# Week 7 — Vulnerable Bookstore: scanned, fixed, injection-tested

The starter for "Security in the Age of AI" (a deliberately vulnerable FastAPI bookstore).
The git tag `vulnerable` is the original starter; `main` has the fixes. See **writeup.md**.

## Setup
```bash
pip install -r requirements.txt
pytest                      # 18 tests
uvicorn main:app --reload   # http://localhost:8000  (docs at /docs)
```
Configuration comes from environment variables (see `.env.example`); nothing secret is in the code.

## Scans
```bash
bash scan.sh   # Semgrep (auto + p/secrets + p/xss + local rules in semgrep-rules/) and pip-audit
```
Results: `evidence/semgrep-{before,after}.txt`, `evidence/pip-audit-{before,after}.txt`.

## Prompt-injection demo (needs Ollama with llama3.1:8b)
```powershell
powershell -ExecutionPolicy Bypass -File .\run_injection_demo.ps1
```
Runs the same attacks against the `vulnerable` tag (port 8001) and `main` (port 8002) and writes
`evidence/injection-{before,after}.txt`.

## Endpoints
- `GET /books?q=...`, `GET /books/{id}`
- `POST /reviews` `{ "book_id": 1, "text": ... }`, `GET /reviews/{id}`
- `POST /summarize-review` `{ "text": ... }`

## Files
- `main.py` — the app; `static/index.html` + `static/app.js` — frontend
- `test_main.py`, `conftest.py` — 18 tests (temporary DB per test; the LLM is faked in tests)
- `semgrep-rules/` — two local Semgrep rules for issues the registry rules miss
- `evidence/` — scan outputs, exploit runs, `attack.py`
