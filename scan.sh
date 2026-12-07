#!/usr/bin/env bash
# Reproduce the scans (Linux/macOS/WSL; Semgrep has no stable native Windows build).
#   pip install semgrep pip-audit
set -u
semgrep scan --config auto --config p/secrets --config p/xss --config semgrep-rules --exclude semgrep-rules --metrics=on
pip-audit -r requirements.txt
