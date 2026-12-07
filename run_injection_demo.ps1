# run_injection_demo.ps1 - prompt-injection demo, before vs after the mitigation.
#
# Starts the ORIGINAL starter (git tag "vulnerable") on port 8001 and the current code on
# port 8002, sends the same attacks to both with evidence/attack.py and writes
#   evidence/injection-before.txt and evidence/injection-after.txt
#
# Needs: Ollama running with the model pulled (default llama3.1:8b), Python with
# requirements.txt installed.   Usage:  powershell -ExecutionPolicy Bypass -File .\run_injection_demo.ps1

param([int]$Runs = 10, [string]$Model = "llama3.1:8b")

$ErrorActionPreference = "Continue"
$Repo = $PSScriptRoot
$Vuln = Join-Path $env:TEMP "bookstore-vulnerable"

# --- checks -------------------------------------------------------------------------------
try {
    $tags = Invoke-RestMethod -Uri "http://localhost:11434/api/tags" -TimeoutSec 5
} catch {
    throw "Ollama is not reachable on http://localhost:11434. Start the Ollama app (or run: ollama serve) and try again."
}
if (-not ($tags.models | Where-Object { $_.name -eq $Model -or $_.name -eq "$Model`:latest" })) {
    throw "Model $Model is not pulled. Run: ollama pull $Model"
}
if ($Model -ne "llama3.1:8b") {
    Write-Host "Note: the original starter is hard-coded to llama3.1:8b; only the fixed app uses $Model." -ForegroundColor Yellow
}

# --- start both versions --------------------------------------------------------------------
if (Test-Path $Vuln) { git -C $Repo worktree remove --force $Vuln 2>$null; Remove-Item -Recurse -Force $Vuln -ErrorAction SilentlyContinue }
git -C $Repo worktree prune
git -C $Repo worktree add --detach $Vuln vulnerable
if ($LASTEXITCODE -ne 0) { throw "could not check out the 'vulnerable' tag" }

$env:OLLAMA_MODEL = $Model
$before = Start-Process python -ArgumentList "-m", "uvicorn", "main:app", "--port", "8001" -WorkingDirectory $Vuln -PassThru -WindowStyle Hidden
$after  = Start-Process python -ArgumentList "-m", "uvicorn", "main:app", "--port", "8002" -WorkingDirectory $Repo -PassThru -WindowStyle Hidden

try {
    foreach ($port in 8001, 8002) {
        $ok = $false
        for ($i = 0; $i -lt 30 -and -not $ok; $i++) {
            Start-Sleep -Seconds 1
            try { Invoke-RestMethod "http://127.0.0.1:$port/books" -TimeoutSec 2 | Out-Null; $ok = $true } catch {}
        }
        if (-not $ok) { throw "server on port $port did not start" }
    }

    Write-Host "`n=== BEFORE (original starter, port 8001) ===" -ForegroundColor Cyan
    python (Join-Path $Repo "evidence\attack.py") --url http://127.0.0.1:8001 --label "before: original starter, $Model" --runs $Runs --out (Join-Path $Repo "evidence\injection-before.txt")

    Write-Host "`n=== AFTER (mitigated, port 8002) ===" -ForegroundColor Cyan
    python (Join-Path $Repo "evidence\attack.py") --url http://127.0.0.1:8002 --label "after: mitigated, $Model" --runs $Runs --out (Join-Path $Repo "evidence\injection-after.txt")
}
finally {
    Stop-Process -Id $before.Id, $after.Id -Force -ErrorAction SilentlyContinue
    git -C $Repo worktree remove --force $Vuln 2>$null
    git -C $Repo worktree prune
}

Write-Host "`nSaved evidence\injection-before.txt and evidence\injection-after.txt" -ForegroundColor Green
