$ErrorActionPreference = "Stop"
if (-not (Test-Path ".\.venv")) { py -3.12 -m venv .venv }
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
$env:APP_ENV = "lab"
$env:LAB_MODE = "true"
if (-not $env:JWT_SECRET) { $env:JWT_SECRET = "replace-this-local-demo-secret-before-sharing-2026" }
python -m uvicorn aegischeck.main:app --reload --host 127.0.0.1 --port 8000
