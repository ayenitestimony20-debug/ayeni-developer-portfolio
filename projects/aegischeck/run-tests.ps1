$ErrorActionPreference = "Stop"
.\.venv\Scripts\Activate.ps1
python -m pytest
python -m compileall -q aegischeck tests
node --check aegischeck/static/app.js
