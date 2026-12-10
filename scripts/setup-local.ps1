param([switch]$Postgres)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $projectRoot
if (-not (Test-Path -LiteralPath '.venv/Scripts/python.exe')) { python -m venv .venv }
python -m pip --python .venv/Scripts/python.exe install -r backend/requirements.lock.txt
if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed' }
if (-not (Test-Path -LiteralPath '.env')) {
    $env:SOAR_SETUP_POSTGRES = if ($Postgres) { 'true' } else { 'false' }
    @'
from pathlib import Path
from cryptography.fernet import Fernet
import secrets,os
pg=os.environ.get('SOAR_SETUP_POSTGRES')=='true'
password=secrets.token_urlsafe(32)
url='postgresql+psycopg://threathunt:'+password+'@127.0.0.1:5432/threathunt' if pg else 'sqlite:///./data/orchestrator.db'
Path('.env').write_text('ENVIRONMENT=development\nSEED_DEMO_ADMIN=false\nCOOKIE_SECURE=false\nDATABASE_URL='+url+'\nPOSTGRES_PASSWORD='+password+'\nJWT_SECRET='+secrets.token_urlsafe(48)+'\nENCRYPTION_KEY='+Fernet.generate_key().decode()+'\nALLOWED_ORIGIN=http://127.0.0.1:5173\nREDIS_URL=redis://127.0.0.1:6379/0\nLOCAL_INLINE_WORKER='+('false' if pg else 'true')+'\n',encoding='utf-8')
'@ | .\.venv\Scripts\python -
}
if ($Postgres) {
    docker compose up -d db redis
    if ($LASTEXITCODE -ne 0) { throw 'PostgreSQL/Redis startup failed' }
    docker compose exec -T db sh -c 'until pg_isready -U threathunt; do sleep 1; done'
}
New-Item -ItemType Directory -Force backend/data | Out-Null
Push-Location backend
try {
    ..\.venv\Scripts\python -m orchestrator.migrate
    if ($LASTEXITCODE -ne 0) { throw 'Migration failed' }
    ..\.venv\Scripts\python -m orchestrator.seed
    if ($LASTEXITCODE -ne 0) { throw 'Seeding failed' }
} finally { Pop-Location }
Push-Location frontend
try { npm ci; if ($LASTEXITCODE -ne 0) { throw 'Frontend installation failed' } } finally { Pop-Location }
Write-Output 'Local development setup complete. See README.md for API, frontend and worker startup.'
