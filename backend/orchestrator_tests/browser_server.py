"""Disposable browser-test backend. Never reads the normal application database."""
import os
import uuid
from pathlib import Path
from cryptography.fernet import Fernet
path=Path(__file__).resolve().parents[1]/'data'/('browser-test-'+uuid.uuid4().hex+'.db')
path.parent.mkdir(exist_ok=True)
os.environ.update(DATABASE_URL='sqlite:///'+path.as_posix(),JWT_SECRET='browser-test-secret-only-at-least-32-characters',ENCRYPTION_KEY=Fernet.generate_key().decode(),ENVIRONMENT='development',SEED_DEMO_ADMIN='true',DEMO_ADMIN_EMAIL='admin@example.com',DEMO_ADMIN_PASSWORD='test-only-admin-password-123',COOKIE_SECURE='false',LOCAL_INLINE_WORKER='true',ALLOWED_ORIGIN='http://127.0.0.1:5174')
from orchestrator.migrate import upgrade
from orchestrator.seed import seed
from orchestrator.db import engine
import uvicorn
try:
    upgrade();seed();uvicorn.run('orchestrator.main:app',host='127.0.0.1',port=8020,log_level='warning')
finally:
    engine.dispose();path.unlink(missing_ok=True)
