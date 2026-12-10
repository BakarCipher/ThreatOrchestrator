import os
import uuid
from pathlib import Path
import pytest
from cryptography.fernet import Fernet

path=Path(__file__).resolve().parents[1]/('soar-test-'+uuid.uuid4().hex+'.db')
os.environ['DATABASE_URL']=os.environ.get('SOAR_TEST_DATABASE_URL','sqlite:///'+path.as_posix())
os.environ['JWT_SECRET']='test-only-signing-secret-at-least-32-characters'
os.environ['ENCRYPTION_KEY']=Fernet.generate_key().decode()
os.environ['ENVIRONMENT']='development'
os.environ['SEED_DEMO_ADMIN']='true'
os.environ['DEMO_ADMIN_EMAIL']='admin@example.com'
os.environ['DEMO_ADMIN_PASSWORD']='test-only-admin-password-123'
os.environ['COOKIE_SECURE']='false'
os.environ['LOCAL_INLINE_WORKER']='true'
os.environ['ALLOWED_ORIGIN']='http://127.0.0.1:5173'
os.environ['EVIDENCE_DIR']=str(path.parent/(path.stem+'-evidence'))
from orchestrator.db import Base,engine,Session,User
from orchestrator.seed import seed
from orchestrator.main import app
from fastapi.testclient import TestClient

@pytest.fixture(autouse=True)
def database():
    Base.metadata.drop_all(engine);Base.metadata.create_all(engine);seed()

@pytest.fixture
def client():
    with TestClient(app,headers={'Origin':'http://127.0.0.1:5173'}) as c: yield c

def login(client,change=True):
    r=client.post('/api/auth/login',json={'email':'admin@example.com','password':'test-only-admin-password-123'})
    assert r.status_code==200,r.text
    client.headers['X-CSRF-Token']=r.json()['csrf']
    if change:
        r=client.post('/api/auth/password',json={'current_password':'test-only-admin-password-123','new_password':'test-secure-password-123'})
        assert r.status_code==200,r.text
        client.headers['X-CSRF-Token']=r.json()['csrf']
    return client

def pytest_sessionfinish(session,exitstatus):
    engine.dispose();path.unlink(missing_ok=True)
    directory=Path(os.environ['EVIDENCE_DIR'])
    if directory.exists():
        for p in directory.iterdir(): p.unlink()
        directory.rmdir()
