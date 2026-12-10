from sqlalchemy import select
from .config import settings
from .db import Session, Role, User, Integration, Source
from .security import ROLES, hasher

PROVIDERS=('VirusTotal','AbuseIPDB','AlienVault OTX','SMTP','Webhook','Alert Ingestion')
def seed():
    with Session() as db:
        for name in ROLES:
            if not db.get(Role,name): db.add(Role(name=name))
        for name in ('Manual','Import','Alert'):
            if not db.get(Source,name): db.add(Source(name=name))
        db.flush()
        if settings.environment=='development' and settings.seed_demo_admin:
            email=settings.demo_admin_email.strip().lower()
            password=settings.demo_admin_password
            if not email or not 12 <= len(password) <= 128:
                raise SystemExit('Set DEMO_ADMIN_EMAIL and DEMO_ADMIN_PASSWORD (12–128 characters), or disable SEED_DEMO_ADMIN')
            if not db.scalar(select(User).where(User.email==email)):
                db.add(User(email=email,name='BakarCipher Administrator',role='SUPER_ADMIN',password_hash=hasher.hash(password),must_change=True))
        for provider in PROVIDERS:
            if not db.scalar(select(Integration).where(Integration.provider==provider)): db.add(Integration(provider=provider))
        db.commit()
    print('Roles and integration settings ensured. Local administrator seeding follows development flags.')
if __name__=='__main__': seed()
