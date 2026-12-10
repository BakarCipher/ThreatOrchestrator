from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ROOT / '.env', extra='ignore')
    database_url: str
    jwt_secret: str
    environment: str = 'production'
    seed_demo_admin: bool = False
    demo_admin_email: str = ''
    demo_admin_password: str = ''
    cookie_secure: bool = True
    allowed_origin: str = 'http://127.0.0.1:5173'
    redis_url: str = 'redis://127.0.0.1:6379/0'
    encryption_key: str
    local_inline_worker: bool = False
    registration_enabled: bool = True
    evidence_dir: str = str(ROOT / 'backend/data/evidence')
    retention_days: int = 365
    smtp_host: str = ''
    smtp_port: int = 587
    smtp_user: str = ''
    smtp_password: str = ''
    smtp_from: str = ''
    def model_post_init(self, context):
        if len(self.jwt_secret) < 32:
            raise ValueError('JWT_SECRET must be at least 32 characters')
        from cryptography.fernet import Fernet
        Fernet(self.encryption_key.encode())
        if self.environment != 'development' and (self.seed_demo_admin or self.local_inline_worker or not self.cookie_secure):
            raise ValueError('Demo seeding, inline workers and insecure cookies require development mode')

settings = Settings()
