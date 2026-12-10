from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file='../.env', extra='ignore')
    database_url: str
    jwt_secret: str
    admin_email: str = ''
    admin_password: str = ''
    cookie_secure: bool = True
    allowed_origin: str = 'http://127.0.0.1:5173'
    virustotal_api_key: str = ''
    abuseipdb_api_key: str = ''
    otx_api_key: str = ''

    def model_post_init(self, context):
        if len(self.jwt_secret) < 32:
            raise ValueError('JWT_SECRET must contain at least 32 characters')


settings = Settings()
