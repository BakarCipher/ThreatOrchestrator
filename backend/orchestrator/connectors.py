import hashlib
import hmac
import ipaddress
import json
import smtplib
import socket
import ssl
from email.message import EmailMessage
from urllib.parse import urlsplit
import httpx
from fastapi import HTTPException
from sqlalchemy import select
from .db import Integration, IntegrationLog
from .security import decrypt
from .config import settings

def tls_context():
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    return context

def send_mail(to,subject,body):
    if not settings.smtp_host or not settings.smtp_from: raise ValueError('SMTP is not configured')
    message=EmailMessage(); message['From']=settings.smtp_from; message['To']=to; message['Subject']=subject; message.set_content(body)
    with smtplib.SMTP(settings.smtp_host,settings.smtp_port,timeout=10) as smtp:
        smtp.starttls(context=tls_context())
        if settings.smtp_user: smtp.login(settings.smtp_user,settings.smtp_password)
        smtp.send_message(message)

def validate_webhook(url):
    p=urlsplit(url)
    if p.scheme!='https' or not p.hostname or p.username or p.password or p.port not in (None,443): raise ValueError('Webhook requires HTTPS on port 443 without credentials')
    # Only literal globally routable destinations: avoids DNS-rebinding and private networks.
    try: address=ipaddress.ip_address(p.hostname)
    except ValueError: raise ValueError('Webhook host must be an explicitly configured public IP address')
    if not address.is_global: raise ValueError('Private or reserved webhook destinations are forbidden')
    return url

async def test_connector(db,row):
    try:
        if row.provider=='SMTP':
            if not settings.smtp_host: raise ValueError('Set SMTP environment configuration')
            with smtplib.SMTP(settings.smtp_host,settings.smtp_port,timeout=10) as smtp: smtp.starttls(context=tls_context())
            status,message='Connected','SMTP TLS handshake succeeded; no message sent'
        elif row.provider=='Alert Ingestion':
            if not row.secret_cipher: raise ValueError('Set an ingestion bearer token')
            status,message='Configured','Bearer token is configured; POST /api/ingest/alerts to verify delivery'
        elif row.provider=='Webhook':
            validate_webhook(row.config.get('url',''))
            status,message='Configured','Destination policy validated; no outbound event sent'
        else:
            from .providers import lookup
            if not row.secret_cipher: raise ValueError('API key not configured')
            _,status,data=await lookup(row.provider,'8.8.8.8','IPv4',True,decrypt(row.secret_cipher))
            message=data.get('message','Provider response received')
        row.health=status; row.last_error='' if status in ('Connected','Configured','available') else message
    except (ValueError,OSError,smtplib.SMTPException):
        status,message='Unavailable','Connection or configuration check failed; verify server configuration'
        row.health=status; row.last_error=message
    db.add(IntegrationLog(integration_id=row.id,status=status,message=message)); db.commit()
    return {'status':status,'message':message}

async def webhook(row,payload):
    url=validate_webhook(row.config.get('url',''))
    body=json.dumps(payload,separators=(',',':')).encode()
    signature=hmac.new(decrypt(row.secret_cipher).encode(),body,hashlib.sha256).hexdigest()
    async with httpx.AsyncClient(timeout=10,follow_redirects=False,trust_env=False,verify=tls_context()) as client:
        response=await client.post(url,content=body,headers={'Content-Type':'application/json','X-BakarCipher-Signature':'sha256='+signature})
        response.raise_for_status()
    return {'http_status':response.status_code}
