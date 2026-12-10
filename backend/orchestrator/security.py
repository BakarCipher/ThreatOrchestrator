import hashlib
import secrets
import time
from datetime import timedelta
from cryptography.fernet import Fernet
from fastapi import Depends, HTTPException, Request
from pwdlib import PasswordHash
from sqlalchemy import select, case
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from .config import settings
from .db import *

hasher = PasswordHash.recommended()
dummy = hasher.hash(secrets.token_urlsafe(20))
ROLES = ('SUPER_ADMIN', 'SOC_MANAGER', 'SOC_ANALYST', 'VIEWER')
fernet = Fernet(settings.encryption_key.encode())
def encrypt(secret): return fernet.encrypt(secret.encode()).decode()
def decrypt(secret): return fernet.decrypt(secret.encode()).decode() if secret else ''
def digest(value): return hashlib.sha256(value.encode()).hexdigest()
def utc(value): return value.replace(tzinfo=__import__('datetime').timezone.utc) if value.tzinfo is None else value
def public(user): return {k:getattr(user,k) for k in ('id','email','name','role','active','must_change','notifications_enabled')}
def audit(db, user, action, entity, detail=''):
    db.add(Audit(actor_id=user.id if user else None, action=action, entity=str(entity), detail=detail))
def notify(db, user_id, title, content='', link='/app'):
    user=db.get(User,user_id)
    if user and user.notifications_enabled: db.add(Notification(user_id=user_id,title=title,content=content,link=link))
def managers(db): return db.scalars(select(User).where(User.active.is_(True),User.role.in_(('SUPER_ADMIN','SOC_MANAGER')))).all()
def limit(db,key,maximum=30,seconds=60):
    window=int(time.time())//seconds
    insert=sqlite_insert if db.bind.dialect.name=='sqlite' else pg_insert
    q=insert(RateBucket).values(key=key,count=1,window=window)
    q=q.on_conflict_do_update(index_elements=['key'],set_={'count':case((RateBucket.window==window,RateBucket.count+1),else_=1),'window':window}).returning(RateBucket.count)
    count=db.execute(q).scalar_one(); db.commit()
    if count>maximum: raise HTTPException(429,'Rate limit exceeded',headers={'Retry-After':str(seconds)})
def issue(db,user,response,remember=False):
    token=secrets.token_urlsafe(48); csrf=secrets.token_urlsafe(32)
    lifetime=timedelta(days=7) if remember else timedelta(hours=8)
    db.add(LoginSession(id=digest(token),user_id=user.id,csrf=csrf,expires_at=now()+lifetime))
    response.set_cookie('soar_session',token,httponly=True,secure=settings.cookie_secure,samesite='strict',path='/api',max_age=int(lifetime.total_seconds()) if remember else None)
    return csrf
def session_user(request:Request,db=Depends(get_db)):
    session=db.get(LoginSession,digest(request.cookies.get('soar_session','')))
    if not session or utc(session.expires_at)<=now(): raise HTTPException(401,'Sign in to continue')
    user=db.get(User,session.user_id)
    if not user or not user.active: raise HTTPException(401,'Account unavailable')
    if request.method not in ('GET','HEAD','OPTIONS'):
        if request.headers.get('origin')!=settings.allowed_origin: raise HTTPException(403,'Untrusted origin')
        if not secrets.compare_digest(request.headers.get('x-csrf-token',''),session.csrf): raise HTTPException(403,'Invalid CSRF token')
    request.state.session=session
    return user
def current_user(user=Depends(session_user)):
    if user.must_change: raise HTTPException(403,'Change your initial password to continue')
    return user
def writer(user=Depends(current_user)):
    if user.role=='VIEWER': raise HTTPException(403,'Read-only account')
    return user
def manager(user=Depends(current_user)):
    if user.role not in ('SUPER_ADMIN','SOC_MANAGER'): raise HTTPException(403,'Manager access required')
    return user
def admin(user=Depends(current_user)):
    if user.role!='SUPER_ADMIN': raise HTTPException(403,'Super administrator access required')
    return user
def revoke(db,user_id):
    for session in db.scalars(select(LoginSession).where(LoginSession.user_id==user_id)): db.delete(session)
def get(db,model,ident):
    row=db.get(model,ident)
    if not row: raise HTTPException(404,'Record not found')
    return row
def incident_access(db,ident,user):
    row=get(db,Incident,ident)
    if user.role=='SOC_ANALYST' and row.assignee_id!=user.id: raise HTTPException(403,'Incident assigned to another analyst')
    return row
def incident_scope(user): return Incident.assignee_id==user.id if user.role=='SOC_ANALYST' else True
