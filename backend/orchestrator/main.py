import asyncio
import csv
import hashlib
import io
import json
import secrets
import time
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from fastapi import FastAPI, Depends, HTTPException, Request, Response, Query, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, FileResponse, JSONResponse
from sqlalchemy import select, func, or_, delete
from sqlalchemy.exc import IntegrityError
from .config import settings
from .db import *
from .schemas import *
from .security import *
from .intelligence import upsert, enrich, parse_import
from .workflows import validate, save_version, dispatch, KINDS

@asynccontextmanager
async def lifespan(app):
    if settings.environment!='development':
        with Session() as db:
            # Identify the retired built-in account without embedding its credentials.
            legacy_demo_email_digest='28986412be5cc07ca7534693f25e4fc009f6036f8f36ac1f9455cc9eff745f68'
            pending=db.scalars(select(User.email).where(User.must_change.is_(True)))
            if any(hashlib.sha256(email.lower().encode()).hexdigest()==legacy_demo_email_digest for email in pending):
                raise RuntimeError('Rotate the legacy development administrator password before production startup')
    yield

app=FastAPI(title='BakarCipher ThreatOrchestrator',version='2.0.0',lifespan=lifespan)
app.add_middleware(CORSMiddleware,allow_origins=[settings.allowed_origin],allow_credentials=True,allow_methods=['GET','POST','PATCH','DELETE'],allow_headers=['Content-Type','X-CSRF-Token','Authorization'])

@app.middleware('http')
async def security_headers(request,call_next):
    start=time.monotonic()
    try: length=int(request.headers.get('content-length','0'))
    except ValueError: return JSONResponse({'detail':'Invalid content length'},400)
    if length>6*1024*1024: return JSONResponse({'detail':'Request exceeds 6 MiB limit'},413)
    if request.method in ('POST','PATCH','DELETE'):
        body=await request.body()
        if len(body)>6*1024*1024: return JSONResponse({'detail':'Request exceeds 6 MiB limit'},413)
    response=await call_next(request)
    for key,value in {'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','Cache-Control':'no-store'}.items(): response.headers[key]=value
    __import__('logging').getLogger('soar').info(json.dumps({'method':request.method,'status':response.status_code,'duration_ms':round((time.monotonic()-start)*1000)}))
    return response

@app.exception_handler(IntegrityError)
async def conflict(request,error): return JSONResponse({'detail':'Record conflicts with existing data'},409)

def dump(row): return {c.name:getattr(row,c.name) for c in row.__table__.columns}
def page(db,q,offset=0,size=20):
    return {'items':[dump(x) for x in db.scalars(q.offset(offset).limit(size))],'total':db.scalar(select(func.count()).select_from(q.order_by(None).subquery()))}
def active_assignee(db,ident):
    user=get(db,User,ident)
    if not user.active or user.role=='VIEWER': raise HTTPException(422,'Select an active analyst or manager')
    return user
def alert_access(db,ident,user):
    row=get(db,Alert,ident)
    if user.role=='SOC_ANALYST' and row.assignee_id!=user.id: raise HTTPException(403,'Alert belongs to another analyst')
    return row
def integration_public(row): return {k:v for k,v in dump(row).items() if k!='secret_cipher'}|{'configured':bool(row.secret_cipher) if row.provider!='SMTP' else bool(settings.smtp_host)}

@app.get('/api/health')
def health(db=Depends(get_db)):
    db.execute(select(1));return {'status':'ok','database':'connected','worker_mode':'development-inline' if settings.local_inline_worker else 'celery'}

@app.post('/api/auth/login')
def login(data:Login,request:Request,response:Response,db=Depends(get_db)):
    if request.headers.get('origin')!=settings.allowed_origin: raise HTTPException(403,'Untrusted origin')
    limit(db,'login-ip:'+request.client.host,20,300);limit(db,'login:'+data.email.lower(),10,300)
    row=db.scalar(select(User).where(User.email==data.email.lower()))
    valid=hasher.verify(data.password,row.password_hash if row else dummy)
    if not row or not valid or not row.active:
        audit(db,None,'login.failed','authentication');db.commit();raise HTTPException(401,'Invalid credentials')
    csrf=issue(db,row,response,data.remember);audit(db,row,'login','authentication');db.commit();return {'user':public(row),'csrf':csrf}

@app.post('/api/auth/register',status_code=201)
def register(data:Register,request:Request,response:Response,db=Depends(get_db)):
    if not settings.registration_enabled: raise HTTPException(403,'Registration disabled')
    if request.headers.get('origin')!=settings.allowed_origin: raise HTTPException(403,'Untrusted origin')
    limit(db,'register:'+request.client.host,5,3600)
    row=User(email=data.email.lower(),name=data.name,password_hash=hasher.hash(data.password),role='VIEWER')
    db.add(row);db.flush();csrf=issue(db,row,response);audit(db,row,'registered','user:'+str(row.id));db.commit();return {'user':public(row),'csrf':csrf}

@app.get('/api/auth/me')
def me(request:Request,user=Depends(session_user)): return {'user':public(user),'csrf':request.state.session.csrf}

@app.post('/api/auth/logout')
def logout(request:Request,response:Response,user=Depends(session_user),db=Depends(get_db)):
    db.delete(db.merge(request.state.session));audit(db,user,'logout','authentication');db.commit();response.delete_cookie('soar_session',path='/api');return {'ok':True}

@app.post('/api/auth/password')
def password(data:Password,response:Response,user=Depends(session_user),db=Depends(get_db)):
    limit(db,'password:'+str(user.id),5,300)
    user=db.merge(user)
    if not hasher.verify(data.current_password,user.password_hash): raise HTTPException(400,'Current password is incorrect')
    if data.current_password==data.new_password: raise HTTPException(422,'Choose a different password')
    user.password_hash=hasher.hash(data.new_password);user.must_change=False;revoke(db,user.id);csrf=issue(db,user,response)
    audit(db,user,'password.changed','user:'+str(user.id));db.commit();return {'user':public(user),'csrf':csrf}

@app.post('/api/auth/forgot-password')
def forgot(data:Forgot,request:Request,db=Depends(get_db)):
    if request.headers.get('origin')!=settings.allowed_origin: raise HTTPException(403,'Untrusted origin')
    limit(db,'reset:'+request.client.host,5,3600)
    row=db.scalar(select(User).where(User.email==data.email.lower(),User.active.is_(True)))
    if row and settings.smtp_host:
        from .connectors import send_mail
        token=secrets.token_urlsafe(48)
        try: send_mail(row.email,'Reset your ThreatOrchestrator password',settings.allowed_origin+'/reset-password?token='+token)
        except Exception: pass
        else:
            db.add(ResetToken(digest=digest(token),user_id=row.id,expires_at=now()+timedelta(minutes=30)));audit(db,row,'password.reset_requested','authentication');db.commit()
    return {'message':'If the account exists and email delivery is configured, a reset link will be sent.'}

@app.post('/api/auth/reset-password')
def reset(data:Reset,request:Request,db=Depends(get_db)):
    if request.headers.get('origin')!=settings.allowed_origin: raise HTTPException(403,'Untrusted origin')
    limit(db,'reset-confirm:'+request.client.host,10,300)
    token=db.get(ResetToken,digest(data.token))
    if not token or utc(token.expires_at)<=now(): raise HTTPException(400,'Reset link is invalid or expired')
    user=get(db,User,token.user_id);user.password_hash=hasher.hash(data.password);user.must_change=False;revoke(db,user.id)
    db.execute(delete(ResetToken).where(ResetToken.user_id==user.id));audit(db,user,'password.reset','authentication');db.commit();return {'ok':True}

@app.patch('/api/profile')
def profile(data:Profile,user=Depends(current_user),db=Depends(get_db)):
    row=db.merge(user)
    for k,v in data.model_dump().items(): setattr(row,k,v)
    audit(db,user,'profile.updated','user:'+str(user.id));db.commit();return public(row)

@app.get('/api/team')
def team(user=Depends(current_user),db=Depends(get_db)):
    return [public(x) for x in db.scalars(select(User).where(User.active.is_(True)))]

@app.get('/api/users')
def users(q:str='',role:str='',offset:int=Query(0,ge=0),size:int=Query(20,ge=1,le=100),user=Depends(manager),db=Depends(get_db)):
    query=select(User).where(or_(User.email.icontains(q,autoescape=True),User.name.icontains(q,autoescape=True)))
    if role: query=query.where(User.role==role)
    if user.role!='SUPER_ADMIN': query=query.where(User.role!='SUPER_ADMIN')
    rows=db.scalars(query.order_by(User.id).offset(offset).limit(size)).all()
    return {'items':[public(x) for x in rows],'total':db.scalar(select(func.count()).select_from(query.subquery()))}

@app.post('/api/users',status_code=201)
def create_user(data:UserCreate,user=Depends(manager),db=Depends(get_db)):
    if user.role!='SUPER_ADMIN' and data.role in ('SUPER_ADMIN','SOC_MANAGER'): raise HTTPException(403,'Super administrator role assignment required')
    row=User(email=data.email.lower(),name=data.name,password_hash=hasher.hash(data.password),role=data.role,must_change=True)
    db.add(row);db.flush();audit(db,user,'user.created','user:'+str(row.id));db.commit();return public(row)

@app.patch('/api/users/{ident}')
def update_user(ident:int,data:UserUpdate,user=Depends(manager),db=Depends(get_db)):
    row=get(db,User,ident)
    if row.id==user.id: raise HTTPException(400,'Use profile settings for your own account')
    if user.role!='SUPER_ADMIN' and (row.role in ('SUPER_ADMIN','SOC_MANAGER') or data.role in ('SUPER_ADMIN','SOC_MANAGER')): raise HTTPException(403,'Super administrator required')
    for k,v in data.model_dump().items(): setattr(row,k,v)
    revoke(db,row.id);audit(db,user,'user.updated','user:'+str(ident));db.commit();return public(row)

@app.post('/api/users/{ident}/revoke')
def revoke_user(ident:int,user=Depends(manager),db=Depends(get_db)):
    row=get(db,User,ident)
    if user.role!='SUPER_ADMIN' and row.role in ('SUPER_ADMIN','SOC_MANAGER'): raise HTTPException(403,'Super administrator required')
    revoke(db,ident);audit(db,user,'sessions.revoked','user:'+str(ident));db.commit();return {'ok':True}

@app.get('/api/incidents')
def incidents(q:str=Query('',max_length=300),status:str='',severity:str='',offset:int=Query(0,ge=0),size:int=Query(20,ge=1,le=100),user=Depends(current_user),db=Depends(get_db)):
    query=select(Incident).where(incident_scope(user),Incident.title.icontains(q,autoescape=True))
    if status: query=query.where(Incident.status==status)
    if severity: query=query.where(Incident.severity==severity)
    return page(db,query.order_by(Incident.updated_at.desc()),offset,size)

def new_incident(db,data,user):
    target=data.assignee_id or user.id
    if user.role=='SOC_ANALYST' and target!=user.id: raise HTTPException(403,'Managers assign other analysts')
    active_assignee(db,target)
    row=Incident(**data.model_dump(exclude={'assignee_id'}),assignee_id=target);db.add(row);db.flush()
    db.add(Investigation(incident_id=row.id));db.add(IncidentEvent(incident_id=row.id,actor_id=user.id,content='Incident created'))
    notify(db,target,'Incident assigned',row.title,'/app/incidents/'+str(row.id));audit(db,user,'incident.created','incident:'+str(row.id));return row

@app.post('/api/incidents',status_code=201)
def create_incident(data:IncidentCreate,user=Depends(writer),db=Depends(get_db)):
    row=new_incident(db,data,user);db.commit();return dump(row)

@app.get('/api/incidents/{ident}')
def incident_detail(ident:int,user=Depends(current_user),db=Depends(get_db)):
    row=incident_access(db,ident,user)
    result=dump(row)
    result['events']=[dump(x) for x in db.scalars(select(IncidentEvent).where(IncidentEvent.incident_id==ident).order_by(IncidentEvent.created_at.desc()))]
    result['notes']=[dump(x) for x in db.scalars(select(Note).where(Note.incident_id==ident).order_by(Note.created_at.desc()))]
    result['evidence']=[{k:v for k,v in dump(x).items() if k!='storage_key'} for x in db.scalars(select(Evidence).where(Evidence.incident_id==ident))]
    result['alerts']=[dump(x) for x in db.scalars(select(Alert).where(Alert.incident_id==ident))]
    result['indicators']=[dump(x) for x in db.scalars(select(Indicator).join(IncidentIndicator,IncidentIndicator.indicator_id==Indicator.id).where(IncidentIndicator.incident_id==ident))]
    return result

@app.patch('/api/incidents/{ident}')
def update_incident(ident:int,data:IncidentUpdate,user=Depends(writer),db=Depends(get_db)):
    row=incident_access(db,ident,user);changes=data.model_dump(exclude_unset=True,exclude_none=True)
    if changes.get('assignee_id') and changes['assignee_id']!=row.assignee_id:
        if user.role=='SOC_ANALYST': raise HTTPException(403,'Managers reassign incidents')
        active_assignee(db,changes['assignee_id']);notify(db,changes['assignee_id'],'Incident reassigned',row.title,'/app/incidents/'+str(ident))
    status=changes.get('status',row.status)
    if status=='Contained' and row.status!='Contained' and len(changes.get('containment_confirmation',''))<10: raise HTTPException(422,'Containment requires an authorized confirmation of at least 10 characters')
    if status in ('Resolved','Closed') and not (changes.get('resolution') or row.resolution): raise HTTPException(422,'Record a resolution before resolving or closing')
    old=row.status
    for k,v in changes.items(): setattr(row,k,v)
    if status!='New' and not row.acknowledged_at: row.acknowledged_at=now()
    if status in ('Resolved','Closed'): row.resolved_at=row.resolved_at or now()
    elif old in ('Resolved','Closed'): row.resolved_at=None
    db.add(IncidentEvent(incident_id=ident,actor_id=user.id,content=f'{old} → {status}; updated '+', '.join(changes)))
    audit(db,user,'incident.updated','incident:'+str(ident),', '.join(changes));db.commit();return dump(row)

@app.post('/api/incidents/{ident}/notes')
def incident_note(ident:int,data:Content,user=Depends(writer),db=Depends(get_db)):
    incident_access(db,ident,user);row=Note(incident_id=ident,author_id=user.id,content=data.content);db.add(row);audit(db,user,'note.added','incident:'+str(ident));db.commit();return dump(row)

@app.post('/api/incidents/{ident}/evidence')
def evidence(ident:int,data:Content,user=Depends(writer),db=Depends(get_db)):
    incident_access(db,ident,user);row=Evidence(incident_id=ident,author_id=user.id,content=data.content);db.add(row);audit(db,user,'evidence.added','incident:'+str(ident));db.commit();return dump(row)

@app.post('/api/incidents/{ident}/attachments')
async def attachment(ident:int,file:UploadFile=File(...),user=Depends(writer),db=Depends(get_db)):
    incident_access(db,ident,user);content=await file.read(5*1024*1024+1)
    if not content or len(content)>5*1024*1024: raise HTTPException(413,'Upload must be between 1 byte and 5 MiB')
    filename=Path((file.filename or 'attachment').replace('\\','/')).name[:255]
    allowed={'.txt','.csv','.json','.log','.pdf','.png','.jpg','.jpeg'}
    if Path(filename).suffix.lower() not in allowed: raise HTTPException(422,'Allowed evidence: text, CSV, JSON, logs, PDF, PNG and JPEG')
    directory=Path(settings.evidence_dir);directory.mkdir(parents=True,exist_ok=True);key=secrets.token_hex(24)
    (directory/key).write_bytes(content)
    row=Evidence(incident_id=ident,author_id=user.id,content='Attachment: '+filename,filename=filename,storage_key=key,sha256=hashlib.sha256(content).hexdigest(),size=len(content));db.add(row);audit(db,user,'evidence.uploaded','incident:'+str(ident));db.commit()
    return {k:v for k,v in dump(row).items() if k!='storage_key'}

@app.get('/api/evidence/{ident}/download')
def download(ident:int,user=Depends(current_user),db=Depends(get_db)):
    row=get(db,Evidence,ident);incident_access(db,row.incident_id,user)
    if not row.storage_key: raise HTTPException(404,'No attachment')
    p=Path(settings.evidence_dir)/row.storage_key
    if not p.exists() or hashlib.sha256(p.read_bytes()).hexdigest()!=row.sha256: raise HTTPException(409,'Evidence integrity verification failed')
    audit(db,user,'evidence.accessed','evidence:'+str(ident));db.commit();return FileResponse(p,filename=row.filename,media_type='application/octet-stream')

@app.post('/api/incidents/{ident}/indicators')
def link_indicator(ident:int,data:Link,user=Depends(writer),db=Depends(get_db)):
    incident_access(db,ident,user);get(db,Indicator,data.indicator_id);db.merge(IncidentIndicator(incident_id=ident,indicator_id=data.indicator_id));audit(db,user,'indicator.linked','incident:'+str(ident));db.commit();return {'ok':True}

@app.get('/api/indicators')
def indicators(q:str=Query('',max_length=300),kind:str='',severity:str='',expired:bool=False,offset:int=Query(0,ge=0),size:int=Query(20,ge=1,le=100),user=Depends(current_user),db=Depends(get_db)):
    query=select(Indicator).where(Indicator.value.icontains(q,autoescape=True))
    if kind: query=query.where(Indicator.kind==kind)
    if severity: query=query.where(Indicator.severity==severity)
    if expired: query=query.where(Indicator.expires_at<now())
    return page(db,query.order_by(Indicator.updated_at.desc()),offset,size)

@app.post('/api/indicators',status_code=201)
def create_indicator(data:IndicatorCreate,user=Depends(writer),db=Depends(get_db)):
    row=upsert(db,**data.model_dump());audit(db,user,'indicator.submitted','indicator:'+str(row.id));db.commit();return dump(row)

@app.post('/api/indicators/import')
def import_indicators(data:ImportIndicators,user=Depends(writer),db=Depends(get_db)):
    values=parse_import(data.format,data.content);ids=[]
    for value in values: ids.append(upsert(db,value,'Import').id)
    audit(db,user,'indicators.imported','indicators',str(len(values)));db.commit();return {'processed':len(values),'unique':len(set(ids)),'ids':ids}

@app.post('/api/indicators/analyze')
async def analyze(data:Analyze,user=Depends(writer),db=Depends(get_db)):
    limit(db,'analyze:'+str(user.id),20,60);row=upsert(db,data.value)
    await enrich(db,row,user);return indicator_detail(row.id,user,db)

@app.get('/api/indicators/{ident}')
def indicator_detail(ident:int,user=Depends(current_user),db=Depends(get_db)):
    row=get(db,Indicator,ident)
    return dump(row)|{'results':[dump(x) for x in db.scalars(select(Enrichment).where(Enrichment.indicator_id==ident).order_by(Enrichment.created_at.desc()).limit(60))], 'notes':[dump(x) for x in db.scalars(select(Note).where(Note.indicator_id==ident))], 'incidents':[dump(x) for x in db.scalars(select(Incident).join(IncidentIndicator,IncidentIndicator.incident_id==Incident.id).where(IncidentIndicator.indicator_id==ident,incident_scope(user)))]}

@app.post('/api/indicators/{ident}/notes')
def indicator_note(ident:int,data:Content,user=Depends(writer),db=Depends(get_db)):
    get(db,Indicator,ident);row=Note(indicator_id=ident,author_id=user.id,content=data.content);db.add(row);audit(db,user,'note.added','indicator:'+str(ident));db.commit();return dump(row)

def ingest(db,data,user):
    key=digest(data.source+':'+(data.external_id or data.title+':'+','.join(sorted(data.indicators))))
    row=db.scalar(select(Alert).where(Alert.dedup_key==key))
    if row:
        row.occurrences+=1;row.updated_at=now();audit(db,user,'alert.deduplicated','alert:'+str(row.id));return row
    row=Alert(**data.model_dump(exclude={'indicators'}),assignee_id=user.id,dedup_key=key);db.add(row);db.flush()
    for value in data.indicators:
        ioc=upsert(db,value,'Alert');db.merge(AlertIndicator(alert_id=row.id,indicator_id=ioc.id))
    audit(db,user,'alert.created','alert:'+str(row.id));notify(db,user.id,'New alert',row.title,'/app/alerts');return row

@app.get('/api/alerts')
def alerts(q:str=Query('',max_length=300),status:str='',severity:str='',offset:int=Query(0,ge=0),size:int=Query(20,ge=1,le=100),user=Depends(current_user),db=Depends(get_db)):
    query=select(Alert).where(Alert.title.icontains(q,autoescape=True))
    if user.role=='SOC_ANALYST': query=query.where(Alert.assignee_id==user.id)
    if status: query=query.where(Alert.status==status)
    if severity: query=query.where(Alert.severity==severity)
    return page(db,query.order_by(Alert.updated_at.desc()),offset,size)

@app.post('/api/alerts',status_code=201)
def create_alert(data:AlertCreate,user=Depends(writer),db=Depends(get_db)):
    row=ingest(db,data,user);db.commit();return dump(row)

@app.post('/api/ingest/alerts',status_code=201)
def ingest_alert(data:AlertCreate,request:Request,db=Depends(get_db)):
    limit(db,'ingest:'+request.client.host,60,60)
    row=db.scalar(select(Integration).where(Integration.provider=='Alert Ingestion',Integration.enabled.is_(True)))
    token=request.headers.get('authorization','').removeprefix('Bearer ')
    if not row or not row.secret_cipher or not secrets.compare_digest(token,decrypt(row.secret_cipher)): raise HTTPException(401,'Invalid integration token')
    owner=db.get(User,row.config.get('owner_id'))
    if not owner or not owner.active or owner.role not in ('SUPER_ADMIN','SOC_MANAGER'): raise HTTPException(409,'Configure an active manager owner for ingestion')
    alert=ingest(db,data,owner);db.commit();return dump(alert)

@app.get('/api/alerts/{ident}')
def alert_detail(ident:int,user=Depends(current_user),db=Depends(get_db)):
    row=alert_access(db,ident,user)
    return dump(row)|{'indicators':[dump(x) for x in db.scalars(select(Indicator).join(AlertIndicator,AlertIndicator.indicator_id==Indicator.id).where(AlertIndicator.alert_id==ident))],'notes':[dump(x) for x in db.scalars(select(Note).where(Note.alert_id==ident))]}

@app.patch('/api/alerts/{ident}')
def update_alert(ident:int,data:AlertUpdate,user=Depends(writer),db=Depends(get_db)):
    row=alert_access(db,ident,user)
    if data.incident_id:
        incident_access(db,data.incident_id,user)
        for link in db.scalars(select(AlertIndicator).where(AlertIndicator.alert_id==ident)): db.merge(IncidentIndicator(incident_id=data.incident_id,indicator_id=link.indicator_id))
    if data.assignee_id and data.assignee_id!=row.assignee_id:
        if user.role=='SOC_ANALYST': raise HTTPException(403,'Manager required for assignment')
        active_assignee(db,data.assignee_id)
    for k,v in data.model_dump(exclude_none=True).items(): setattr(row,k,v)
    audit(db,user,'alert.updated','alert:'+str(ident));db.commit();return dump(row)

@app.post('/api/alerts/{ident}/notes')
def alert_note(ident:int,data:Content,user=Depends(writer),db=Depends(get_db)):
    alert_access(db,ident,user);row=Note(alert_id=ident,author_id=user.id,content=data.content);db.add(row);audit(db,user,'note.added','alert:'+str(ident));db.commit();return dump(row)

@app.post('/api/alerts/{ident}/incident')
def alert_incident(ident:int,user=Depends(writer),db=Depends(get_db)):
    alert=alert_access(db,ident,user)
    if alert.incident_id: return dump(incident_access(db,alert.incident_id,user))
    row=new_incident(db,IncidentCreate(title=alert.title,description=alert.description,severity=alert.severity),user)
    alert.incident_id=row.id
    for link in db.scalars(select(AlertIndicator).where(AlertIndicator.alert_id==ident)): db.add(IncidentIndicator(incident_id=row.id,indicator_id=link.indicator_id))
    db.commit();return dump(row)

@app.get('/api/integrations')
def integrations(user=Depends(current_user),db=Depends(get_db)): return [integration_public(x) for x in db.scalars(select(Integration).order_by(Integration.id))]

@app.patch('/api/integrations/{ident}')
def update_integration(ident:int,data:IntegrationUpdate,user=Depends(admin),db=Depends(get_db)):
    row=get(db,Integration,ident)
    allowed_config={'Webhook':{'url'},'Alert Ingestion':{'owner_id'}}.get(row.provider,set())
    if set(data.config)-allowed_config: raise HTTPException(422,'Unsupported connector configuration fields; store credentials only in the secret field')
    if row.provider=='Webhook' and data.config.get('url'):
        from .connectors import validate_webhook
        try: validate_webhook(data.config['url'])
        except ValueError as error: raise HTTPException(422,str(error))
    if row.provider=='Alert Ingestion':
        owner=active_assignee(db,data.config.get('owner_id',user.id))
        if owner.role not in ('SUPER_ADMIN','SOC_MANAGER'): raise HTTPException(422,'Ingestion owner must be a manager')
        data.config['owner_id']=owner.id
    row.enabled=data.enabled;row.config=data.config
    if data.secret is not None: row.secret_cipher=encrypt(data.secret) if data.secret else None
    row.health='Not tested';audit(db,user,'integration.updated','integration:'+str(ident));db.commit();return integration_public(row)

@app.post('/api/integrations/{ident}/test')
async def test_integration(ident:int,user=Depends(admin),db=Depends(get_db)):
    limit(db,'integration-test:'+str(user.id),10,60)
    from .connectors import test_connector
    row=get(db,Integration,ident);audit(db,user,'integration.tested','integration:'+str(ident));return await test_connector(db,row)

@app.get('/api/integrations/{ident}/logs')
def integration_logs(ident:int,user=Depends(manager),db=Depends(get_db)):
    return [dump(x) for x in db.scalars(select(IntegrationLog).where(IntegrationLog.integration_id==ident).order_by(IntegrationLog.created_at.desc()).limit(100))]

@app.get('/api/playbooks')
def playbooks(user=Depends(current_user),db=Depends(get_db)): return [dump(x) for x in db.scalars(select(Playbook).order_by(Playbook.updated_at.desc()))]

@app.post('/api/playbooks',status_code=201)
def create_playbook(data:PlaybookInput,user=Depends(writer),db=Depends(get_db)):
    validate(data.definition);row=Playbook(name=data.name,description=data.description,enabled=data.enabled,author_id=user.id,approved=False);db.add(row);db.flush();save_version(db,row,data.definition);audit(db,user,'playbook.created','playbook:'+str(row.id));db.commit();return dump(row)

@app.get('/api/playbooks/{ident}')
def playbook_detail(ident:int,user=Depends(current_user),db=Depends(get_db)):
    row=get(db,Playbook,ident);versions=db.scalars(select(PlaybookVersion).where(PlaybookVersion.playbook_id==ident).order_by(PlaybookVersion.number.desc())).all()
    return dump(row)|{'definition':versions[0].definition,'versions':[dump(x) for x in versions],'node_types':KINDS}

@app.patch('/api/playbooks/{ident}')
def update_playbook(ident:int,data:PlaybookInput,user=Depends(writer),db=Depends(get_db)):
    row=get(db,Playbook,ident)
    if user.role=='SOC_ANALYST' and row.author_id!=user.id: raise HTTPException(403,'Only the author or manager may edit')
    validate(data.definition);row.name=data.name;row.description=data.description;row.enabled=data.enabled;row.approved=False;row.version+=1
    save_version(db,row,data.definition);audit(db,user,'playbook.versioned','playbook:'+str(ident));db.commit();return dump(row)

@app.post('/api/playbooks/{ident}/approve')
def approve_playbook(ident:int,user=Depends(manager),db=Depends(get_db)):
    row=get(db,Playbook,ident);row.approved=True;audit(db,user,'playbook.approved','playbook:'+str(ident));db.commit();return dump(row)

@app.post('/api/playbooks/{ident}/execute',status_code=201)
def execute_playbook(ident:int,data:RunInput,user=Depends(writer),db=Depends(get_db)):
    row=get(db,Playbook,ident)
    if not data.dry_run and (not row.enabled or not row.approved): raise HTTPException(409,'Enable and obtain manager approval before live execution')
    existing=db.scalar(select(Execution).where(Execution.idempotency_key==data.idempotency_key))
    if existing:
        if existing.actor_id!=user.id: raise HTTPException(409,'Idempotency key already in use')
        old_version=get(db,PlaybookVersion,existing.version_id)
        if old_version.playbook_id!=ident or existing.dry_run!=data.dry_run: raise HTTPException(409,'Idempotency key belongs to a different workflow request')
        return dump(existing)
    allowed={'incident_id','alert_id','indicator_id','value','severity','score','status'}
    if set(data.context)-allowed: raise HTTPException(422,'Unsupported execution context fields')
    if data.context.get('incident_id'): incident_access(db,data.context['incident_id'],user)
    if data.context.get('alert_id'): alert_access(db,data.context['alert_id'],user)
    if data.context.get('indicator_id'): get(db,Indicator,data.context['indicator_id'])
    version=db.scalar(select(PlaybookVersion).where(PlaybookVersion.playbook_id==ident,PlaybookVersion.number==row.version))
    run=Execution(version_id=version.id,actor_id=user.id,dry_run=data.dry_run,context=data.context,idempotency_key=data.idempotency_key);db.add(run);db.flush();audit(db,user,'execution.queued','execution:'+str(run.id));db.commit()
    try: dispatch(run.id)
    except Exception:
        run.status='Queue unavailable';run.error='Redis/worker dispatch unavailable. Start Redis and retry this execution.';db.commit()
    db.refresh(run);return dump(run)

def execution_access(db,ident,user):
    row=get(db,Execution,ident)
    if user.role=='SOC_ANALYST' and row.actor_id!=user.id: raise HTTPException(403,'Execution belongs to another analyst')
    return row

@app.get('/api/executions')
def executions(offset:int=Query(0,ge=0),size:int=Query(20,ge=1,le=100),user=Depends(current_user),db=Depends(get_db)):
    q=select(Execution)
    if user.role=='SOC_ANALYST': q=q.where(Execution.actor_id==user.id)
    result=page(db,q.order_by(Execution.created_at.desc()),offset,size)
    ids=[x['id'] for x in result['items']]
    result['approvals']=[dump(x) for x in db.scalars(select(Approval).where(Approval.execution_id.in_(ids),Approval.status=='Pending'))]
    return result

@app.get('/api/executions/{ident}')
def execution_detail(ident:int,user=Depends(current_user),db=Depends(get_db)):
    row=execution_access(db,ident,user)
    return dump(row)|{'definition':get(db,PlaybookVersion,row.version_id).definition,'steps':[dump(x) for x in db.scalars(select(Step).where(Step.execution_id==ident).order_by(Step.id))],'approvals':[dump(x) for x in db.scalars(select(Approval).where(Approval.execution_id==ident))]}

@app.get('/api/users/{ident}/login-history')
def login_history(ident:int,user=Depends(manager),db=Depends(get_db)):
    target=get(db,User,ident)
    if user.role!='SUPER_ADMIN' and target.role=='SUPER_ADMIN': raise HTTPException(403,'Super administrator required')
    return [dump(x) for x in db.scalars(select(Audit).where(Audit.actor_id==ident,Audit.action.in_(('login','logout','password.changed','password.reset','sessions.revoked'))).order_by(Audit.created_at.desc()).limit(100))]

@app.post('/api/executions/{ident}/cancel')
def cancel(ident:int,user=Depends(writer),db=Depends(get_db)):
    row=execution_access(db,ident,user)
    if row.status in ('Succeeded','Failed','Cancelled'): raise HTTPException(409,'Execution already terminal')
    row.status='Cancelled';audit(db,user,'execution.cancelled','execution:'+str(ident));db.commit();return dump(row)

@app.post('/api/executions/{ident}/retry')
def retry(ident:int,user=Depends(writer),db=Depends(get_db)):
    row=execution_access(db,ident,user)
    if row.status not in ('Queue unavailable','Failed'): raise HTTPException(409,'Only failed executions can be retried')
    if row.attempts>=3: raise HTTPException(409,'Retry bound reached')
    version=get(db,PlaybookVersion,row.version_id);book=get(db,Playbook,version.playbook_id)
    if not row.dry_run and (not book.enabled or not book.approved): raise HTTPException(409,'Playbook must remain enabled and approved')
    row.status='Retrying';row.error='';db.commit()
    try: dispatch(ident)
    except Exception: row.status='Queue unavailable';db.commit()
    db.refresh(row);return dump(row)

@app.post('/api/executions/{ident}/advance')
def advance(ident:int,user=Depends(writer),db=Depends(get_db)):
    row=execution_access(db,ident,user)
    if not settings.local_inline_worker or row.status!='Waiting': raise HTTPException(409,'Only development delayed workflows can be advanced here')
    dispatch(ident);db.refresh(row);return dump(row)

@app.post('/api/approvals/{ident}/decision')
def decision(ident:int,data:Decision,user=Depends(manager),db=Depends(get_db)):
    row=db.scalar(select(Approval).where(Approval.id==ident).with_for_update())
    if not row: raise HTTPException(404,'Approval not found')
    run=get(db,Execution,row.execution_id)
    if row.status!='Pending' or run.status!='Awaiting approval': raise HTTPException(409,'Approval is no longer pending')
    row.status='Approved' if data.approved else 'Rejected';row.reviewer_id=user.id;row.reason=data.reason
    run.status='Queued' if data.approved else 'Cancelled';audit(db,user,'approval.'+row.status.lower(),'execution:'+str(run.id),data.reason);db.commit()
    if data.approved:
        try: dispatch(run.id)
        except Exception: run.status='Queue unavailable';db.commit()
    return dump(row)

@app.get('/api/notifications')
def notifications(offset:int=Query(0,ge=0),user=Depends(current_user),db=Depends(get_db)):
    result=page(db,select(Notification).where(Notification.user_id==user.id).order_by(Notification.created_at.desc()),offset,30)
    result['unread']=db.scalar(select(func.count()).select_from(Notification).where(Notification.user_id==user.id,Notification.read.is_(False)));return result

@app.patch('/api/notifications/{ident}/read')
def read_notification(ident:int,user=Depends(current_user),db=Depends(get_db)):
    row=get(db,Notification,ident)
    if row.user_id!=user.id: raise HTTPException(403,'Notification belongs to another user')
    row.read=True;db.commit();return dump(row)

@app.get('/api/events')
async def events(request:Request,user=Depends(current_user)):
    async def stream():
        last=0
        for _ in range(30):
            if await request.is_disconnected(): return
            with Session() as db:
                current=db.get(User,user.id)
                session=db.get(LoginSession,request.state.session.id)
                if not current or not current.active or not session or utc(session.expires_at)<=now(): return
                latest=db.scalar(select(func.max(Notification.id)).where(Notification.user_id==user.id)) or 0
                if latest!=last: yield 'event: update\ndata: '+json.dumps({'cursor':latest})+'\n\n';last=latest
                else: yield ': heartbeat\n\n'
            await asyncio.sleep(2)
    return StreamingResponse(stream(),media_type='text/event-stream',headers={'X-Accel-Buffering':'no'})

@app.get('/api/audit')
def audit_list(q:str='',offset:int=Query(0,ge=0),size:int=Query(30,ge=1,le=100),user=Depends(manager),db=Depends(get_db)):
    return page(db,select(Audit).where(Audit.action.icontains(q,autoescape=True)).order_by(Audit.created_at.desc()),offset,size)

@app.get('/api/timeline')
def timeline(offset:int=Query(0,ge=0),user=Depends(current_user),db=Depends(get_db)):
    q=select(IncidentEvent).join(Incident).where(incident_scope(user)).order_by(IncidentEvent.created_at.desc())
    return page(db,q,offset,30)

@app.get('/api/system')
def system(user=Depends(manager),db=Depends(get_db)):
    db.execute(select(1));redis_state='Unavailable';workers=[]
    try:
        import redis
        redis.Redis.from_url(settings.redis_url,socket_connect_timeout=1,socket_timeout=1).ping();redis_state='Connected'
        from .workflows import celery
        workers=list((celery.control.inspect(timeout=1).ping() or {}).keys())
    except Exception: pass
    return {'database':'Connected','redis':redis_state,'workers':workers,'mode':settings.environment,'inline_worker':settings.local_inline_worker,'retention_days':settings.retention_days,'default_password_pending':db.scalar(select(func.count()).select_from(User).where(User.must_change.is_(True)))}

@app.get('/api/analytics')
def analytics(days:int=Query(30,ge=1,le=3650),user=Depends(current_user),db=Depends(get_db)):
    from .reports import metrics
    return metrics(db,user,days)

@app.get('/api/reports')
def reports(user=Depends(current_user),db=Depends(get_db)):
    q=select(Report)
    if user.role not in ('SUPER_ADMIN','SOC_MANAGER'): q=q.where(Report.author_id==user.id)
    return [dump(x) for x in db.scalars(q.order_by(Report.created_at.desc()).limit(100))]

@app.post('/api/reports',status_code=201)
def create_report(data:ReportInput,user=Depends(current_user),db=Depends(get_db)):
    if data.kind=='Audit Activity Report' and user.role not in ('SUPER_ADMIN','SOC_MANAGER'): raise HTTPException(403,'Manager required for audit reports')
    if data.incident_id: incident_access(db,data.incident_id,user)
    if data.indicator_id: get(db,Indicator,data.indicator_id)
    if data.kind=='Incident Investigation Report' and not data.incident_id: raise HTTPException(422,'Select an incident')
    if data.kind=='IOC Analysis Report' and not data.indicator_id: raise HTTPException(422,'Select an indicator')
    row=Report(author_id=user.id,kind=data.kind,filters=data.model_dump(exclude={'kind'}));db.add(row);db.flush();audit(db,user,'report.generated','report:'+str(row.id));db.commit();return dump(row)

@app.get('/api/reports/{ident}/export')
def export_report(ident:int,format:str='pdf',user=Depends(current_user),db=Depends(get_db)):
    row=get(db,Report,ident)
    if row.author_id!=user.id and user.role not in ('SUPER_ADMIN','SOC_MANAGER'): raise HTTPException(403,'Report belongs to another user')
    if row.kind=='Audit Activity Report' and user.role not in ('SUPER_ADMIN','SOC_MANAGER'): raise HTTPException(403,'Manager required')
    from .reports import render
    content,media=render(db,row,user,format);audit(db,user,'report.exported','report:'+str(ident),format);db.commit()
    return StreamingResponse(io.BytesIO(content),media_type=media,headers={'Content-Disposition':f'attachment; filename="BakarCipher-report-{ident}.{format}"'})
