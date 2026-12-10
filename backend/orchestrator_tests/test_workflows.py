import json
import hashlib
import pytest
from fastapi import HTTPException
from conftest import login
from orchestrator.db import *
from orchestrator.workflows import validate
from orchestrator.security import decrypt

def definition(kinds):
    nodes=[{'id':str(i),'type':'workflow','position':{'x':i*250,'y':0},'data':{'kind':kind,'config':{'title':'Automated incident','content':'Recorded analyst evidence'}}} for i,kind in enumerate(kinds)]
    return {'nodes':nodes,'edges':[{'id':str(i),'source':str(i),'target':str(i+1)} for i in range(len(nodes)-1)]}

def book(client,kinds,enabled=True):
    r=client.post('/api/playbooks',json={'name':'Test response playbook','enabled':enabled,'definition':definition(kinds)})
    assert r.status_code==201,r.text
    ident=r.json()['id'];assert client.post(f'/api/playbooks/{ident}/approve').status_code==200
    return ident

def run(client,ident,dry=False,context=None,key='workflow-test-key'):
    r=client.post(f'/api/playbooks/{ident}/execute',json={'dry_run':dry,'context':context or {},'idempotency_key':key})
    assert r.status_code==201,r.text
    return r.json()

def test_local_admin_auth_change_csrf_sessions(client):
    login(client,False)
    assert client.get('/api/analytics').status_code==403
    assert client.post('/api/auth/password',json={'current_password':'test-only-admin-password-123','new_password':'test-secure-password-123'}).status_code==200
    r=client.get('/api/auth/me');client.headers['X-CSRF-Token']=r.json()['csrf']
    assert client.get('/api/analytics').status_code==200
    assert client.post('/api/incidents',headers={'X-CSRF-Token':'wrong'},json={'title':'A test incident'}).status_code==403
    assert client.post('/api/incidents',headers={'Origin':'https://evil.example'},json={'title':'A test incident'}).status_code==403
    assert client.post('/api/auth/logout').status_code==200
    assert client.get('/api/auth/me').status_code==401

def test_registration_cannot_self_assign_roles(client):
    assert client.post('/api/auth/register',json={'email':'viewer@example.com','name':'Viewer','password':'viewer-password-123','role':'SUPER_ADMIN'}).status_code==422
    r=client.post('/api/auth/register',json={'email':'viewer@example.com','name':'Viewer','password':'viewer-password-123'})
    assert r.status_code==201 and r.json()['user']['role']=='VIEWER'
    client.headers['X-CSRF-Token']=r.json()['csrf']
    assert client.get('/api/analytics').status_code==200
    assert client.post('/api/incidents',json={'title':'Forbidden incident'}).status_code==403
    assert client.get('/api/users').status_code==403
    assert client.post('/api/reports',json={'kind':'Audit Activity Report'}).status_code==403

def test_incident_lifecycle_evidence_attachments_reports(client):
    login(client)
    incident=client.post('/api/incidents',json={'title':'Investigate suspicious login','assets':['workstation-1']}).json();cid=incident['id']
    assert client.patch(f'/api/incidents/{cid}',json={'status':'Contained'}).status_code==422
    assert client.patch(f'/api/incidents/{cid}',json={'status':'Contained','containment_confirmation':'Analyst confirmed account access restricted.'}).status_code==200
    assert client.patch(f'/api/incidents/{cid}',json={'status':'Resolved'}).status_code==422
    assert client.patch(f'/api/incidents/{cid}',json={'status':'Resolved','resolution':'Account reviewed and restored after verification.'}).status_code==200
    assert client.patch(f'/api/incidents/{cid}',json={'status':'Investigating'}).status_code==200
    assert client.get(f'/api/incidents/{cid}').json()['resolved_at'] is None
    assert client.post(f'/api/incidents/{cid}/evidence',json={'content':'SIEM evidence reference ABC-1'}).status_code==200
    uploaded=client.post(f'/api/incidents/{cid}/attachments',files={'file':('evidence.txt',b'Preserved evidence','text/plain')})
    assert uploaded.status_code==200,uploaded.text
    assert uploaded.json()['sha256']==hashlib.sha256(b'Preserved evidence').hexdigest()
    assert 'storage_key' not in uploaded.json()
    assert client.get('/api/evidence/'+str(uploaded.json()['id'])+'/download').content==b'Preserved evidence'
    assert client.post(f'/api/incidents/{cid}/attachments',files={'file':('unsafe.exe',b'payload')}).status_code==422
    report=client.post('/api/reports',json={'kind':'Incident Investigation Report','incident_id':cid}).json()
    pdf=client.get(f'/api/reports/{report["id"]}/export?format=pdf');assert pdf.status_code==200 and pdf.content.startswith(b'%PDF-')
    assert b'Investigate suspicious login' in client.get(f'/api/reports/{report["id"]}/export?format=csv').content
    assert client.get('/api/analytics').json()['total_incidents']==1

def test_ioc_import_atomic_validation_no_fake_scores(client):
    login(client)
    r=client.post('/api/indicators/import',json={'format':'csv','content':'value\nExample.COM\nexample.com\nuser@example.com'})
    assert r.status_code==200,r.text
    assert r.json()['processed']==3 and r.json()['unique']==2
    assert client.post('/api/indicators/import',json={'format':'json','content':'["new.example.com", "not valid"]'}).status_code==422
    assert client.get('/api/indicators').json()['total']==2
    assert client.get('/api/analytics').json()['iocs_analyzed']==0
    r=client.post('/api/indicators/analyze',json={'value':'http://169.254.169.254/latest/meta-data/'})
    assert r.status_code==200,r.text
    assert r.json()['score'] is None and len(r.json()['results'])==3
    assert all(x['status']!='available' for x in r.json()['results'])
    assert client.get('/api/analytics').json()['iocs_analyzed']==1

def test_alert_dedup_ingestion_correlations(client):
    login(client)
    connector=next(x for x in client.get('/api/integrations').json() if x['provider']=='Alert Ingestion')
    secret='test-ingestion-secret-123'
    assert client.patch('/api/integrations/'+str(connector['id']),json={'enabled':True,'secret':secret,'config':{'owner_id':1}}).status_code==200
    payload={'title':'Suspicious authentication','source':'Test SIEM','external_id':'siem-1','severity':'High','indicators':['example.com']}
    assert client.post('/api/ingest/alerts',json=payload).status_code==401
    r=client.post('/api/ingest/alerts',headers={'Authorization':'Bearer '+secret},json=payload);assert r.status_code==201,r.text
    aid=r.json()['id']
    assert client.post('/api/ingest/alerts',headers={'Authorization':'Bearer '+secret},json=payload).json()['occurrences']==2
    cid=client.post(f'/api/alerts/{aid}/incident').json()['id']
    detail=client.get(f'/api/incidents/{cid}').json();assert len(detail['indicators'])==1 and len(detail['alerts'])==1

def test_playbook_live_approval_resume_idempotency(client):
    login(client)
    ident=book(client,['trigger','create_incident','approval','evidence','notification','end'])
    r=run(client,ident)
    assert r['status']=='Awaiting approval',r
    assert client.get('/api/incidents').json()['total']==1
    detail=client.get('/api/executions/'+str(r['id'])).json();approval=detail['approvals'][0]
    assert client.post('/api/approvals/'+str(approval['id'])+'/decision',json={'approved':True,'reason':'Reviewed and authorized'}).status_code==200
    detail=client.get('/api/executions/'+str(r['id'])).json();assert detail['status']=='Succeeded',detail
    assert len(detail['steps'])==6
    assert len(client.get('/api/incidents/'+str(detail['context']['incident_id'])).json()['evidence'])==1
    assert run(client,ident)['id']==r['id']
    assert client.get('/api/incidents').json()['total']==1
    assert client.get('/api/notifications').json()['total']>=2

def test_dry_run_no_side_effects_and_versions(client):
    login(client)
    ident=book(client,['trigger','create_incident','approval','evidence','end'])
    r=run(client,ident,True)
    assert r['status']=='Succeeded'
    assert client.get('/api/incidents').json()['total']==0
    assert not client.get('/api/executions/'+str(r['id'])).json()['approvals']
    assert client.patch('/api/playbooks/'+str(ident),json={'name':'Updated workflow','enabled':True,'definition':definition(['trigger','end'])}).status_code==200
    detail=client.get('/api/playbooks/'+str(ident)).json();assert len(detail['versions'])==2 and not detail['approved']
    assert client.post(f'/api/playbooks/{ident}/execute',json={'dry_run':False,'context':{},'idempotency_key':'new-version-run-key'}).status_code==409

def test_approval_rejection_cancel(client):
    login(client);ident=book(client,['trigger','approval','create_incident','end']);r=run(client,ident)
    approval=client.get('/api/executions/'+str(r['id'])).json()['approvals'][0]
    assert client.post('/api/approvals/'+str(approval['id'])+'/decision',json={'approved':False,'reason':'Insufficient evidence'}).status_code==200
    assert client.get('/api/executions/'+str(r['id'])).json()['status']=='Cancelled'
    assert client.get('/api/incidents').json()['total']==0

def test_integration_secrets_and_ssrf_policy(client):
    login(client)
    integration=client.get('/api/integrations').json()[0];secret='sensitive-test-key'
    r=client.patch('/api/integrations/'+str(integration['id']),json={'enabled':True,'secret':secret,'config':{}})
    assert r.status_code==200 and secret not in r.text and 'secret_cipher' not in r.text
    with Session() as db:
        stored=db.get(Integration,integration['id']);assert secret not in stored.secret_cipher and decrypt(stored.secret_cipher)==secret
    webhook=next(x for x in client.get('/api/integrations').json() if x['provider']=='Webhook')
    for url in ('http://127.0.0.1','https://127.0.0.1','https://169.254.169.254','https://example.com'):
        assert client.patch('/api/integrations/'+str(webhook['id']),json={'enabled':True,'secret':'key','config':{'url':url}}).status_code==422

def test_analyst_isolation_and_manager_privilege(client):
    login(client)
    cid=client.post('/api/incidents',json={'title':'Private management case'}).json()['id']
    u=client.post('/api/users',json={'name':'Analyst','email':'analyst@example.com','password':'analyst-password-123','role':'SOC_ANALYST'}).json()
    from fastapi.testclient import TestClient
    from orchestrator.main import app
    with TestClient(app,headers={'Origin':'http://127.0.0.1:5173'}) as other:
        r=other.post('/api/auth/login',json={'email':'analyst@example.com','password':'analyst-password-123'});other.headers['X-CSRF-Token']=r.json()['csrf']
        r=other.post('/api/auth/password',json={'current_password':'analyst-password-123','new_password':'analyst-updated-password-123'});other.headers['X-CSRF-Token']=r.json()['csrf']
        assert other.get('/api/incidents/'+str(cid)).status_code==403
        assert other.get('/api/incidents').json()['total']==0
        assert other.get('/api/users').status_code==403
        assert other.post('/api/incidents',json={'title':'Forbidden assignment','assignee_id':1}).status_code==403
        assert other.patch('/api/integrations/1',json={'enabled':True}).status_code==403

@pytest.mark.parametrize('definition_value',[
    {'nodes':[],'edges':[]},
    {'nodes':[{'id':'a','data':{'kind':'shell'}},{'id':'b','data':{'kind':'end'}}],'edges':[]},
    {'nodes':[{'id':'a','data':{'kind':'trigger'}},{'id':'b','data':{'kind':'end'}}],'edges':[{'id':'x','source':'a','target':'a'}]},
])
def test_reject_unsafe_graphs(definition_value):
    with pytest.raises(HTTPException): validate(definition_value)

def test_forgot_password_generic_response_and_invalid_reset(client):
    r=client.post('/api/auth/forgot-password',json={'email':'missing@example.com'})
    assert r.status_code==200 and 'token' not in r.json()
    assert client.post('/api/auth/reset-password',json={'token':'invalid-token-long-enough','password':'valid-password-123'}).status_code==400

def test_reset_delivery_single_use_and_session_revocation(client,monkeypatch):
    login(client)
    from orchestrator.config import settings
    import orchestrator.connectors as connectors
    sent=[]
    monkeypatch.setattr(settings,'smtp_host','test-mail-server')
    monkeypatch.setattr(connectors,'send_mail',lambda to,subject,body:sent.append(body))
    assert client.post('/api/auth/forgot-password',json={'email':'admin@example.com'}).status_code==200
    token=sent[0].split('token=')[1]
    response=client.post('/api/auth/reset-password',json={'token':token,'password':'reset-password-123456'})
    assert response.status_code==200
    assert client.get('/api/auth/me').status_code==401
    assert client.post('/api/auth/reset-password',json={'token':token,'password':'another-password-123'}).status_code==400
    assert client.post('/api/auth/login',json={'email':'admin@example.com','password':'reset-password-123456'}).status_code==200

def test_configured_provider_observation_and_transparent_risk(client,monkeypatch):
    login(client)
    import orchestrator.providers as providers
    async def observed(client,url,headers,params=None):
        return 'available',{'data':{'attributes':{'last_analysis_stats':{'malicious':7,'harmless':3},'last_analysis_date':12345}}}
    monkeypatch.setattr(providers,'request_json',observed)
    connector=next(x for x in client.get('/api/integrations').json() if x['provider']=='VirusTotal')
    client.patch('/api/integrations/'+str(connector['id']),json={'enabled':True,'secret':'test-provider-key','config':{}})
    response=client.post('/api/indicators/analyze',json={'value':'example.com'})
    assert response.status_code==200,response.text
    assert response.json()['score']==70 and response.json()['severity']=='High'
    assert response.json()['confidence'] is None

def test_persisted_delay_and_resume(client):
    login(client)
    graph=definition(['trigger','delay','notification','end']);graph['nodes'][1]['data']['config']={'seconds':1}
    created=client.post('/api/playbooks',json={'name':'Delayed response','enabled':True,'definition':graph}).json()
    client.post('/api/playbooks/'+str(created['id'])+'/approve')
    execution=run(client,created['id']);assert execution['status']=='Waiting'
    with Session() as db:
        step=db.scalar(__import__('sqlalchemy').select(Step).where(Step.execution_id==execution['id'],Step.node_id=='1'))
        step.result={'resume_at':(now()-__import__('datetime').timedelta(seconds=1)).isoformat()};db.commit()
    response=client.post('/api/executions/'+str(execution['id'])+'/advance')
    assert response.status_code==200 and response.json()['status']=='Succeeded',response.text

def test_actual_celery_worker_consumes_queued_execution(client,monkeypatch):
    from celery.contrib.testing.worker import start_worker
    from orchestrator.workflows import celery
    from orchestrator.config import settings
    import time
    login(client)
    ident=book(client,['trigger','create_incident','end'])
    monkeypatch.setattr(settings,'local_inline_worker',False)
    original_broker=celery.conf.broker_url;original_backend=celery.conf.result_backend
    celery.conf.update(broker_url='memory://',result_backend='cache+memory://')
    try:
        with start_worker(celery,pool='solo',perform_ping_check=False,shutdown_timeout=10):
            execution=run(client,ident,key='actual-celery-worker-test')
            for _ in range(50):
                status=client.get('/api/executions/'+str(execution['id'])).json()['status']
                if status in ('Succeeded','Failed'): break
                time.sleep(.1)
            assert status=='Succeeded'
            assert client.get('/api/incidents').json()['total']==1
    finally: celery.conf.update(broker_url=original_broker,result_backend=original_backend)
