"""Bounded, allow-listed DAG execution. Definitions are data, never executable code."""
import asyncio
from datetime import timedelta
from celery import Celery
from fastapi import HTTPException
from sqlalchemy import select, update
from .config import settings
from .db import *
from .security import audit, notify, managers, utc, incident_access

KINDS=('trigger','condition','enrichment','classify','create_incident','assign','notification','approval','delay','evidence','note','severity','escalate','summary','email','webhook','end')
celery=Celery('threatorchestrator',broker=settings.redis_url,backend=settings.redis_url)
celery.conf.update(task_serializer='json',accept_content=['json'],result_serializer='json',task_acks_late=True,worker_prefetch_multiplier=1,task_time_limit=120,task_soft_time_limit=110,broker_connection_timeout=3,broker_connection_retry_on_startup=True,task_publish_retry=False)

def validate(definition):
    nodes=definition.get('nodes',[]); edges=definition.get('edges',[])
    if not isinstance(nodes,list) or not 2<=len(nodes)<=50 or not isinstance(edges,list) or len(edges)>100: raise HTTPException(422,'Use 2–50 nodes and at most 100 edges')
    by={}
    for n in nodes:
        ident=n.get('id'); data=n.get('data',{}); kind=data.get('kind')
        if not isinstance(ident,str) or not ident or len(ident)>100 or ident in by or kind not in KINDS: raise HTTPException(422,'Each node needs a unique ID and supported kind')
        cfg=data.get('config',{})
        if not isinstance(cfg,dict): raise HTTPException(422,'Node configuration must be an object')
        if kind=='condition' and (cfg.get('field','severity') not in ('severity','score','status') or cfg.get('operator','equals') not in ('equals','gte')): raise HTTPException(422,'Conditions allow severity/score/status with equals/gte')
        if kind=='delay':
            try: seconds=int(cfg.get('seconds',1))
            except (TypeError,ValueError): raise HTTPException(422,'Delay must be a number')
            if not 1<=seconds<=300: raise HTTPException(422,'Delay must be 1–300 seconds')
        by[ident]=n
    triggers=[n['id'] for n in nodes if n['data']['kind']=='trigger']
    if len(triggers)!=1 or not any(n['data']['kind']=='end' for n in nodes): raise HTTPException(422,'Use exactly one Trigger and at least one End')
    incoming={k:0 for k in by}; outgoing={k:[] for k in by}; ids=set()
    for e in edges:
        a,b=e.get('source'),e.get('target'); ident=e.get('id')
        if a not in by or b not in by or not ident or ident in ids: raise HTTPException(422,'Edges need unique IDs and valid endpoints')
        ids.add(ident); incoming[b]+=1; outgoing[a].append(e)
    if incoming[triggers[0]]: raise HTTPException(422,'Trigger cannot have incoming edges')
    # No fan-in: side effects have a single unambiguous execution path.
    if any(v>1 for v in incoming.values()): raise HTTPException(422,'Each node may have only one incoming edge')
    for ident,n in by.items():
        kind=n['data']['kind']; out=outgoing[ident]
        if kind=='end' and out: raise HTTPException(422,'End nodes cannot have outgoing edges')
        if kind!='end' and not out: raise HTTPException(422,'Every path must reach an End')
        if kind=='condition':
            if len(out)!=2 or {e.get('sourceHandle') for e in out}!={'true','false'}: raise HTTPException(422,'Condition requires true and false branches')
        elif len(out)>1: raise HTTPException(422,'Only Condition may branch')
    visited=set(); active=set(); order=[]
    def visit(ident):
        if ident in active: raise HTTPException(422,'Cycles are not allowed')
        if ident in visited: return
        active.add(ident)
        for e in outgoing[ident]: visit(e['target'])
        active.remove(ident); visited.add(ident); order.append(ident)
    visit(triggers[0])
    if len(visited)!=len(nodes): raise HTTPException(422,'Every node must be connected to Trigger')
    return list(reversed(order))

def save_version(db,book,definition):
    validate(definition)
    v=PlaybookVersion(playbook_id=book.id,number=book.version,definition=definition); db.add(v); db.flush()
    for n in definition['nodes']: db.add(PlaybookNode(version_id=v.id,node_id=n['id'],kind=n['data']['kind'],config=n['data'].get('config',{})))
    for e in definition['edges']: db.add(PlaybookEdge(version_id=v.id,edge_id=e['id'],source=e['source'],target=e['target'],branch=e.get('sourceHandle') or ''))
    return v

def dispatch(ident,countdown=0):
    if settings.local_inline_worker:
        if countdown: return  # API /advance makes the development clock explicit.
        run_execution(ident)
    else:
        run_task.apply_async(args=[ident],countdown=countdown,retry=False)

def action(db,run,node,ctx,user):
    kind=node['data']['kind']; cfg=node['data'].get('config',{})
    if run.dry_run: return {'simulation':True,'action':kind,'message':'Validated only; no action performed'}
    incident=incident_access(db,ctx['incident_id'],user) if ctx.get('incident_id') else None
    if kind=='trigger' or kind=='end': return {'message':'Workflow '+kind}
    if kind=='enrichment':
        from .intelligence import enrich,upsert
        row=db.get(Indicator,ctx.get('indicator_id')) if ctx.get('indicator_id') else upsert(db,cfg.get('value') or ctx.get('value',''))
        if not row: raise ValueError('Indicator missing')
        asyncio.run(enrich(db,row,user)); ctx.update(indicator_id=row.id,score=row.score,severity=row.severity)
        return {'indicator_id':row.id,'score':row.score,'severity':row.severity}
    if kind=='classify':
        alert=db.get(Alert,ctx.get('alert_id'))
        if not alert: raise ValueError('Alert context required')
        if user.role=='SOC_ANALYST' and alert.assignee_id!=user.id: raise ValueError('Alert assigned to another analyst')
        severity=cfg.get('severity') or ctx.get('severity') or alert.severity
        if severity not in ('Low','Medium','High','Critical'): raise ValueError('Invalid severity')
        alert.severity=severity; ctx['severity']=severity; return {'alert_id':alert.id,'severity':severity}
    if kind=='create_incident':
        incident=Incident(title=str(cfg.get('title','Automated investigation'))[:200],description='Created by approved playbook execution '+str(run.id),assignee_id=user.id,severity=ctx.get('severity') if ctx.get('severity') in ('Low','Medium','High','Critical') else 'Medium')
        db.add(incident); db.flush(); db.add(Investigation(incident_id=incident.id));ctx['incident_id']=incident.id
        if ctx.get('indicator_id'): db.add(IncidentIndicator(incident_id=incident.id,indicator_id=ctx['indicator_id']))
        if ctx.get('alert_id'):
            alert=db.get(Alert,ctx['alert_id'])
            if not alert or (user.role=='SOC_ANALYST' and alert.assignee_id!=user.id): raise ValueError('Alert context inaccessible')
            alert.incident_id=incident.id
        return {'incident_id':incident.id}
    if kind=='assign':
        if not incident: raise ValueError('Incident context required')
        if user.role not in ('SUPER_ADMIN','SOC_MANAGER'): raise ValueError('Manager execution required to assign another analyst')
        target=db.get(User,int(cfg.get('user_id',0)))
        if not target or not target.active or target.role=='VIEWER': raise ValueError('Active analyst required')
        incident.assignee_id=target.id; notify(db,target.id,'Incident assigned',incident.title,'/app/incidents/'+str(incident.id));return {'assignee_id':target.id}
    if kind in ('evidence','note','severity','escalate','summary'):
        if not incident: raise ValueError('Incident context required')
        content=str(cfg.get('content','Workflow observation recorded'))[:20000]
        if kind=='evidence': db.add(Evidence(incident_id=incident.id,author_id=user.id,content=content))
        elif kind=='note': db.add(Note(incident_id=incident.id,author_id=user.id,content=content))
        elif kind=='severity':
            if cfg.get('severity') not in ('Low','Medium','High','Critical'): raise ValueError('Valid severity required')
            incident.severity=cfg['severity']
        elif kind=='escalate':
            for m in managers(db): notify(db,m.id,'Incident escalation',incident.title,'/app/incidents/'+str(incident.id))
        elif kind=='summary':
            content=f'Incident {incident.id}: {incident.title}. Status: {incident.status}; severity: {incident.severity}. '+str(db.query(Evidence).filter_by(incident_id=incident.id).count())+' evidence records.'
            db.add(Note(incident_id=incident.id,author_id=user.id,content=content))
        return {'incident_id':incident.id,'action':kind,'message':content}
    if kind=='notification': notify(db,user.id,str(cfg.get('title','Playbook update'))[:200],str(cfg.get('content','Workflow action completed')));return {'notification':'Persisted'}
    if kind in ('email','webhook'):
        # External delivery needs a prior approved human gate and a manager actor.
        approved=db.scalar(select(Approval).where(Approval.execution_id==run.id,Approval.status=='Approved'))
        if not approved or user.role not in ('SUPER_ADMIN','SOC_MANAGER'): raise ValueError('Manager and approved human gate required for external delivery')
        from .connectors import send_mail,webhook
        if kind=='email':
            send_mail(user.email,str(cfg.get('title','Security workflow'))[:200],str(cfg.get('content','Workflow notification')));return {'delivery':'SMTP accepted','recipient':user.email}
        row=db.scalar(select(Integration).where(Integration.provider=='Webhook',Integration.enabled.is_(True)))
        if not row: raise ValueError('Webhook not configured/enabled')
        return asyncio.run(webhook(row,{'execution_id':run.id,'incident_id':ctx.get('incident_id')}))
    raise ValueError('Unsupported action')

def run_execution(ident):
    with Session() as db:
        claimed=db.execute(update(Execution).where(Execution.id==ident,Execution.status.in_(('Queued','Retrying','Waiting'))).values(status='Running',attempts=Execution.attempts+1)).rowcount; db.commit()
        if not claimed: return
        run=db.get(Execution,ident); user=db.get(User,run.actor_id)
        try:
            if not user.active or user.role=='VIEWER': raise ValueError('Executor is no longer authorized')
            version=db.get(PlaybookVersion,run.version_id)
            book=db.get(Playbook,version.playbook_id)
            if not run.dry_run and (not book.enabled or not book.approved or book.version!=version.number): raise ValueError('Live playbook version is no longer enabled and approved')
            definition=version.definition; validate(definition)
            nodes={n['id']:n for n in definition['nodes']}; edges=definition['edges']; ctx=dict(run.context)
            node_id=ctx.pop('_next',next(n['id'] for n in nodes.values() if n['data']['kind']=='trigger'))
            for _ in range(50):
                db.refresh(run)
                if run.status=='Cancelled': return
                node=nodes[node_id]; kind=node['data']['kind']; cfg=node['data'].get('config',{})
                step=db.scalar(select(Step).where(Step.execution_id==ident,Step.node_id==node_id))
                if not step: step=Step(execution_id=ident,node_id=node_id,status='Running'); db.add(step); db.flush()
                if step.status=='Succeeded': result=step.result
                elif kind=='approval' and not run.dry_run:
                    approval=db.scalar(select(Approval).where(Approval.execution_id==ident,Approval.node_id==node_id))
                    if not approval:
                        db.add(Approval(execution_id=ident,node_id=node_id))
                        for m in managers(db): notify(db,m.id,'Approval required',f'Execution #{ident}','/app/executions')
                        run.status='Awaiting approval';ctx['_next']=node_id;run.context=ctx;step.status='Waiting';db.commit();return
                    if approval.status!='Approved': raise ValueError('Approval was not granted')
                    result={'approval_id':approval.id,'decision':'Approved'}
                elif kind=='delay' and not run.dry_run:
                    if not step.result.get('resume_at'):
                        seconds=int(cfg.get('seconds',1)); step.result={'resume_at':(now()+timedelta(seconds=seconds)).isoformat()};step.status='Waiting';run.status='Waiting';ctx['_next']=node_id;run.context=ctx;db.commit();dispatch(ident,seconds);return
                    if now()<__import__('datetime').datetime.fromisoformat(step.result['resume_at']):
                        run.status='Waiting';db.commit();return
                    result={'delay_completed':True}
                elif kind=='condition':
                    left=ctx.get(cfg.get('field','severity'));right=cfg.get('value','High')
                    if cfg.get('operator','equals')=='gte':
                        try: matched=float(left)>=float(right)
                        except (ValueError,TypeError): matched=False
                    else: matched=str(left)==str(right)
                    result={'matched':matched,'field':cfg.get('field','severity')}
                else: result=action(db,run,node,ctx,user)
                step.status='Succeeded';step.result=result
                audit(db,user,'execution.step',f'execution:{ident}',kind+': '+node_id)
                outgoing=[e for e in edges if e['source']==node_id]
                if kind=='condition': outgoing=[e for e in outgoing if e.get('sourceHandle')==('true' if result['matched'] else 'false')]
                if not outgoing:
                    run.status='Succeeded';run.context=ctx;notify(db,user.id,'Playbook completed',f'Execution #{ident}','/app/executions');db.commit();return
                node_id=outgoing[0]['target'];ctx['_next']=node_id;run.context=dict(ctx);db.commit()
            raise ValueError('Execution node bound exceeded')
        except Exception as error:
            db.rollback();run=db.get(Execution,ident)
            run.status='Failed';run.error=str(error) if isinstance(error,ValueError) else 'Action failed; check integration configuration and worker logs'
            if 'step' in locals() and step.id:
                step=db.get(Step,step.id);step.status='Failed';step.result={'error':run.error}
            notify(db,run.actor_id,'Playbook failed',run.error,'/app/executions'); audit(db,user,'execution.failed',f'execution:{ident}',run.error); db.commit()

@celery.task(bind=True,max_retries=3,default_retry_delay=5)
def run_task(self,ident):
    try: run_execution(ident)
    except __import__('sqlalchemy').exc.OperationalError as error: raise self.retry(exc=error,countdown=min(60,5*2**self.request.retries))
