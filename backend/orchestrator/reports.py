import csv
import io
from collections import Counter
from datetime import timedelta
from xml.sax.saxutils import escape
from fastapi import HTTPException
from sqlalchemy import select,func
from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle,PageBreak
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors
from .db import *
from .security import incident_scope,incident_access,utc

def metrics(db,user,days):
    cutoff=now()-timedelta(days=days)
    incidents=db.scalars(select(Incident).where(incident_scope(user),Incident.created_at>=cutoff)).all()
    aq=select(Alert).where(Alert.created_at>=cutoff)
    eq=select(Execution).where(Execution.created_at>=cutoff)
    if user.role=='SOC_ANALYST': aq=aq.where(Alert.assignee_id==user.id);eq=eq.where(Execution.actor_id==user.id)
    alerts=db.scalars(aq).all();executions=db.scalars(eq).all()
    indicators=db.scalars(select(Indicator).where(Indicator.created_at>=cutoff)).all()
    def distribution(values): return [{'name':k,'value':v} for k,v in Counter(values).items()]
    def mean(field):
        durations=[(utc(getattr(i,field))-utc(i.created_at)).total_seconds()/60 for i in incidents if getattr(i,field)]
        return round(sum(durations)/len(durations),1) if durations else None
    integrations=db.scalars(select(Integration)).all()
    return {'total_incidents':len(incidents),'active_incidents':sum(i.status not in ('Resolved','Closed') for i in incidents),'critical_alerts':sum(a.severity=='Critical' and a.status!='Resolved' for a in alerts),'iocs_analyzed':db.scalar(select(func.count(func.distinct(Enrichment.indicator_id))).where(Enrichment.created_at>=cutoff)),'executions':len(executions),'successful':sum(e.status=='Succeeded' for e in executions),'failed':sum(e.status=='Failed' for e in executions),'mtta':mean('acknowledged_at'),'mttr':mean('resolved_at'),'integration_health':sum(i.enabled and i.health in ('available','Connected') for i in integrations),'integration_total':len(integrations),'severity':distribution(i.severity for i in incidents),'trends':sorted([{'date':k,'value':v} for k,v in Counter(utc(i.created_at).date().isoformat() for i in incidents).items()],key=lambda x:x['date']),'sources':distribution(a.source for a in alerts),'categories':distribution(i.kind for i in indicators),'execution_results':distribution(e.status for e in executions),'workloads':distribution((db.get(User,i.assignee_id).name) for i in incidents),'integrations':[{'name':i.provider,'value':int(i.enabled),'health':i.health} for i in integrations],'recent_incidents':[{c.name:getattr(i,c.name) for c in i.__table__.columns} for i in sorted(incidents,key=lambda i:utc(i.updated_at),reverse=True)[:5]]}

def render(db,report,user,format):
    if format not in ('pdf','csv'): raise HTTPException(422,'Choose pdf or csv')
    rows=[['Report',report.kind],['Generated UTC',now().isoformat()],['Date range',str(report.filters.get('days',30))+' days']]
    metrics_data=metrics(db,user,report.filters.get('days',30))
    for k,v in metrics_data.items():
        if not isinstance(v,list): rows.append([k.replace('_',' ').title(),'Unknown' if v is None else str(v)])
    for key in ('severity','trends','sources','categories','execution_results','workloads','integrations'):
        for item in metrics_data[key]: rows.append([key.replace('_',' ').title(),str(item)])
    if report.filters.get('incident_id'):
        incident=incident_access(db,report.filters['incident_id'],user)
        for k in ('id','title','description','severity','status','assets','resolution','containment_confirmation'): rows.append([k,str(getattr(incident,k))])
        for evidence in db.scalars(select(Evidence).where(Evidence.incident_id==incident.id)): rows.append(['Evidence '+str(evidence.id),evidence.content+' | SHA-256: '+str(evidence.sha256 or 'Text reference')])
        for note in db.scalars(select(Note).where(Note.incident_id==incident.id)): rows.append(['Analyst note',note.content])
        for event in db.scalars(select(IncidentEvent).where(IncidentEvent.incident_id==incident.id)): rows.append(['Event '+str(event.created_at),event.content])
        for alert in db.scalars(select(Alert).where(Alert.incident_id==incident.id)): rows.append(['Related alert',str(alert.id)+' '+alert.title])
        for ioc in db.scalars(select(Indicator).join(IncidentIndicator,IncidentIndicator.indicator_id==Indicator.id).where(IncidentIndicator.incident_id==incident.id)): rows.append(['Related IOC',ioc.value+' | '+ioc.severity])
    if report.filters.get('indicator_id'):
        indicator=db.get(Indicator,report.filters['indicator_id'])
        if not indicator: raise HTTPException(404,'Indicator missing')
        rows.extend([['Indicator',indicator.value],['Severity',indicator.severity],['Risk',str(indicator.score) if indicator.score is not None else 'Unknown'],['Source',indicator.source],['First seen',str(indicator.created_at)],['Last seen',str(indicator.updated_at)]])
        for result in db.scalars(select(Enrichment).where(Enrichment.indicator_id==indicator.id).order_by(Enrichment.created_at.desc()).limit(60)): rows.append([result.provider+' '+result.status,str(result.created_at)+' '+str(result.data)])
    if report.kind=='Audit Activity Report':
        cutoff=now()-timedelta(days=report.filters.get('days',30))
        for event in db.scalars(select(Audit).where(Audit.created_at>=cutoff).order_by(Audit.created_at.desc()).limit(2000)): rows.append([str(event.created_at),event.action+' '+event.entity+' '+event.detail])
    rows.append(['Risk interpretation','Reputation is evidence context, not proof of compromise. Missing observations remain unknown.'])
    rows.append(['Recommendations','Review source observations, validate against internal telemetry, preserve supporting evidence and obtain approval before response actions.'])
    if format=='csv':
        out=io.StringIO();writer=csv.writer(out)
        # Prevent spreadsheet formula execution from analyst-supplied text.
        for row in rows: writer.writerow(["'"+str(x) if str(x).startswith(('=','+','-','@','\t','\r')) else x for x in row])
        return out.getvalue().encode('utf-8-sig'),'text/csv'
    out=io.BytesIO();styles=getSampleStyleSheet();styles['Title'].textColor=colors.HexColor('#E59A56')
    story=[Paragraph('BAKARCIPHER<br/>THREATORCHESTRATOR',styles['Title']),Spacer(1,40),Paragraph(escape(report.kind),styles['Heading1']),Paragraph('Detect. Enrich. Orchestrate. Respond.',styles['BodyText']),Spacer(1,20),Paragraph('Confidential security report | '+now().isoformat(),styles['BodyText']),PageBreak(),Paragraph('Executive summary and findings',styles['Heading1'])]
    for label,value in rows:
        story.extend([Paragraph(escape(label),styles['Heading3']),Paragraph(escape(value).replace('\n','<br/>'),styles['BodyText']),Spacer(1,5)])
    def footer(canvas,doc):
        canvas.setFont('Helvetica',8);canvas.drawString(42,28,'BakarCipher | Confidential');canvas.drawRightString(550,28,str(doc.page))
    SimpleDocTemplate(out,title=report.kind,author='BakarCipher ThreatOrchestrator',leftMargin=42,rightMargin=42).build(story,onFirstPage=footer,onLaterPages=footer)
    return out.getvalue(),'application/pdf'
