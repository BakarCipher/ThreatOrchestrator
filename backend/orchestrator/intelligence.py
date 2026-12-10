import asyncio
import csv
import io
import json
from pydantic import TypeAdapter, EmailStr
from fastapi import HTTPException
from sqlalchemy import select
from .db import *
from .security import decrypt, audit, notify
from .providers import classify as base_classify, lookup, PROVIDERS

def classify(value):
    if '@' in value and '://' not in value:
        try: return str(TypeAdapter(EmailStr).validate_python(value.strip())).lower(),'Email'
        except ValueError: raise HTTPException(422,'Invalid email indicator')
    return base_classify(value)

def upsert(db,value,source='Manual',tags=None,expires_at=None):
    value,kind=classify(value)
    row=db.scalar(select(Indicator).where(Indicator.value==value))
    if not row:
        if not db.get(Source,source): db.add(Source(name=source)); db.flush()
        row=Indicator(value=value,kind=kind,source=source,tags=tags or [],expires_at=expires_at)
        db.add(row); db.flush()
    else:
        row.updated_at=now()
        if tags is not None: row.tags=sorted(set(row.tags+tags))
        if expires_at is not None: row.expires_at=expires_at
    return row

async def enrich(db,row,user):
    results=[]
    for provider in PROVIDERS:
        integration=db.scalar(select(Integration).where(Integration.provider==provider))
        if row.kind=='Email': results.append((provider,'unsupported',{'message':'Email indicators are stored and correlated internally; provider lookup unsupported'})); continue
        results.append(await lookup(provider,row.value,row.kind,enabled=bool(integration and integration.enabled),key=decrypt(integration.secret_cipher) if integration else ''))
    scores=[]
    for provider,status,data in results:
        db.add(Enrichment(indicator_id=row.id,provider=provider,status=status,data=data))
        if status=='available' and isinstance(data.get('score'),(int,float)): scores.append(max(0,min(100,int(data['score']))))
        integration=db.scalar(select(Integration).where(Integration.provider==provider))
        if integration:
            integration.health=status
            integration.last_error=data.get('message','')
            db.add(IntegrationLog(integration_id=integration.id,status=status,message=data.get('message','Observation recorded')))
        if status in ('unavailable','rate_limited'): notify(db,user.id,'Integration requires attention',provider+': '+status,'/app/integrations')
    row.score=max(scores) if scores else None
    row.confidence=None
    row.severity='Unknown' if row.score is None else 'Critical' if row.score>=90 else 'High' if row.score>=70 else 'Medium' if row.score>=40 else 'Low'
    row.updated_at=now()
    audit(db,user,'ioc.enriched',f'indicator:{row.id}')
    db.commit()
    return row

def parse_import(format,content):
    try:
        values=json.loads(content) if format=='json' else list(csv.DictReader(io.StringIO(content)))
        if not isinstance(values,list) or len(values)>500: raise ValueError()
        out=[]
        for item in values:
            value=item if isinstance(item,str) else item['value']
            normalized,_=classify(value)
            out.append(normalized)
        return out
    except (ValueError,KeyError,TypeError,csv.Error): raise HTTPException(422,'Use up to 500 JSON values/objects or CSV rows with a value header')
