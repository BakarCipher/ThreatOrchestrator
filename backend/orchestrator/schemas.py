from datetime import datetime
from typing import Literal
from pydantic import BaseModel, ConfigDict, EmailStr, Field

RoleName=Literal['SUPER_ADMIN','SOC_MANAGER','SOC_ANALYST','VIEWER']
Severity=Literal['Low','Medium','High','Critical']
Status=Literal['New','Triaged','Investigating','Contained','Resolved','Closed']
class Strict(BaseModel): model_config=ConfigDict(extra='forbid',str_strip_whitespace=True)
class Login(Strict):
    email:EmailStr
    password:str=Field(min_length=1,max_length=256)
    remember:bool=False
class Register(Strict):
    email:EmailStr
    name:str=Field(min_length=1,max_length=100)
    password:str=Field(min_length=12,max_length=128)
class UserCreate(Register): role:RoleName='SOC_ANALYST'
class UserUpdate(Strict):
    role:RoleName
    active:bool
    name:str=Field(min_length=1,max_length=100)
class Profile(Strict):
    name:str=Field(min_length=1,max_length=100)
    notifications_enabled:bool=True
class Password(Strict):
    current_password:str=Field(max_length=256)
    new_password:str=Field(min_length=12,max_length=128)
class Forgot(Strict): email:EmailStr
class Reset(Strict):
    token:str=Field(min_length=20,max_length=200)
    password:str=Field(min_length=12,max_length=128)
class IncidentCreate(Strict):
    title:str=Field(min_length=3,max_length=200)
    description:str=Field(default='',max_length=20000)
    severity:Severity='Medium'
    priority:Severity='Medium'
    category:str=Field(default='Investigation',max_length=100)
    assets:list[str]=Field(default_factory=list,max_length=100)
    assignee_id:int|None=None
class IncidentUpdate(Strict):
    title:str|None=Field(default=None,min_length=3,max_length=200)
    description:str|None=Field(default=None,max_length=20000)
    severity:Severity|None=None
    priority:Severity|None=None
    category:str|None=Field(default=None,max_length=100)
    assets:list[str]|None=Field(default=None,max_length=100)
    assignee_id:int|None=None
    status:Status|None=None
    resolution:str|None=Field(default=None,max_length=20000)
    containment_confirmation:str|None=Field(default=None,max_length=2000)
class IndicatorCreate(Strict):
    value:str=Field(min_length=1,max_length=2048)
    tags:list[str]=Field(default_factory=list,max_length=30)
    source:str=Field(default='Manual',min_length=1,max_length=100)
    expires_at:datetime|None=None
class Analyze(Strict): value:str=Field(min_length=1,max_length=2048)
class ImportIndicators(Strict):
    format:Literal['csv','json']
    content:str=Field(max_length=500000)
class AlertCreate(Strict):
    title:str=Field(min_length=3,max_length=200)
    description:str=Field(default='',max_length=20000)
    severity:Severity='Medium'
    source:str=Field(default='Manual',min_length=1,max_length=100)
    external_id:str|None=Field(default=None,max_length=200)
    indicators:list[str]=Field(default_factory=list,max_length=100)
class AlertUpdate(Strict):
    status:Literal['New','Acknowledged','Investigating','Dismissed','Resolved']|None=None
    severity:Severity|None=None
    incident_id:int|None=None
    assignee_id:int|None=None
class Content(Strict): content:str=Field(min_length=1,max_length=20000)
class Link(Strict): indicator_id:int
class IntegrationUpdate(Strict):
    enabled:bool
    secret:str|None=Field(default=None,max_length=10000)
    config:dict=Field(default_factory=dict)
class PlaybookInput(Strict):
    name:str=Field(min_length=3,max_length=150)
    description:str=Field(default='',max_length=5000)
    enabled:bool=False
    definition:dict
class RunInput(Strict):
    dry_run:bool=True
    context:dict=Field(default_factory=dict)
    idempotency_key:str=Field(min_length=8,max_length=100)
class Decision(Strict):
    approved:bool
    reason:str=Field(min_length=3,max_length=2000)
class ReportInput(Strict):
    kind:Literal['Executive Security Summary','Incident Investigation Report','Threat Intelligence Report','IOC Analysis Report','SOAR Automation Report','Analyst Performance Report','Audit Activity Report']
    incident_id:int|None=None
    indicator_id:int|None=None
    days:int=Field(default=30,ge=1,le=3650)
