from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Text, Boolean, DateTime, ForeignKey, JSON, UniqueConstraint, create_engine, event
from sqlalchemy.orm import declarative_base, sessionmaker
from .config import settings

def now(): return datetime.now(timezone.utc)
Base = declarative_base()
engine = create_engine(settings.database_url, pool_pre_ping=True, **({'connect_args': {'check_same_thread': False}} if settings.database_url.startswith('sqlite') else {}))
if engine.dialect.name == 'sqlite':
    @event.listens_for(engine, 'connect')
    def foreign_keys(connection, record): connection.execute('PRAGMA foreign_keys=ON')
Session = sessionmaker(engine, expire_on_commit=False)

class Timestamp:
    created_at = Column(DateTime(timezone=True), default=now, nullable=False, index=True)
    updated_at = Column(DateTime(timezone=True), default=now, onupdate=now, nullable=False)

class Role(Base):
    __tablename__ = 'soar_roles'
    name = Column(String(30), primary_key=True)

class User(Timestamp, Base):
    __tablename__ = 'soar_users'
    id = Column(Integer, primary_key=True)
    email = Column(String(254), unique=True, nullable=False)
    name = Column(String(100), nullable=False)
    password_hash = Column(Text, nullable=False)
    role = Column(String(30), ForeignKey('soar_roles.name'), nullable=False)
    active = Column(Boolean, default=True, nullable=False)
    must_change = Column(Boolean, default=False, nullable=False)
    notifications_enabled = Column(Boolean, default=True, nullable=False)

class LoginSession(Base):
    __tablename__ = 'soar_sessions'
    id = Column(String(64), primary_key=True)
    user_id = Column(Integer, ForeignKey('soar_users.id'), index=True, nullable=False)
    csrf = Column(String(100), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), default=now, nullable=False)

class ResetToken(Base):
    __tablename__ = 'soar_reset_tokens'
    digest = Column(String(64), primary_key=True)
    user_id = Column(Integer, ForeignKey('soar_users.id'), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)

class Incident(Timestamp, Base):
    __tablename__ = 'soar_incidents'
    id = Column(Integer, primary_key=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, default='', nullable=False)
    severity = Column(String(20), default='Medium', index=True, nullable=False)
    priority = Column(String(20), default='Medium', nullable=False)
    category = Column(String(100), default='Investigation', nullable=False)
    assets = Column(JSON, default=list, nullable=False)
    status = Column(String(30), default='New', index=True, nullable=False)
    assignee_id = Column(Integer, ForeignKey('soar_users.id'), nullable=False, index=True)
    acknowledged_at = Column(DateTime(timezone=True))
    resolved_at = Column(DateTime(timezone=True))
    resolution = Column(Text, default='', nullable=False)
    containment_confirmation = Column(Text, default='', nullable=False)

class IncidentEvent(Base):
    __tablename__ = 'soar_incident_events'
    id = Column(Integer, primary_key=True)
    incident_id = Column(Integer, ForeignKey('soar_incidents.id'), nullable=False, index=True)
    actor_id = Column(Integer, ForeignKey('soar_users.id'), nullable=False)
    content = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=now, nullable=False)

class Source(Base):
    __tablename__ = 'soar_intelligence_sources'
    name = Column(String(100), primary_key=True)

class Indicator(Timestamp, Base):
    __tablename__ = 'soar_indicators'
    id = Column(Integer, primary_key=True)
    value = Column(String(2048), unique=True, nullable=False)
    kind = Column(String(30), nullable=False, index=True)
    score = Column(Integer)
    confidence = Column(Integer)
    severity = Column(String(20), default='Unknown', nullable=False)
    tags = Column(JSON, default=list, nullable=False)
    source = Column(String(100), ForeignKey('soar_intelligence_sources.name'), nullable=False)
    expires_at = Column(DateTime(timezone=True))

class Enrichment(Base):
    __tablename__ = 'soar_enrichments'
    id = Column(Integer, primary_key=True)
    indicator_id = Column(Integer, ForeignKey('soar_indicators.id'), nullable=False, index=True)
    provider = Column(String(50), nullable=False)
    status = Column(String(30), nullable=False)
    data = Column(JSON, nullable=False)
    created_at = Column(DateTime(timezone=True), default=now, nullable=False)

class Alert(Timestamp, Base):
    __tablename__ = 'soar_alerts'
    id = Column(Integer, primary_key=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, default='', nullable=False)
    severity = Column(String(20), default='Medium', nullable=False, index=True)
    source = Column(String(100), nullable=False)
    external_id = Column(String(200))
    dedup_key = Column(String(64), unique=True, nullable=False)
    occurrences = Column(Integer, default=1, nullable=False)
    status = Column(String(30), default='New', nullable=False)
    incident_id = Column(Integer, ForeignKey('soar_incidents.id'), index=True)
    assignee_id = Column(Integer, ForeignKey('soar_users.id'), nullable=False)

class IncidentIndicator(Base):
    __tablename__ = 'soar_incident_indicators'
    incident_id = Column(Integer, ForeignKey('soar_incidents.id'), primary_key=True)
    indicator_id = Column(Integer, ForeignKey('soar_indicators.id'), primary_key=True)

class AlertIndicator(Base):
    __tablename__ = 'soar_alert_indicators'
    alert_id = Column(Integer, ForeignKey('soar_alerts.id'), primary_key=True)
    indicator_id = Column(Integer, ForeignKey('soar_indicators.id'), primary_key=True)

class Investigation(Base):
    __tablename__ = 'soar_investigations'
    id = Column(Integer, primary_key=True)
    incident_id = Column(Integer, ForeignKey('soar_incidents.id'), nullable=False, unique=True)
    created_at = Column(DateTime(timezone=True), default=now, nullable=False)

class Evidence(Timestamp, Base):
    __tablename__ = 'soar_evidence'
    id = Column(Integer, primary_key=True)
    incident_id = Column(Integer, ForeignKey('soar_incidents.id'), nullable=False, index=True)
    author_id = Column(Integer, ForeignKey('soar_users.id'), nullable=False)
    content = Column(Text, nullable=False)
    filename = Column(String(255))
    storage_key = Column(String(64))
    sha256 = Column(String(64))
    size = Column(Integer)

class Note(Timestamp, Base):
    __tablename__ = 'soar_notes'
    id = Column(Integer, primary_key=True)
    author_id = Column(Integer, ForeignKey('soar_users.id'), nullable=False)
    incident_id = Column(Integer, ForeignKey('soar_incidents.id'), index=True)
    alert_id = Column(Integer, ForeignKey('soar_alerts.id'), index=True)
    indicator_id = Column(Integer, ForeignKey('soar_indicators.id'), index=True)
    content = Column(Text, nullable=False)

class Integration(Timestamp, Base):
    __tablename__ = 'soar_integrations'
    id = Column(Integer, primary_key=True)
    provider = Column(String(50), unique=True, nullable=False)
    enabled = Column(Boolean, default=False, nullable=False)
    secret_cipher = Column(Text)
    config = Column(JSON, default=dict, nullable=False)
    health = Column(String(30), default='Not tested', nullable=False)
    last_error = Column(Text, default='', nullable=False)

class IntegrationLog(Base):
    __tablename__ = 'soar_integration_logs'
    id = Column(Integer, primary_key=True)
    integration_id = Column(Integer, ForeignKey('soar_integrations.id'), nullable=False)
    status = Column(String(30), nullable=False)
    message = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=now, nullable=False)

class Playbook(Timestamp, Base):
    __tablename__ = 'soar_playbooks'
    id = Column(Integer, primary_key=True)
    name = Column(String(150), nullable=False)
    description = Column(Text, default='', nullable=False)
    enabled = Column(Boolean, default=False, nullable=False)
    approved = Column(Boolean, default=False, nullable=False)
    version = Column(Integer, default=1, nullable=False)
    author_id = Column(Integer, ForeignKey('soar_users.id'), nullable=False)

class PlaybookVersion(Base):
    __tablename__ = 'soar_playbook_versions'
    __table_args__ = (UniqueConstraint('playbook_id', 'number'),)
    id = Column(Integer, primary_key=True)
    playbook_id = Column(Integer, ForeignKey('soar_playbooks.id'), nullable=False)
    number = Column(Integer, nullable=False)
    definition = Column(JSON, nullable=False)
    created_at = Column(DateTime(timezone=True), default=now, nullable=False)

class PlaybookNode(Base):
    __tablename__ = 'soar_playbook_nodes'
    version_id = Column(Integer, ForeignKey('soar_playbook_versions.id'), primary_key=True)
    node_id = Column(String(100), primary_key=True)
    kind = Column(String(40), nullable=False)
    config = Column(JSON, default=dict, nullable=False)

class PlaybookEdge(Base):
    __tablename__ = 'soar_playbook_edges'
    version_id = Column(Integer, ForeignKey('soar_playbook_versions.id'), primary_key=True)
    edge_id = Column(String(100), primary_key=True)
    source = Column(String(100), nullable=False)
    target = Column(String(100), nullable=False)
    branch = Column(String(10), default='', nullable=False)

class Execution(Timestamp, Base):
    __tablename__ = 'soar_executions'
    id = Column(Integer, primary_key=True)
    version_id = Column(Integer, ForeignKey('soar_playbook_versions.id'), nullable=False)
    actor_id = Column(Integer, ForeignKey('soar_users.id'), nullable=False)
    status = Column(String(30), default='Queued', nullable=False, index=True)
    dry_run = Column(Boolean, default=False, nullable=False)
    context = Column(JSON, default=dict, nullable=False)
    idempotency_key = Column(String(100), unique=True, nullable=False)
    error = Column(Text, default='', nullable=False)
    attempts = Column(Integer, default=0, nullable=False)

class Step(Timestamp, Base):
    __tablename__ = 'soar_execution_steps'
    __table_args__ = (UniqueConstraint('execution_id', 'node_id'),)
    id = Column(Integer, primary_key=True)
    execution_id = Column(Integer, ForeignKey('soar_executions.id'), nullable=False, index=True)
    node_id = Column(String(100), nullable=False)
    status = Column(String(30), nullable=False)
    result = Column(JSON, default=dict, nullable=False)

class Approval(Timestamp, Base):
    __tablename__ = 'soar_approvals'
    id = Column(Integer, primary_key=True)
    execution_id = Column(Integer, ForeignKey('soar_executions.id'), nullable=False)
    node_id = Column(String(100), nullable=False)
    status = Column(String(20), default='Pending', nullable=False)
    reviewer_id = Column(Integer, ForeignKey('soar_users.id'))
    reason = Column(Text, default='', nullable=False)

class Notification(Timestamp, Base):
    __tablename__ = 'soar_notifications'
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey('soar_users.id'), nullable=False, index=True)
    title = Column(String(200), nullable=False)
    content = Column(Text, nullable=False)
    read = Column(Boolean, default=False, nullable=False)
    link = Column(String(200), default='/app', nullable=False)

class Report(Timestamp, Base):
    __tablename__ = 'soar_reports'
    id = Column(Integer, primary_key=True)
    author_id = Column(Integer, ForeignKey('soar_users.id'), nullable=False)
    kind = Column(String(100), nullable=False)
    filters = Column(JSON, default=dict, nullable=False)

class Audit(Base):
    __tablename__ = 'soar_audit_logs'
    id = Column(Integer, primary_key=True)
    actor_id = Column(Integer, ForeignKey('soar_users.id'))
    action = Column(String(100), nullable=False)
    entity = Column(String(100), nullable=False)
    detail = Column(Text, default='', nullable=False)
    created_at = Column(DateTime(timezone=True), default=now, nullable=False, index=True)

class RateBucket(Base):
    __tablename__ = 'soar_rate_buckets'
    key = Column(String(200), primary_key=True)
    count = Column(Integer, nullable=False)
    window = Column(Integer, nullable=False)

def get_db():
    with Session() as db: yield db
