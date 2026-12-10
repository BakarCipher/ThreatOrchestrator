"""Explicit retention command: remove expired sessions/reset links, old notifications/logs.
Case evidence, incident events and audits are preserved for custody review.
"""
from datetime import timedelta
from sqlalchemy import delete
from .db import *
from .config import settings
def prune():
    with Session() as db:
        db.execute(delete(LoginSession).where(LoginSession.expires_at<now()))
        db.execute(delete(ResetToken).where(ResetToken.expires_at<now()))
        for model in (Notification,IntegrationLog): db.execute(delete(model).where(model.created_at<now()-timedelta(days=settings.retention_days)))
        db.commit()
if __name__=='__main__': prune()
