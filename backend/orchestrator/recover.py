"""Recover abandoned executions after a stopped worker; never silently replay external actions."""
from datetime import timedelta
from sqlalchemy import select
from .db import Session,Execution,Audit,now
def recover():
    with Session() as db:
        rows=db.scalars(select(Execution).where(Execution.status=='Running',Execution.updated_at<now()-timedelta(minutes=3))).all()
        for row in rows:
            row.status='Failed';row.error='Worker lease expired. Review any external action before retrying from the last checkpoint.'
            db.add(Audit(action='execution.recovered',entity='execution:'+str(row.id),detail='Abandoned run marked failed; manual retry required'))
        db.commit()
        print('Abandoned executions marked for review:',len(rows))
if __name__=='__main__': recover()
