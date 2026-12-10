"""Create an explicitly configured administrator without production default credentials."""
import getpass
import sys
from pydantic import TypeAdapter,EmailStr
from sqlalchemy import select
from .db import Session,User,Role
from .security import hasher
def main():
    email=str(TypeAdapter(EmailStr).validate_python(sys.argv[1])).lower()
    password=getpass.getpass('Initial password (12+ characters): ')
    if len(password)<12 or password!=getpass.getpass('Confirm password: '): raise SystemExit('Password length/confirmation failed')
    with Session() as db:
        if db.scalar(select(User).where(User.email==email)): raise SystemExit('Account already exists; no password was changed')
        if not db.get(Role,'SUPER_ADMIN'): db.add(Role(name='SUPER_ADMIN'));db.flush()
        db.add(User(email=email,name='Administrator',role='SUPER_ADMIN',password_hash=hasher.hash(password),must_change=True));db.commit()
    print('Administrator created. Initial password change is required.')
if __name__=='__main__': main()
