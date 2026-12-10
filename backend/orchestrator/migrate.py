"""Explicit migration command for the isolated SOAR schema."""
from alembic.config import Config
from alembic import command
from pathlib import Path
def upgrade():
    config=Config();config.set_main_option('script_location',str(Path(__file__).parent/'migrations'))
    command.upgrade(config,'head')
if __name__=='__main__': upgrade()
