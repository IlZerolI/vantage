import os
from pathlib import Path
from urllib.parse import urlparse

from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker, declarative_base

from .config import settings, BASE_DIR

database_url = settings.database_url
if database_url.startswith("sqlite:///") and not database_url.startswith("sqlite:////"):
    rel = database_url[len("sqlite:///"):]
    if not os.path.isabs(rel):
        database_url = "sqlite:///" + str((BASE_DIR / rel).resolve())

engine = create_engine(database_url, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def _migrate():
    try:
        with engine.connect() as conn:
            cols = [r[1] for r in conn.execute(text("PRAGMA table_info(scans)")).fetchall()]
            if "phase" not in cols:
                conn.execute(text("ALTER TABLE scans ADD COLUMN phase TEXT"))
                conn.commit()
            if "options_json" not in cols:
                conn.execute(text("ALTER TABLE scans ADD COLUMN options_json TEXT"))
                conn.commit()
            if "result_json" in cols:
                pass
    except Exception:
        pass


def init_db():
    from . import models  # noqa
    Base.metadata.create_all(bind=engine)
    _migrate()
