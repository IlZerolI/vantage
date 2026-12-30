from sqlalchemy import Column, Integer, String, Text, DateTime
from datetime import datetime
from .db import Base


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    domain = Column(String, index=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    status = Column(String, default="done", nullable=False)
    phase = Column(String, default="", nullable=True)
    result_json = Column(Text, nullable=False, default="{}")
    options_json = Column(Text, nullable=True, default=None)
