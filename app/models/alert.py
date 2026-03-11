import uuid
from datetime import datetime
from sqlalchemy import String, Text, JSON, DateTime, Boolean
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base

class SecurityAlert(Base):
    __tablename__ = "security_alerts"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    title: Mapped[str] = mapped_column(String, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String, default="MEDIUM")
    alert_type: Mapped[str] = mapped_column(String, nullable=False)      # intrusion/malware/data_exfil/bruteforce
    source_ip: Mapped[str] = mapped_column(String, nullable=True)
    destination_ip: Mapped[str] = mapped_column(String, nullable=True)
    affected_assets: Mapped[dict] = mapped_column(JSON, default=list)
    ioc_matches: Mapped[dict] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String, default="OPEN")          # OPEN/INVESTIGATING/RESOLVED/FALSE_POSITIVE
    ai_analysis: Mapped[str] = mapped_column(Text, nullable=True)
    mitre_tactics: Mapped[dict] = mapped_column(JSON, default=list)
    is_acknowledged: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    resolved_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
