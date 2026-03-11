import uuid
from datetime import datetime
from sqlalchemy import String, Text, Float, Integer, JSON, DateTime, Boolean
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base

class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    indicator_type: Mapped[str] = mapped_column(String, nullable=False)  # ip, domain, hash, url, email
    value: Mapped[str] = mapped_column(String, nullable=False, index=True)
    threat_type: Mapped[str] = mapped_column(String, nullable=True)      # malware, phishing, c2, ransomware
    severity: Mapped[str] = mapped_column(String, default="MEDIUM")      # LOW/MEDIUM/HIGH/CRITICAL
    confidence_score: Mapped[float] = mapped_column(Float, default=50.0) # 0-100
    source: Mapped[str] = mapped_column(String, nullable=True)
    tags: Mapped[dict] = mapped_column(JSON, default=list)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    geo_country: Mapped[str] = mapped_column(String, nullable=True)
    asn: Mapped[str] = mapped_column(String, nullable=True)
    description: Mapped[str] = mapped_column(Text, nullable=True)
    raw_data: Mapped[dict] = mapped_column(JSON, default=dict)
