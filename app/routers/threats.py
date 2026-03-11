from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.database import get_db
from app.models.threat import ThreatIndicator
from app.core.dependencies import get_current_user
from app.services.threat_intelligence_service import enrich_indicator
from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime

router = APIRouter(prefix="/api/v1/threats", tags=["Threat Intelligence"])

class ThreatCreate(BaseModel):
    value: str
    indicator_type: Optional[str] = None
    threat_type: Optional[str] = None
    source: Optional[str] = None
    description: Optional[str] = None
    geo_country: Optional[str] = None
    tags: List[str] = []

@router.post("/indicators", status_code=201)
async def create_indicator(req: ThreatCreate, db: AsyncSession = Depends(get_db),
                           user=Depends(get_current_user)):
    enriched = enrich_indicator(req.model_dump())
    indicator = ThreatIndicator(
        value=enriched["value"],
        indicator_type=enriched["indicator_type"],
        threat_type=enriched.get("threat_type"),
        severity=enriched["severity"],
        confidence_score=enriched["confidence_score"],
        source=enriched.get("source"),
        description=enriched.get("description"),
        geo_country=enriched.get("geo_country"),
        tags=enriched.get("tags", []),
        raw_data=enriched,
    )
    db.add(indicator)
    await db.commit()
    await db.refresh(indicator)
    return {
        "id": indicator.id,
        "value": indicator.value,
        "indicator_type": indicator.indicator_type,
        "threat_type": indicator.threat_type,
        "severity": indicator.severity,
        "confidence_score": indicator.confidence_score,
        "mitre_tactics": enriched.get("mitre_tactics", []),
        "source": indicator.source,
    }

@router.get("/indicators")
async def list_indicators(severity: Optional[str] = None, db: AsyncSession = Depends(get_db),
                          user=Depends(get_current_user)):
    q = select(ThreatIndicator).where(ThreatIndicator.is_active == True)
    if severity:
        q = q.where(ThreatIndicator.severity == severity.upper())
    indicators = (await db.execute(q.order_by(ThreatIndicator.confidence_score.desc()))).scalars().all()
    return [{"id": i.id, "value": i.value, "indicator_type": i.indicator_type,
             "threat_type": i.threat_type, "severity": i.severity,
             "confidence_score": i.confidence_score, "source": i.source} for i in indicators]

@router.get("/indicators/{indicator_id}")
async def get_indicator(indicator_id: str, db: AsyncSession = Depends(get_db),
                        user=Depends(get_current_user)):
    indicator = (await db.execute(select(ThreatIndicator).where(ThreatIndicator.id == indicator_id))).scalar_one_or_none()
    if not indicator:
        raise HTTPException(status_code=404, detail="Indicator not found")
    return indicator

@router.post("/indicators/lookup")
async def lookup_indicator(body: dict, db: AsyncSession = Depends(get_db),
                           user=Depends(get_current_user)):
    value = body.get("value", "")
    indicator = (await db.execute(select(ThreatIndicator).where(ThreatIndicator.value == value))).scalar_one_or_none()
    if indicator:
        return {"found": True, "severity": indicator.severity, "threat_type": indicator.threat_type,
                "confidence_score": indicator.confidence_score, "source": indicator.source}
    enriched = enrich_indicator({"value": value})
    return {"found": False, "auto_classified": True, **enriched}
