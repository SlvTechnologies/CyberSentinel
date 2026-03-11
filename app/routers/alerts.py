from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.database import get_db
from app.models.alert import SecurityAlert
from app.core.dependencies import get_current_user
from app.core.config import settings
from app.services.threat_intelligence_service import analyze_alert_with_ai
from pydantic import BaseModel
from typing import Optional, List

router = APIRouter(prefix="/api/v1/alerts", tags=["Security Alerts"])

class AlertCreate(BaseModel):
    title: str
    description: Optional[str] = None
    alert_type: str  # intrusion/malware/data_exfil/bruteforce
    severity: str = "MEDIUM"
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    affected_assets: List[str] = []
    ioc_matches: List[str] = []

@router.post("", status_code=201)
async def create_alert(req: AlertCreate, db: AsyncSession = Depends(get_db),
                       user=Depends(get_current_user)):
    ai_analysis = await analyze_alert_with_ai(req.model_dump(), settings.ANTHROPIC_API_KEY)
    alert = SecurityAlert(
        title=req.title, description=req.description, severity=req.severity,
        alert_type=req.alert_type, source_ip=req.source_ip,
        destination_ip=req.destination_ip, affected_assets=req.affected_assets,
        ioc_matches=req.ioc_matches, ai_analysis=ai_analysis,
        mitre_tactics=[], status="OPEN",
    )
    db.add(alert)
    await db.commit()
    await db.refresh(alert)
    return {"id": alert.id, "title": alert.title, "severity": alert.severity,
            "status": alert.status, "ai_analysis": alert.ai_analysis,
            "alert_type": alert.alert_type}

@router.get("")
async def list_alerts(status: Optional[str] = None, severity: Optional[str] = None,
                      db: AsyncSession = Depends(get_db), user=Depends(get_current_user)):
    q = select(SecurityAlert)
    if status:
        q = q.where(SecurityAlert.status == status.upper())
    if severity:
        q = q.where(SecurityAlert.severity == severity.upper())
    alerts = (await db.execute(q.order_by(SecurityAlert.created_at.desc()))).scalars().all()
    return [{"id": a.id, "title": a.title, "severity": a.severity, "alert_type": a.alert_type,
             "status": a.status, "source_ip": a.source_ip, "created_at": a.created_at} for a in alerts]

@router.patch("/{alert_id}/status")
async def update_alert_status(alert_id: str, body: dict, db: AsyncSession = Depends(get_db),
                              user=Depends(get_current_user)):
    alert = (await db.execute(select(SecurityAlert).where(SecurityAlert.id == alert_id))).scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = body.get("status", alert.status).upper()
    if alert.status == "RESOLVED":
        from datetime import datetime
        alert.resolved_at = datetime.utcnow()
    await db.commit()
    return {"id": alert.id, "status": alert.status}
