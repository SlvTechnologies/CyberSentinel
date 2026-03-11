from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.database import get_db
from app.models.vulnerability import Vulnerability
from app.core.dependencies import get_current_user
from app.services.threat_intelligence_service import score_vulnerability
from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime

router = APIRouter(prefix="/api/v1/vulnerabilities", tags=["Vulnerability Management"])

class VulnCreate(BaseModel):
    cve_id: str
    title: str
    description: Optional[str] = None
    cvss_score: float
    cvss_vector: Optional[str] = None
    affected_products: List[str] = []
    exploit_available: bool = False
    patch_available: bool = False
    published_date: Optional[datetime] = None
    references: List[str] = []

@router.post("", status_code=201)
async def create_vulnerability(req: VulnCreate, db: AsyncSession = Depends(get_db),
                               user=Depends(get_current_user)):
    existing = (await db.execute(select(Vulnerability).where(Vulnerability.cve_id == req.cve_id))).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=409, detail="CVE already exists")
    scored = score_vulnerability(req.cvss_score, req.exploit_available, req.patch_available)
    vuln = Vulnerability(
        cve_id=req.cve_id, title=req.title, description=req.description,
        cvss_score=req.cvss_score, cvss_vector=req.cvss_vector,
        severity=scored["severity"], affected_products=req.affected_products,
        exploit_available=req.exploit_available, patch_available=req.patch_available,
        published_date=req.published_date, references=req.references,
    )
    db.add(vuln)
    await db.commit()
    await db.refresh(vuln)
    return {"id": vuln.id, "cve_id": vuln.cve_id, "title": vuln.title,
            "cvss_score": vuln.cvss_score, "severity": vuln.severity,
            "priority": scored["priority"], "exploit_available": vuln.exploit_available}

@router.get("")
async def list_vulnerabilities(severity: Optional[str] = None, exploit_only: bool = False,
                               db: AsyncSession = Depends(get_db), user=Depends(get_current_user)):
    q = select(Vulnerability)
    if severity:
        q = q.where(Vulnerability.severity == severity.upper())
    if exploit_only:
        q = q.where(Vulnerability.exploit_available == True)
    vulns = (await db.execute(q.order_by(Vulnerability.cvss_score.desc()))).scalars().all()
    return [{"id": v.id, "cve_id": v.cve_id, "title": v.title, "cvss_score": v.cvss_score,
             "severity": v.severity, "exploit_available": v.exploit_available,
             "patch_available": v.patch_available} for v in vulns]

@router.get("/{vuln_id}")
async def get_vulnerability(vuln_id: str, db: AsyncSession = Depends(get_db),
                            user=Depends(get_current_user)):
    vuln = (await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))).scalar_one_or_none()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    scored = score_vulnerability(vuln.cvss_score, vuln.exploit_available, vuln.patch_available)
    return {**vuln.__dict__, **scored}
