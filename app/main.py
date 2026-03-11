from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.database import init_db
from app.routers import auth, threats, vulnerabilities, alerts

@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield

app = FastAPI(
    title="CyberSentinel — Threat Intelligence & Security Operations Platform",
    description="Enterprise cybersecurity platform with threat indicator management, CVE vulnerability tracking, AI-powered SOC alert analysis, and MITRE ATT&CK mapping.",
    version="1.0.0",
    lifespan=lifespan,
)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])
app.include_router(auth.router)
app.include_router(threats.router)
app.include_router(vulnerabilities.router)
app.include_router(alerts.router)

@app.get("/health")
async def health():
    return {"status": "healthy", "service": "CyberSentinel", "version": "1.0.0"}
