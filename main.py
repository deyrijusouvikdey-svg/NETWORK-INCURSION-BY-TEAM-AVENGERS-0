from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager

from app.core.config import settings
from app.database.session import engine, Base, SessionLocal
from app.models.database_models import User, Analysis, Alert
from app.core.security import get_password_hash
from app.services.ml_service import ml_service
from app.services.demo_service import DEMO_SCENARIOS
from app.services.risk_service import risk_service

# Routers
from app.api.auth import router as auth_router
from app.api.analysis import router as analysis_router
from app.api.dashboard import router as dashboard_router
from app.api.alerts import router as alerts_router
from app.api.model_info import router as model_router

def seed_initial_data():
    db = SessionLocal()
    try:
        # 1. Seed demo user if no users exist
        user_count = db.query(User).count()
        if user_count == 0:
            demo_user = User(
                name="Security Analyst",
                email="admin@sentinelai.io",
                password_hash=get_password_hash("Sentinel@2026"),
                role="admin",
                organization="Cyber Command HQ"
            )
            db.add(demo_user)
            db.commit()
            db.refresh(demo_user)
            print("[SEED] Seeded default analyst user: admin@sentinelai.io / Sentinel@2026")
            
            # 2. Seed initial demo analyses so dashboard has realistic baseline metrics
            for scenario in DEMO_SCENARIOS:
                raw_dict = scenario.features.model_dump()
                pred, classification, conf, top_factors = ml_service.predict(raw_dict)
                risk_s, risk_l, _ = risk_service.calculate_risk(classification, conf, raw_dict)
                
                analysis_rec = Analysis(
                    user_id=demo_user.id,
                    source_type="demo",
                    prediction=pred,
                    classification=classification,
                    confidence=conf,
                    risk_score=risk_s,
                    risk_level=risk_l,
                    raw_features=raw_dict,
                    top_factors=top_factors
                )
                db.add(analysis_rec)
                db.commit()
                db.refresh(analysis_rec)
                
                if risk_l in ["HIGH", "CRITICAL"]:
                    alert = Alert(
                        analysis_id=analysis_rec.id,
                        user_id=demo_user.id,
                        title=f"{classification} Detected",
                        message=f"Autonomous signature detected {classification} with {conf * 100:.1f}% confidence.",
                        severity=risk_l,
                        status="NEW",
                        recommendation="Isolate target host and verify ingress firewall rules."
                    )
                    db.add(alert)
                    db.commit()
            print("[SEED] Seeded baseline telemetry analyses and threat alerts.")
    except Exception as e:
        print(f"Seed warning: {e}")
    finally:
        db.close()

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize DB tables
    Base.metadata.create_all(bind=engine)
    # Ensure ML model is loaded/trained
    ml_service.load_or_train()
    # Seed initial demo data
    seed_initial_data()
    yield

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Enterprise AI-Powered Network Intrusion Detection System (NIDS) API",
    lifespan=lifespan
)

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register API routes
app.include_router(auth_router, prefix=settings.API_V1_STR)
app.include_router(analysis_router, prefix=settings.API_V1_STR)
app.include_router(dashboard_router, prefix=settings.API_V1_STR)
app.include_router(alerts_router, prefix=settings.API_V1_STR)
app.include_router(model_router, prefix=settings.API_V1_STR)

@app.get("/")
def root():
    return {
        "system": "SentinelAI - AI-Powered Network Intrusion Detection System",
        "status": "OPERATIONAL",
        "version": settings.VERSION,
        "docs_url": "/docs"
    }

@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "model_loaded": ml_service.model is not None,
        "model_name": ml_service.metrics.get("model_name", "RandomForestClassifier") if ml_service.metrics else "Ready"
    }
