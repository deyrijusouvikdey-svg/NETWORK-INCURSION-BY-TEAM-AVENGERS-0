import os
from typing import List
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    PROJECT_NAME: str = "SentinelAI"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api"
    
    # Security & Authentication
    SECRET_KEY: str = os.getenv("SECRET_KEY", "sentinelai-super-secure-production-jwt-key-2026-xyz987")
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24 * 7  # 7 days
    
    # Database
    # Default to SQLite for zero-config local startup, easily override with PostgreSQL DATABASE_URL
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL", 
        "sqlite:///./sentinelai.db"
    )
    
    # CORS
    BACKEND_CORS_ORIGINS: List[str] = [
        "http://localhost:3000",
        "http://localhost:5173",
        "http://localhost:5174",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:5174",
        "*"
    ]
    
    # ML Model Config
    MODEL_DIR: str = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ml")
    MODEL_PATH: str = os.path.join(MODEL_DIR, "model.joblib")
    METRICS_PATH: str = os.path.join(MODEL_DIR, "model_metrics.json")
    
    # Risk Score Thresholds
    RISK_LOW_MAX: int = 30
    RISK_MODERATE_MAX: int = 60
    RISK_HIGH_MAX: int = 80
    
    class Config:
        case_sensitive = True
        env_file = ".env"

settings = Settings()
