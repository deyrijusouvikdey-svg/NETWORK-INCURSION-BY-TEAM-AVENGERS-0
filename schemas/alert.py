from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel

class AlertBase(BaseModel):
    title: str
    message: str
    severity: str
    status: str = "NEW"
    recommendation: Optional[str] = None

class AlertCreate(AlertBase):
    analysis_id: Optional[str] = None
    user_id: Optional[str] = None

class AlertUpdateStatus(BaseModel):
    status: str  # NEW, IN_REVIEW, RESOLVED, DISMISSED

class AlertResponse(AlertBase):
    id: str
    analysis_id: Optional[str] = None
    user_id: Optional[str] = None
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True

class AlertSummary(BaseModel):
    total_alerts: int
    new_alerts: int
    in_review_alerts: int
    resolved_alerts: int
    critical_alerts: int
    high_alerts: int
    medium_alerts: int
    low_alerts: int
