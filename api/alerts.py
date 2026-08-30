from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.database.session import get_db
from app.models.database_models import Alert
from app.schemas.alert import AlertResponse, AlertUpdateStatus, AlertSummary
from app.services.alert_service import alert_service

router = APIRouter(prefix="/alerts", tags=["Alerts"])

@router.get("", response_model=List[AlertResponse])
def list_alerts(
    severity: Optional[str] = Query(None, description="Filter by severity: LOW, MEDIUM, HIGH, CRITICAL"),
    status: Optional[str] = Query(None, description="Filter by status: NEW, IN_REVIEW, RESOLVED, DISMISSED"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db)
):
    query = db.query(Alert)
    if severity:
        query = query.filter(Alert.severity == severity.upper())
    if status:
        query = query.filter(Alert.status == status.upper())
        
    alerts = query.order_by(desc(Alert.created_at)).offset(offset).limit(limit).all()
    return alerts

@router.get("/summary", response_model=AlertSummary)
def get_alerts_summary(db: Session = Depends(get_db)):
    return alert_service.get_alert_summary(db)

@router.put("/{alert_id}/status", response_model=AlertResponse)
def update_alert_status(
    alert_id: str,
    status_update: AlertUpdateStatus,
    db: Session = Depends(get_db)
):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert record not found")
        
    valid_statuses = ["NEW", "IN_REVIEW", "RESOLVED", "DISMISSED"]
    new_status = status_update.status.upper()
    if new_status not in valid_statuses:
        raise HTTPException(status_code=400, detail=f"Invalid status. Must be one of {valid_statuses}")
        
    alert.status = new_status
    db.commit()
    db.refresh(alert)
    return alert
