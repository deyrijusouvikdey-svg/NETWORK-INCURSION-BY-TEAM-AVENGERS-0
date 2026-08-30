from datetime import datetime
from typing import Optional, List, Dict, Any
from sqlalchemy.orm import Session
from app.models.database_models import Alert, Analysis, User
from app.schemas.alert import AlertSummary

class AlertService:
    @staticmethod
    def create_alert_from_analysis(
        db: Session,
        analysis: Analysis,
        user_id: Optional[str] = None
    ) -> Optional[Alert]:
        """
        Evaluates an analysis result and automatically logs a security alert
        if the risk level or classification indicates an active threat.
        """
        if analysis.risk_level not in ["MODERATE", "HIGH", "CRITICAL"] and analysis.prediction == "Normal":
            return None
            
        severity_map = {
            "CRITICAL": "CRITICAL",
            "HIGH": "HIGH",
            "MODERATE": "MEDIUM",
            "LOW": "LOW"
        }
        severity = severity_map.get(analysis.risk_level, "MEDIUM")
        
        # Build contextual title & message
        title = f"{analysis.classification} Detected (Risk: {analysis.risk_score:.0f}/100)"
        message = (
            f"AI classification flagged flow as {analysis.classification} with {analysis.confidence * 100:.1f}% confidence. "
            f"Risk Level evaluated as {analysis.risk_level}. Immediate review recommended."
        )
        
        recommendation = "Review feature deviations and execute mitigation protocol."
        
        alert = Alert(
            analysis_id=analysis.id,
            user_id=user_id,
            title=title,
            message=message,
            severity=severity,
            status="NEW",
            recommendation=recommendation,
            created_at=datetime.utcnow()
        )
        db.add(alert)
        db.commit()
        db.refresh(alert)
        return alert

    @staticmethod
    def get_alert_summary(db: Session) -> AlertSummary:
        alerts = db.query(Alert).all()
        total = len(alerts)
        
        new_c = sum(1 for a in alerts if a.status == "NEW")
        in_review_c = sum(1 for a in alerts if a.status == "IN_REVIEW")
        resolved_c = sum(1 for a in alerts if a.status == "RESOLVED")
        
        crit_c = sum(1 for a in alerts if a.severity == "CRITICAL")
        high_c = sum(1 for a in alerts if a.severity == "HIGH")
        med_c = sum(1 for a in alerts if a.severity == "MEDIUM")
        low_c = sum(1 for a in alerts if a.severity == "LOW")
        
        return AlertSummary(
            total_alerts=total,
            new_alerts=new_c,
            in_review_alerts=in_review_c,
            resolved_alerts=resolved_c,
            critical_alerts=crit_c,
            high_alerts=high_c,
            medium_alerts=med_c,
            low_alerts=low_c
        )

alert_service = AlertService()
