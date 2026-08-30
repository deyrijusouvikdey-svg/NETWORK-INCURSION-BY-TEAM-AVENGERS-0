from typing import List, Dict, Any, Optional
from pydantic import BaseModel

class MetricCard(BaseModel):
    title: str
    value: Any
    change_pct: Optional[float] = None
    trend: Optional[str] = "up"  # up, down, neutral
    status: str = "normal"  # normal, warning, danger, success

class TrafficTrendPoint(BaseModel):
    time: str
    normal: int
    suspicious: int
    threat: int
    total: int

class ThreatDistributionItem(BaseModel):
    category: str
    count: int
    percentage: float
    color: str

class RiskDistributionItem(BaseModel):
    range_label: str
    count: int
    level: str

class SecurityScoreOverview(BaseModel):
    security_score: int  # 0 - 100 (Higher is safer, e.g. 100 - avg_risk_score)
    risk_score: int  # 0 - 100 (Lower is safer)
    status: str  # SECURE, ELEVATED RISK, HIGH RISK, CRITICAL THREAT
    grade: str  # A+, A, B, C, D, F
    risk_level: str

class DashboardSummaryResponse(BaseModel):
    total_traffic_analysed: int
    normal_traffic_count: int
    suspicious_count: int
    threats_detected_count: int
    average_risk_score: float
    security_score: SecurityScoreOverview
    traffic_trends: List[TrafficTrendPoint]
    threat_distribution: List[ThreatDistributionItem]
    risk_distribution: List[RiskDistributionItem]
    recent_alerts: List[Dict[str, Any]]
    recent_analyses: List[Dict[str, Any]]
