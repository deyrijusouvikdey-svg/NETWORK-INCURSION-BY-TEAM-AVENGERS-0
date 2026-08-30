from datetime import datetime
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field

class NetworkFlowInput(BaseModel):
    protocol: str = Field(default="TCP", description="Protocol type: TCP, UDP, ICMP")
    src_port: int = Field(default=49152, ge=0, le=65535, description="Source port (0-65535)")
    dst_port: int = Field(default=443, ge=0, le=65535, description="Destination port (0-65535)")
    flow_duration_ms: float = Field(default=120.5, ge=0, description="Flow duration in milliseconds")
    total_fwd_packets: int = Field(default=15, ge=0, description="Total forward packets")
    total_bwd_packets: int = Field(default=12, ge=0, description="Total backward packets")
    total_fwd_bytes: int = Field(default=3500, ge=0, description="Total forward bytes")
    total_bwd_bytes: int = Field(default=8200, ge=0, description="Total backward bytes")
    packet_rate_per_sec: float = Field(default=224.0, ge=0, description="Packets transmitted per second")
    byte_rate_per_sec: float = Field(default=97000.0, ge=0, description="Bytes transmitted per second")
    syn_flag_count: int = Field(default=1, ge=0, description="Count of SYN flags")
    ack_flag_count: int = Field(default=12, ge=0, description="Count of ACK flags")
    fin_flag_count: int = Field(default=1, ge=0, description="Count of FIN flags")
    rst_flag_count: int = Field(default=0, ge=0, description="Count of RST flags")
    avg_packet_size: float = Field(default=433.3, ge=0, description="Average packet size in bytes")
    connection_state_rate: float = Field(default=0.88, ge=0.0, le=1.0, description="Ratio of successful handshakes")

class ExplanationFactor(BaseModel):
    feature: str
    feature_name: str
    impact_score: float  # -1.0 to 1.0 (positive increases risk)
    observed_value: Any
    baseline_value: Any
    description: str

class RecommendationItem(BaseModel):
    priority: str  # Critical, High, Medium, Low, Info
    action: str
    rationale: str

class PredictionResponse(BaseModel):
    analysis_id: str
    prediction: str  # Normal, Suspicious, Malicious
    classification: str  # Normal Traffic, DoS / DDoS Flood, Port Scan, Brute Force, Botnet C2, Protocol Anomaly
    confidence: float  # 0.0 - 1.0 (e.g. 0.94)
    risk_score: float  # 0.0 - 100.0 (e.g. 82.5)
    risk_level: str  # LOW, MODERATE, HIGH, CRITICAL
    timestamp: str
    top_factors: List[ExplanationFactor]
    recommendations: List[RecommendationItem]
    raw_features: Dict[str, Any]
    automated_disclaimer: str = (
        "This result is an automated AI risk assessment and is intended to assist security analysts. "
        "It does not constitute a definitive or certified security audit. Human verification is recommended for high-risk alerts."
    )

class BatchItemResult(BaseModel):
    row_index: int
    prediction: str
    classification: str
    confidence: float
    risk_score: float
    risk_level: str
    dst_port: int
    protocol: str
    status: str

class BatchPredictionResponse(BaseModel):
    total_processed: int
    normal_count: int
    suspicious_count: int
    threat_count: int
    avg_risk_score: float
    filename: Optional[str] = None
    results: List[BatchItemResult]
    summary_message: str

class AnalysisRecordResponse(BaseModel):
    id: str
    user_id: Optional[str]
    source_type: str
    prediction: str
    classification: str
    confidence: float
    risk_score: float
    risk_level: str
    top_factors: Optional[List[Dict[str, Any]]] = None
    raw_features: Optional[Dict[str, Any]] = None
    created_at: datetime

    class Config:
        from_attributes = True

class DemoScenario(BaseModel):
    id: str
    name: str
    category: str
    description: str
    expected_outcome: str
    severity: str
    features: NetworkFlowInput
