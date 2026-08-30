from typing import Dict, Any, List, Tuple
from app.schemas.analysis import RecommendationItem

class RiskService:
    # Baseline severity score weights per classification
    CLASS_BASE_SEVERITY = {
        "Normal Traffic": 12.0,
        "Protocol Anomaly": 48.0,
        "Port Scan": 68.0,
        "Brute Force Attempt": 76.0,
        "Botnet / C2 Beaconing": 84.0,
        "DoS / DDoS Flood": 94.0
    }

    # Recommended mitigation protocols per threat type
    RECOMMENDATIONS_MAP = {
        "Normal Traffic": [
            RecommendationItem(
                priority="Info",
                action="Maintain Continuous Flow Monitoring",
                rationale="Telemetry matches baseline profiles. No active intervention necessary."
            ),
            RecommendationItem(
                priority="Info",
                action="Periodic Baseline Calibration",
                rationale="Ensure seasonal traffic variances are incorporated into statistical normal bounds."
            )
        ],
        "Port Scan": [
            RecommendationItem(
                priority="High",
                action="Temporary IP Quarantine / Rate-Limiting",
                rationale="Apply dynamic firewall rule to throttle connection rate from source IP to prevent topology mapping."
            ),
            RecommendationItem(
                priority="Medium",
                action="Inspect Unused Listening Ports",
                rationale="Verify that inactive services are closed and stealth mode is enabled on boundary firewalls."
            ),
            RecommendationItem(
                priority="Medium",
                action="Enable Port Knocking / Honeypot Traps",
                rationale="Route unauthorized probe attempts to low-interaction honeypots to capture attacker TTPs."
            )
        ],
        "DoS / DDoS Flood": [
            RecommendationItem(
                priority="Critical",
                action="Trigger Upstream DDoS Mitigation & Scrubbing",
                rationale="Activate BGP Anycast routing or cloud scrubbing center to absorb volumetric traffic before edge saturation."
            ),
            RecommendationItem(
                priority="Critical",
                action="Enable SYN Proxy & Cookie Handshakes",
                rationale="Mitigate half-open connection exhaustion at the stateful firewall layer."
            ),
            RecommendationItem(
                priority="High",
                action="Apply Destination Rate Policing",
                rationale="Enforce strict bandwidth caps per protocol at ingress border routers."
            )
        ],
        "Brute Force Attempt": [
            RecommendationItem(
                priority="High",
                action="Enforce Account Lockout & Fail2ban Jails",
                rationale="Block source IP address after 5 consecutive failed authentication handshakes."
            ),
            RecommendationItem(
                priority="High",
                action="Enforce Multi-Factor Authentication (MFA)",
                rationale="Ensure administrative services (SSH, RDP, DB) require cryptographic hardware or TOTP auth."
            ),
            RecommendationItem(
                priority="Medium",
                action="Relocate Management Services behind Zero-Trust VPN",
                rationale="Remove public internet exposure for ports 22, 3389, and database ports."
            )
        ],
        "Botnet / C2 Beaconing": [
            RecommendationItem(
                priority="Critical",
                action="Isolate Host from Internal Subnet (VLAN Quarantine)",
                rationale="Prevent lateral movement across internal subnets while retaining host memory for forensics."
            ),
            RecommendationItem(
                priority="Critical",
                action="Sinkhole C2 Domain & Terminate Active Sockets",
                rationale="Null-route command & control endpoints at internal DNS resolvers and boundary firewalls."
            ),
            RecommendationItem(
                priority="High",
                action="Initiate Endpoint EDR Deep Scan",
                rationale="Identify dropped payloads, persistence registry keys, or hijacked parent processes."
            )
        ],
        "Protocol Anomaly": [
            RecommendationItem(
                priority="Medium",
                action="Enable Strict RFC Protocol Validation",
                rationale="Configure deep packet inspection (DPI) to drop non-standard flag combinations or malformed headers."
            ),
            RecommendationItem(
                priority="Medium",
                action="Capture Full Packet Flow (PCAP)",
                rationale="Store raw packet dump for protocol fuzzing and vulnerability analysis."
            )
        ]
    }

    @classmethod
    def calculate_risk(
        cls, 
        classification: str, 
        confidence: float, 
        raw_data: Dict[str, Any]
    ) -> Tuple[float, str, List[RecommendationItem]]:
        """
        Calculates a deterministic risk score between 0 and 100 based on:
        1. Base class severity
        2. Prediction confidence
        3. Threshold multipliers for extreme volumetric or malicious patterns
        """
        base_score = cls.CLASS_BASE_SEVERITY.get(classification, 50.0)
        
        # Confidence adjustment: higher confidence pulls score toward class target
        if classification == "Normal Traffic":
            # For normal traffic, higher confidence reduces risk score
            calculated_score = base_score * (1.0 - (confidence * 0.45))
        else:
            # For threat classes, higher confidence increases score
            calculated_score = base_score * (0.80 + (confidence * 0.25))
            
        # Volumetric & flag anomaly modifiers
        pkt_rate = float(raw_data.get("packet_rate_per_sec", 0))
        syn_count = int(raw_data.get("syn_flag_count", 0))
        rst_count = int(raw_data.get("rst_flag_count", 0))
        
        if pkt_rate > 5000.0 and classification != "Normal Traffic":
            calculated_score += 5.0
        if syn_count > 50:
            calculated_score += 4.0
        if rst_count > 10:
            calculated_score += 3.0
            
        # Normalize to 0.0 - 100.0
        risk_score = round(max(0.0, min(100.0, calculated_score)), 1)
        
        # Determine risk level
        if risk_score <= 30.0:
            risk_level = "LOW"
        elif risk_score <= 60.0:
            risk_level = "MODERATE"
        elif risk_score <= 80.0:
            risk_level = "HIGH"
        else:
            risk_level = "CRITICAL"
            
        recommendations = cls.RECOMMENDATIONS_MAP.get(
            classification, 
            cls.RECOMMENDATIONS_MAP["Normal Traffic"]
        )
        
        return risk_score, risk_level, recommendations

risk_service = RiskService()
