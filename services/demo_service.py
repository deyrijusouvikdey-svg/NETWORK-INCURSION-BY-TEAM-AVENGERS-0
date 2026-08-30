from typing import List
from app.schemas.analysis import DemoScenario, NetworkFlowInput

DEMO_SCENARIOS: List[DemoScenario] = [
    DemoScenario(
        id="scenario-normal-web",
        name="Benign HTTPS Web Traffic",
        category="Normal",
        description="Standard encrypted web session over TLS 1.3 / Port 443 with balanced forward/backward exchange and healthy 3-way handshake.",
        expected_outcome="Normal Traffic (Risk: Low < 25/100)",
        severity="LOW",
        features=NetworkFlowInput(
            protocol="TCP",
            src_port=52144,
            dst_port=443,
            flow_duration_ms=280.0,
            total_fwd_packets=18,
            total_bwd_packets=22,
            total_fwd_bytes=4200,
            total_bwd_bytes=18500,
            packet_rate_per_sec=142.8,
            byte_rate_per_sec=81071.0,
            syn_flag_count=1,
            ack_flag_count=21,
            fin_flag_count=1,
            rst_flag_count=0,
            avg_packet_size=567.5,
            connection_state_rate=0.98
        )
    ),
    DemoScenario(
        id="scenario-ddos-syn",
        name="Volumetric SYN Flood (DDoS)",
        category="DDoS",
        description="Massive flood of half-open TCP SYN requests designed to exhaust server socket connection tables without completing handshakes.",
        expected_outcome="DoS / DDoS Flood (Risk: Critical > 90/100)",
        severity="CRITICAL",
        features=NetworkFlowInput(
            protocol="TCP",
            src_port=49812,
            dst_port=80,
            flow_duration_ms=1200.0,
            total_fwd_packets=14500,
            total_bwd_packets=12,
            total_fwd_bytes=870000,
            total_bwd_bytes=720,
            packet_rate_per_sec=12093.3,
            byte_rate_per_sec=725600.0,
            syn_flag_count=14400,
            ack_flag_count=12,
            fin_flag_count=0,
            rst_flag_count=8,
            avg_packet_size=60.0,
            connection_state_rate=0.01
        )
    ),
    DemoScenario(
        id="scenario-nmap-scan",
        name="Stealth TCP SYN Port Reconnaissance",
        category="Port Scan",
        description="Rapid sequential destination port probing from an unauthorized external IP to identify exposed listening services.",
        expected_outcome="Port Scan (Risk: High ~70/100)",
        severity="HIGH",
        features=NetworkFlowInput(
            protocol="TCP",
            src_port=58911,
            dst_port=1433,
            flow_duration_ms=15.0,
            total_fwd_packets=2,
            total_bwd_packets=0,
            total_fwd_bytes=104,
            total_bwd_bytes=0,
            packet_rate_per_sec=133.3,
            byte_rate_per_sec=6933.0,
            syn_flag_count=2,
            ack_flag_count=0,
            fin_flag_count=0,
            rst_flag_count=1,
            avg_packet_size=52.0,
            connection_state_rate=0.05
        )
    ),
    DemoScenario(
        id="scenario-ssh-brute",
        name="Automated SSH Credential Brute-Force",
        category="Brute Force",
        description="Repeated credential stuffing and dictionary attack targeting Secure Shell (Port 22) with abnormal RST teardown rates.",
        expected_outcome="Brute Force Attempt (Risk: High ~80/100)",
        severity="HIGH",
        features=NetworkFlowInput(
            protocol="TCP",
            src_port=41203,
            dst_port=22,
            flow_duration_ms=750.0,
            total_fwd_packets=180,
            total_bwd_packets=165,
            total_fwd_bytes=24000,
            total_bwd_bytes=21000,
            packet_rate_per_sec=460.0,
            byte_rate_per_sec=60000.0,
            syn_flag_count=28,
            ack_flag_count=140,
            fin_flag_count=12,
            rst_flag_count=24,
            avg_packet_size=130.4,
            connection_state_rate=0.32
        )
    ),
    DemoScenario(
        id="scenario-botnet-c2",
        name="Mirai-like Botnet C2 Beaconing",
        category="Botnet",
        description="Periodic lightweight beacon communication to an external Command & Control server over high non-standard port 6667.",
        expected_outcome="Botnet / C2 Beaconing (Risk: Critical ~86/100)",
        severity="CRITICAL",
        features=NetworkFlowInput(
            protocol="TCP",
            src_port=53190,
            dst_port=6667,
            flow_duration_ms=1450.0,
            total_fwd_packets=14,
            total_bwd_packets=10,
            total_fwd_bytes=1120,
            total_bwd_bytes=890,
            packet_rate_per_sec=16.5,
            byte_rate_per_sec=1386.0,
            syn_flag_count=1,
            ack_flag_count=10,
            fin_flag_count=0,
            rst_flag_count=0,
            avg_packet_size=83.7,
            connection_state_rate=0.90
        )
    ),
    DemoScenario(
        id="scenario-protocol-anomaly",
        name="Malformed TCP Flags & Buffer Anomaly",
        category="Anomaly",
        description="Unusual packet flag state (SYN + FIN + RST simultaneously set) combined with oversized initial packet headers violating RFC 793.",
        expected_outcome="Protocol Anomaly (Risk: Moderate ~55/100)",
        severity="MODERATE",
        features=NetworkFlowInput(
            protocol="TCP",
            src_port=80,
            dst_port=1024,
            flow_duration_ms=65.0,
            total_fwd_packets=5,
            total_bwd_packets=1,
            total_fwd_bytes=7800,
            total_bwd_bytes=40,
            packet_rate_per_sec=92.3,
            byte_rate_per_sec=120615.0,
            syn_flag_count=4,
            ack_flag_count=1,
            fin_flag_count=3,
            rst_flag_count=3,
            avg_packet_size=1306.6,
            connection_state_rate=0.20
        )
    )
]

def get_demo_scenarios() -> List[DemoScenario]:
    return DEMO_SCENARIOS

def get_scenario_by_id(scenario_id: str) -> DemoScenario:
    for s in DEMO_SCENARIOS:
        if s.id == scenario_id:
            return s
    return DEMO_SCENARIOS[0]
