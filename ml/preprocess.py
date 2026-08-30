import numpy as np
import pandas as pd
from typing import Dict, Any, List, Tuple

FEATURE_COLUMNS = [
    "protocol",
    "src_port",
    "dst_port",
    "flow_duration_ms",
    "total_fwd_packets",
    "total_bwd_packets",
    "total_fwd_bytes",
    "total_bwd_bytes",
    "packet_rate_per_sec",
    "byte_rate_per_sec",
    "syn_flag_count",
    "ack_flag_count",
    "fin_flag_count",
    "rst_flag_count",
    "avg_packet_size",
    "connection_state_rate",
]

NUMERIC_FEATURES = [
    "src_port",
    "dst_port",
    "flow_duration_ms",
    "total_fwd_packets",
    "total_bwd_packets",
    "total_fwd_bytes",
    "total_bwd_bytes",
    "packet_rate_per_sec",
    "byte_rate_per_sec",
    "syn_flag_count",
    "ack_flag_count",
    "fin_flag_count",
    "rst_flag_count",
    "avg_packet_size",
    "connection_state_rate",
]

CATEGORICAL_FEATURES = ["protocol"]

PROTOCOL_MAP = {
    "TCP": [1, 0, 0],
    "UDP": [0, 1, 0],
    "ICMP": [0, 0, 1]
}

TARGET_CLASSES = [
    "Normal Traffic",
    "Port Scan",
    "DoS / DDoS Flood",
    "Brute Force Attempt",
    "Botnet / C2 Beaconing",
    "Protocol Anomaly"
]

# Baseline statistical distributions for benign/normal network traffic
# Used for Explainable AI (z-score and ratio deviation calculations)
BENIGN_BASELINES = {
    "flow_duration_ms": {"mean": 250.0, "std": 180.0, "label": "Flow Duration (ms)"},
    "total_fwd_packets": {"mean": 18.0, "std": 14.0, "label": "Forward Packets"},
    "total_bwd_packets": {"mean": 16.0, "std": 15.0, "label": "Backward Packets"},
    "total_fwd_bytes": {"mean": 4200.0, "std": 3500.0, "label": "Forward Bytes"},
    "total_bwd_bytes": {"mean": 9500.0, "std": 8000.0, "label": "Backward Bytes"},
    "packet_rate_per_sec": {"mean": 140.0, "std": 110.0, "label": "Packet Transmission Rate (pkt/s)"},
    "byte_rate_per_sec": {"mean": 65000.0, "std": 50000.0, "label": "Byte Transmission Rate (B/s)"},
    "syn_flag_count": {"mean": 1.2, "std": 0.5, "label": "SYN Flag Count"},
    "ack_flag_count": {"mean": 14.0, "std": 12.0, "label": "ACK Flag Count"},
    "fin_flag_count": {"mean": 1.0, "std": 0.4, "label": "FIN Flag Count"},
    "rst_flag_count": {"mean": 0.05, "std": 0.2, "label": "RST Flag Count"},
    "avg_packet_size": {"mean": 450.0, "std": 200.0, "label": "Avg Packet Size (Bytes)"},
    "connection_state_rate": {"mean": 0.92, "std": 0.08, "label": "Handshake Success Rate"},
    "src_port": {"mean": 45000.0, "std": 12000.0, "label": "Source Port"},
    "dst_port": {"mean": 443.0, "std": 1200.0, "label": "Destination Port"}
}

def preprocess_single_record(data: Dict[str, Any]) -> np.ndarray:
    """
    Transforms a single flow dictionary into model-ready vector.
    """
    df = pd.DataFrame([data])
    return preprocess_dataframe(df)

def preprocess_dataframe(df: pd.DataFrame) -> np.ndarray:
    """
    Cleans, validates, imputes missing values, and encapulates features for ML inference.
    """
    df_clean = df.copy()
    
    # Fill missing columns if any
    for col in FEATURE_COLUMNS:
        if col not in df_clean.columns:
            if col == "protocol":
                df_clean[col] = "TCP"
            else:
                df_clean[col] = 0.0
                
    # Normalize protocol string
    df_clean["protocol"] = df_clean["protocol"].astype(str).str.upper().str.strip()
    df_clean["protocol"] = df_clean["protocol"].apply(lambda p: p if p in ["TCP", "UDP", "ICMP"] else "TCP")
    
    # Convert numeric types
    for col in NUMERIC_FEATURES:
        df_clean[col] = pd.to_numeric(df_clean[col], errors="coerce").fillna(0.0)
        
    # Build vector
    # One-hot protocol (3 cols) + numeric features (15 cols) = 18 features
    vectors = []
    for _, row in df_clean.iterrows():
        proto_vec = PROTOCOL_MAP.get(row["protocol"], [1, 0, 0])
        num_vec = [float(row[col]) for col in NUMERIC_FEATURES]
        vectors.append(proto_vec + num_vec)
        
    return np.array(vectors, dtype=np.float32)

def get_feature_names() -> List[str]:
    return ["proto_tcp", "proto_udp", "proto_icmp"] + NUMERIC_FEATURES
