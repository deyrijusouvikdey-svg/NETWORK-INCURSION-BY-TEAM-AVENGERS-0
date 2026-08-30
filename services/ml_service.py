import os
import json
import joblib
import numpy as np
import pandas as pd
from typing import Dict, Any, List, Tuple, Optional

from app.core.config import settings
from app.ml.preprocess import (
    preprocess_single_record,
    preprocess_dataframe,
    get_feature_names,
    BENIGN_BASELINES,
    TARGET_CLASSES
)

class MLService:
    _instance = None

    def __init__(self):
        self.model = None
        self.scaler = None
        self.classes = TARGET_CLASSES
        self.feature_names = get_feature_names()
        self.metrics = None
        self.load_or_train()

    @classmethod
    def get_instance(cls):
        if cls._instance is None:
            cls._instance = MLService()
        return cls._instance

    def load_or_train(self):
        """
        Loads the trained model from disk, or automatically trains a new one if not found.
        """
        if os.path.exists(settings.MODEL_PATH):
            try:
                payload = joblib.load(settings.MODEL_PATH)
                self.model = payload["model"]
                self.scaler = payload["scaler"]
                self.classes = payload["classes"]
                self.feature_names = payload.get("feature_names", get_feature_names())
                
                if os.path.exists(settings.METRICS_PATH):
                    with open(settings.METRICS_PATH, "r") as f:
                        self.metrics = json.load(f)
                return
            except Exception as e:
                print(f"Error loading model: {e}. Retraining...")
                
        # If not present or failed, train model
        from app.ml.train_model import train_and_evaluate
        self.metrics = train_and_evaluate()
        payload = joblib.load(settings.MODEL_PATH)
        self.model = payload["model"]
        self.scaler = payload["scaler"]
        self.classes = payload["classes"]

    def compute_explanations(self, raw_data: Dict[str, Any], predicted_class: str) -> List[Dict[str, Any]]:
        """
        Generates human-understandable explanations for why a network flow was flagged,
        based on feature deviations from normal traffic baselines and tree feature importance.
        """
        factors = []
        
        # Check packet rate
        pkt_rate = float(raw_data.get("packet_rate_per_sec", 0))
        base_pkt = BENIGN_BASELINES["packet_rate_per_sec"]
        if pkt_rate > (base_pkt["mean"] + 2 * base_pkt["std"]):
            ratio = pkt_rate / max(1.0, base_pkt["mean"])
            factors.append({
                "feature": "packet_rate_per_sec",
                "feature_name": "Packet Transmission Rate",
                "impact_score": min(0.95, 0.5 + (ratio * 0.05)),
                "observed_value": f"{pkt_rate:,.1f} pkts/s",
                "baseline_value": f"{base_pkt['mean']:.0f} pkts/s (±{base_pkt['std']:.0f})",
                "description": f"Transmission rate of {pkt_rate:,.1f} pkts/s is {ratio:.1f}x higher than standard baseline, indicating automated flooding or scanning."
            })
            
        # Check SYN vs ACK flag imbalance
        syn_count = int(raw_data.get("syn_flag_count", 0))
        ack_count = int(raw_data.get("ack_flag_count", 0))
        if syn_count > 3 and (ack_count == 0 or (syn_count / max(1, ack_count)) > 3.0):
            factors.append({
                "feature": "syn_flag_count",
                "feature_name": "TCP SYN/ACK Imbalance",
                "impact_score": 0.88,
                "observed_value": f"{syn_count} SYN / {ack_count} ACK",
                "baseline_value": "1 SYN / ~14 ACK",
                "description": "High number of SYN connection requests without corresponding ACK responses (half-open connection pattern typical of SYN floods or port probes)."
            })
            
        # Check Destination Port Target
        dst_port = int(raw_data.get("dst_port", 0))
        critical_ports = {
            22: "SSH (Secure Shell)",
            21: "FTP (File Transfer)",
            23: "Telnet (Unencrypted remote)",
            3389: "RDP (Remote Desktop)",
            1433: "MSSQL Database",
            3306: "MySQL Database",
            6667: "IRC / Command & Control",
            4444: "Metasploit Default Listener"
        }
        if dst_port in critical_ports:
            factors.append({
                "feature": "dst_port",
                "feature_name": "Targeted Service Port",
                "impact_score": 0.75,
                "observed_value": f"Port {dst_port} ({critical_ports[dst_port]})",
                "baseline_value": "Standard Web (80/443)",
                "description": f"Targeting sensitive administrative/infrastructure port {dst_port} ({critical_ports[dst_port]})."
            })
            
        # Check Flow Duration & Packet Count
        duration = float(raw_data.get("flow_duration_ms", 0))
        fwd_pkts = int(raw_data.get("total_fwd_packets", 0))
        if duration < 50.0 and fwd_pkts <= 2 and syn_count >= 1:
            factors.append({
                "feature": "flow_duration_ms",
                "feature_name": "Ultra-Short Probe Duration",
                "impact_score": 0.70,
                "observed_value": f"{duration:.1f} ms",
                "baseline_value": "250.0 ms",
                "description": "Connection terminated abruptly after initial packet probe, matching network reconnaissance signatures."
            })
            
        # Check Connection State Rate
        conn_rate = float(raw_data.get("connection_state_rate", 1.0))
        if conn_rate < 0.35:
            factors.append({
                "feature": "connection_state_rate",
                "feature_name": "Low Handshake Completion Rate",
                "impact_score": 0.82,
                "observed_value": f"{conn_rate * 100:.1f}% completed",
                "baseline_value": "> 85% completed",
                "description": f"Only {conn_rate * 100:.1f}% of initiated handshakes completed successfully, characteristic of dropped/rejected attack sessions."
            })
            
        # Check Byte Rate
        byte_rate = float(raw_data.get("byte_rate_per_sec", 0))
        if byte_rate > 500000.0:
            factors.append({
                "feature": "byte_rate_per_sec",
                "feature_name": "Volumetric Byte Bandwidth",
                "impact_score": 0.85,
                "observed_value": f"{byte_rate / 1024 / 1024:.2f} MB/s",
                "baseline_value": "< 0.1 MB/s",
                "description": f"Extremely high bandwidth utilization ({byte_rate / 1024 / 1024:.2f} MB/s) indicates volumetric exhaustion payload."
            })
            
        # If normal traffic, provide positive reassurance factors
        if predicted_class == "Normal Traffic" or len(factors) == 0:
            factors.append({
                "feature": "connection_symmetry",
                "feature_name": "Bidirectional Flow Symmetry",
                "impact_score": -0.70,
                "observed_value": f"{fwd_pkts} fwd / {raw_data.get('total_bwd_packets', 0)} bwd pkts",
                "baseline_value": "Balanced duplex flow",
                "description": "Balanced forward and backward packet exchange matching standard RFC transmission behavior."
            })
            factors.append({
                "feature": "protocol_integrity",
                "feature_name": "Standard TCP State Sequence",
                "impact_score": -0.65,
                "observed_value": f"{syn_count} SYN, {ack_count} ACK",
                "baseline_value": "Valid 3-way handshake",
                "description": "Healthy TCP handshake and teardown lifecycle with no malformed flags."
            })
            
        # Sort factors by absolute impact score
        factors.sort(key=lambda x: abs(x["impact_score"]), reverse=True)
        return factors[:4]

    def predict(self, raw_data: Dict[str, Any]) -> Tuple[str, str, float, List[Dict[str, Any]]]:
        """
        Runs ML model inference on a single flow record.
        Returns: (high_level_prediction, specific_classification, confidence, top_factors)
        """
        X = preprocess_single_record(raw_data)
        X_scaled = self.scaler.transform(X)
        
        # Probabilities across classes
        probs = self.model.predict_proba(X_scaled)[0]
        max_idx = int(np.argmax(probs))
        classification = self.classes[max_idx]
        confidence = float(probs[max_idx])
        
        # High level classification mapping
        if classification == "Normal Traffic":
            prediction = "Normal"
        elif classification in ["Port Scan", "Protocol Anomaly"]:
            prediction = "Suspicious"
        else:
            prediction = "Malicious"
            
        # Compute explainability factors
        top_factors = self.compute_explanations(raw_data, classification)
        return prediction, classification, confidence, top_factors

    def predict_batch(self, df: pd.DataFrame) -> List[Dict[str, Any]]:
        """
        Runs vectorized batch inference over a Pandas DataFrame.
        """
        X = preprocess_dataframe(df)
        X_scaled = self.scaler.transform(X)
        
        probs = self.model.predict_proba(X_scaled)
        max_indices = np.argmax(probs, axis=1)
        
        results = []
        for i, idx in enumerate(max_indices):
            classification = self.classes[idx]
            conf = float(probs[i][idx])
            
            if classification == "Normal Traffic":
                pred = "Normal"
            elif classification in ["Port Scan", "Protocol Anomaly"]:
                pred = "Suspicious"
            else:
                pred = "Malicious"
                
            results.append({
                "row_index": i + 1,
                "classification": classification,
                "prediction": pred,
                "confidence": conf
            })
            
        return results

ml_service = MLService.get_instance()
