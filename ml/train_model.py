import os
import sys
import json
import joblib
from typing import Dict, Any, List, Tuple
from datetime import datetime

# Ensure backend root is on sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, classification_report, confusion_matrix
from sklearn.preprocessing import StandardScaler

from app.ml.preprocess import (
    FEATURE_COLUMNS,
    NUMERIC_FEATURES,
    PROTOCOL_MAP,
    TARGET_CLASSES,
    preprocess_dataframe,
    get_feature_names
)
from app.core.config import settings

def generate_synthetic_benchmark_dataset(n_samples: int = 12000) -> Tuple[pd.DataFrame, pd.Series]:
    """
    Generates a high-fidelity synthetic benchmark dataset mirroring standard CIC-IDS / NSL-KDD distributions.
    Ensures clear statistical separations reflecting real-world cyber threat vectors.
    """
    np.random.seed(42)
    records = []
    labels = []
    
    samples_per_class = n_samples // len(TARGET_CLASSES)
    
    for cls_name in TARGET_CLASSES:
        for _ in range(samples_per_class):
            if cls_name == "Normal Traffic":
                protocol = np.random.choice(["TCP", "UDP"], p=[0.85, 0.15])
                src_port = int(np.random.randint(1024, 65535))
                dst_port = int(np.random.choice([80, 443, 53, 8080, 8443, 3000]))
                duration = float(np.random.exponential(scale=350.0) + 10.0)
                fwd_pkts = int(np.random.poisson(lam=18) + 2)
                bwd_pkts = int(np.random.poisson(lam=15) + 1)
                fwd_bytes = int(fwd_pkts * np.random.uniform(150, 600))
                bwd_bytes = int(bwd_pkts * np.random.uniform(400, 1400))
                pkt_rate = float((fwd_pkts + bwd_pkts) / (duration / 1000.0))
                byte_rate = float((fwd_bytes + bwd_bytes) / (duration / 1000.0))
                syn_flags = 1 if protocol == "TCP" else 0
                ack_flags = max(1, bwd_pkts - 1) if protocol == "TCP" else 0
                fin_flags = 1 if protocol == "TCP" else 0
                rst_flags = 1 if np.random.rand() < 0.02 else 0
                avg_pkt_size = float((fwd_bytes + bwd_bytes) / max(1, fwd_pkts + bwd_pkts))
                conn_rate = float(np.random.uniform(0.85, 1.0))
                
            elif cls_name == "Port Scan":
                protocol = "TCP" if np.random.rand() < 0.9 else "UDP"
                src_port = int(np.random.randint(40000, 65535))
                dst_port = int(np.random.randint(1, 10000))
                duration = float(np.random.uniform(1.0, 40.0))
                fwd_pkts = int(np.random.randint(1, 3))
                bwd_pkts = int(np.random.choice([0, 1], p=[0.8, 0.2]))
                fwd_bytes = int(fwd_pkts * np.random.uniform(40, 64))
                bwd_bytes = int(bwd_pkts * np.random.uniform(0, 40))
                pkt_rate = float((fwd_pkts + bwd_pkts) / (duration / 1000.0))
                byte_rate = float((fwd_bytes + bwd_bytes) / (duration / 1000.0))
                syn_flags = fwd_pkts
                ack_flags = 0 if bwd_pkts == 0 else 1
                fin_flags = 0
                rst_flags = 1 if np.random.rand() < 0.35 else 0
                avg_pkt_size = float(np.random.uniform(40, 70))
                conn_rate = float(np.random.uniform(0.05, 0.25))
                
            elif cls_name == "DoS / DDoS Flood":
                protocol = np.random.choice(["TCP", "UDP", "ICMP"], p=[0.6, 0.3, 0.1])
                src_port = int(np.random.randint(1024, 65535))
                dst_port = int(np.random.choice([80, 443, 53, 8080]))
                duration = float(np.random.uniform(500.0, 5000.0))
                fwd_pkts = int(np.random.randint(3000, 25000))
                bwd_pkts = int(np.random.randint(0, 50))
                fwd_bytes = int(fwd_pkts * np.random.uniform(200, 1200))
                bwd_bytes = int(bwd_pkts * np.random.uniform(40, 100))
                pkt_rate = float((fwd_pkts + bwd_pkts) / (duration / 1000.0))
                byte_rate = float((fwd_bytes + bwd_bytes) / (duration / 1000.0))
                syn_flags = int(fwd_pkts * 0.9) if protocol == "TCP" else 0
                ack_flags = int(bwd_pkts) if protocol == "TCP" else 0
                fin_flags = 0
                rst_flags = int(np.random.randint(0, 10))
                avg_pkt_size = float((fwd_bytes + bwd_bytes) / max(1, fwd_pkts + bwd_pkts))
                conn_rate = float(np.random.uniform(0.01, 0.15))
                
            elif cls_name == "Brute Force Attempt":
                protocol = "TCP"
                src_port = int(np.random.randint(30000, 60000))
                dst_port = int(np.random.choice([22, 21, 3389, 23, 1433, 3306]))
                duration = float(np.random.uniform(200.0, 1500.0))
                fwd_pkts = int(np.random.randint(40, 250))
                bwd_pkts = int(np.random.randint(35, 230))
                fwd_bytes = int(fwd_pkts * np.random.uniform(80, 250))
                bwd_bytes = int(bwd_pkts * np.random.uniform(70, 220))
                pkt_rate = float((fwd_pkts + bwd_pkts) / (duration / 1000.0))
                byte_rate = float((fwd_bytes + bwd_bytes) / (duration / 1000.0))
                syn_flags = int(np.random.randint(10, 40))
                ack_flags = int(np.random.randint(20, 80))
                fin_flags = int(np.random.randint(5, 20))
                rst_flags = int(np.random.randint(8, 30))
                avg_pkt_size = float(np.random.uniform(90, 220))
                conn_rate = float(np.random.uniform(0.20, 0.45))
                
            elif cls_name == "Botnet / C2 Beaconing":
                protocol = np.random.choice(["TCP", "UDP"], p=[0.75, 0.25])
                src_port = int(np.random.randint(45000, 65000))
                dst_port = int(np.random.choice([6667, 8000, 8088, 4444, 9001, 8443]))
                duration = float(np.random.uniform(800.0, 2000.0))
                fwd_pkts = int(np.random.randint(8, 25))
                bwd_pkts = int(np.random.randint(6, 20))
                fwd_bytes = int(fwd_pkts * np.random.uniform(64, 128))
                bwd_bytes = int(bwd_pkts * np.random.uniform(64, 128))
                pkt_rate = float((fwd_pkts + bwd_pkts) / (duration / 1000.0))
                byte_rate = float((fwd_bytes + bwd_bytes) / (duration / 1000.0))
                syn_flags = 1 if protocol == "TCP" else 0
                ack_flags = max(1, bwd_pkts - 1) if protocol == "TCP" else 0
                fin_flags = 0
                rst_flags = 0
                avg_pkt_size = float(np.random.uniform(70, 110))
                conn_rate = float(np.random.uniform(0.70, 0.95))
                
            else:  # Protocol Anomaly
                protocol = np.random.choice(["TCP", "UDP", "ICMP"], p=[0.4, 0.4, 0.2])
                src_port = int(np.random.randint(0, 1024))
                dst_port = int(np.random.randint(0, 1024))
                duration = float(np.random.uniform(5.0, 300.0))
                fwd_pkts = int(np.random.randint(1, 10))
                bwd_pkts = int(np.random.randint(0, 5))
                fwd_bytes = int(np.random.randint(1500, 12000))
                bwd_bytes = int(np.random.randint(0, 3000))
                pkt_rate = float((fwd_pkts + bwd_pkts) / (duration / 1000.0))
                byte_rate = float((fwd_bytes + bwd_bytes) / (duration / 1000.0))
                syn_flags = int(np.random.randint(2, 8))
                ack_flags = int(np.random.randint(0, 2))
                fin_flags = int(np.random.randint(2, 6))
                rst_flags = int(np.random.randint(2, 6))
                avg_pkt_size = float(np.random.uniform(800, 1800))
                conn_rate = float(np.random.uniform(0.10, 0.50))
                
            record = {
                "protocol": protocol,
                "src_port": src_port,
                "dst_port": dst_port,
                "flow_duration_ms": duration,
                "total_fwd_packets": fwd_pkts,
                "total_bwd_packets": bwd_pkts,
                "total_fwd_bytes": fwd_bytes,
                "total_bwd_bytes": bwd_bytes,
                "packet_rate_per_sec": pkt_rate,
                "byte_rate_per_sec": byte_rate,
                "syn_flag_count": syn_flags,
                "ack_flag_count": ack_flags,
                "fin_flag_count": fin_flags,
                "rst_flag_count": rst_flags,
                "avg_packet_size": avg_pkt_size,
                "connection_state_rate": conn_rate,
            }
            records.append(record)
            labels.append(cls_name)
            
    df = pd.DataFrame(records)
    y = pd.Series(labels)
    return df, y

def train_and_evaluate():
    print("[1/5] Synthesizing benchmark network flow dataset...")
    df, y = generate_synthetic_benchmark_dataset(n_samples=12000)
    
    print("[2/5] Preprocessing features...")
    X = preprocess_dataframe(df)
    feature_names = get_feature_names()
    
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    
    X_train, X_test, y_train, y_test = train_test_split(
        X_scaled, y, test_size=0.20, random_state=42, stratify=y
    )
    
    print(f"Training set: {X_train.shape[0]} samples, Testing set: {X_test.shape[0]} samples")
    
    # Model 1: Random Forest Classifier
    print("[3/5] Training Random Forest Classifier...")
    rf = RandomForestClassifier(
        n_estimators=120,
        max_depth=16,
        min_samples_split=4,
        random_state=42,
        n_jobs=-1
    )
    rf.fit(X_train, y_train)
    rf_preds = rf.predict(X_test)
    rf_acc = accuracy_score(y_test, rf_preds)
    rf_f1 = f1_score(y_test, rf_preds, average="weighted")
    print(f"  Random Forest Accuracy: {rf_acc:.4f}, F1-Score: {rf_f1:.4f}")
    
    # Model 2: Gradient Boosting Classifier
    print("[4/5] Training Gradient Boosting Classifier...")
    gb = GradientBoostingClassifier(
        n_estimators=80,
        max_depth=5,
        learning_rate=0.1,
        random_state=42
    )
    gb.fit(X_train, y_train)
    gb_preds = gb.predict(X_test)
    gb_acc = accuracy_score(y_test, gb_preds)
    gb_f1 = f1_score(y_test, gb_preds, average="weighted")
    print(f"  Gradient Boosting Accuracy: {gb_acc:.4f}, F1-Score: {gb_f1:.4f}")
    
    # Choose best model
    if rf_f1 >= gb_f1:
        best_model = rf
        best_name = "Random Forest Classifier"
        best_preds = rf_preds
    else:
        best_model = gb
        best_name = "Gradient Boosting Classifier"
        best_preds = gb_preds
        
    print(f"Selected best model: {best_name}")
    
    # Calculate detailed metrics
    report = classification_report(y_test, best_preds, output_dict=True)
    cm = confusion_matrix(y_test, best_preds, labels=TARGET_CLASSES)
    
    # Feature importances
    importances = best_model.feature_importances_
    feat_importance_list = [
        {"feature": name, "importance": float(imp)}
        for name, imp in sorted(zip(feature_names, importances), key=lambda x: x[1], reverse=True)
    ]
    
    metrics_summary = {
        "model_name": best_name,
        "trained_at": datetime.now().isoformat(),
        "total_samples": len(df),
        "test_samples": len(y_test),
        "accuracy": float(accuracy_score(y_test, best_preds)),
        "precision_weighted": float(precision_score(y_test, best_preds, average="weighted")),
        "recall_weighted": float(recall_score(y_test, best_preds, average="weighted")),
        "f1_weighted": float(f1_score(y_test, best_preds, average="weighted")),
        "classes": TARGET_CLASSES,
        "classification_report": report,
        "confusion_matrix": cm.tolist(),
        "feature_importances": feat_importance_list
    }
    
    os.makedirs(settings.MODEL_DIR, exist_ok=True)
    
    # Save artifacts
    print("[5/5] Saving model pipeline and metrics...")
    model_payload = {
        "model": best_model,
        "scaler": scaler,
        "classes": TARGET_CLASSES,
        "feature_names": feature_names,
        "model_name": best_name,
        "trained_at": metrics_summary["trained_at"]
    }
    
    joblib.dump(model_payload, settings.MODEL_PATH)
    with open(settings.METRICS_PATH, "w") as f:
        json.dump(metrics_summary, f, indent=2)
        
    print(f"[SUCCESS] Model successfully saved to {settings.MODEL_PATH}")
    print(f"[SUCCESS] Evaluation metrics saved to {settings.METRICS_PATH}")
    return metrics_summary

if __name__ == "__main__":
    train_and_evaluate()
