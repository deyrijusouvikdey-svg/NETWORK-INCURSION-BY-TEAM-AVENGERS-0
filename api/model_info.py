import os
import json
from fastapi import APIRouter, HTTPException
from app.core.config import settings
from app.services.ml_service import ml_service

router = APIRouter(prefix="/model", tags=["Model Intelligence"])

@router.get("/metrics")
def get_model_metrics():
    """
    Returns actual evaluation metrics generated during model training.
    """
    if os.path.exists(settings.METRICS_PATH):
        try:
            with open(settings.METRICS_PATH, "r") as f:
                return json.load(f)
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to read metrics: {str(e)}")
            
    if ml_service.metrics:
        return ml_service.metrics
        
    raise HTTPException(status_code=404, detail="Model metrics metadata not available.")

@router.post("/retrain")
def trigger_retrain():
    """
    Retrains the ML model on the benchmark dataset and updates serialized weights.
    """
    from app.ml.train_model import train_and_evaluate
    metrics = train_and_evaluate()
    ml_service.load_or_train()
    return {
        "status": "success",
        "message": f"Successfully retrained and deployed {metrics['model_name']}",
        "accuracy": metrics["accuracy"],
        "f1_weighted": metrics["f1_weighted"]
    }
