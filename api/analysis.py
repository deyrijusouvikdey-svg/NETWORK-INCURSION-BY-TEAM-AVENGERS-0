import io
import json
from datetime import datetime
from typing import List, Optional, Dict, Any
import pandas as pd
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Query, status
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.database.session import get_db
from app.models.database_models import Analysis, Alert, UploadedFile, User
from app.core.security import get_current_user
from app.schemas.analysis import (
    NetworkFlowInput,
    PredictionResponse,
    BatchPredictionResponse,
    BatchItemResult,
    AnalysisRecordResponse,
    DemoScenario,
    ExplanationFactor
)
from app.services.ml_service import ml_service
from app.services.risk_service import risk_service
from app.services.alert_service import alert_service
from app.services.demo_service import get_demo_scenarios, get_scenario_by_id

router = APIRouter(prefix="/analysis", tags=["Network Analysis"])

@router.post("/predict", response_model=PredictionResponse)
def analyze_single_flow(
    flow_data: NetworkFlowInput,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user)
):
    raw_dict = flow_data.model_dump()
    
    # 1. ML Classification & Confidence
    pred_summary, classification, confidence, top_factors = ml_service.predict(raw_dict)
    
    # 2. Risk Score Engine
    risk_score, risk_level, recommendations = risk_service.calculate_risk(
        classification=classification,
        confidence=confidence,
        raw_data=raw_dict
    )
    
    # 3. Save to Database
    user_id = current_user.id if current_user else None
    analysis_record = Analysis(
        user_id=user_id,
        source_type="manual",
        prediction=pred_summary,
        classification=classification,
        confidence=confidence,
        risk_score=risk_score,
        risk_level=risk_level,
        raw_features=raw_dict,
        top_factors=top_factors,
        created_at=datetime.utcnow()
    )
    db.add(analysis_record)
    db.commit()
    db.refresh(analysis_record)
    
    # 4. Generate Alert if high risk
    alert_service.create_alert_from_analysis(db, analysis_record, user_id)
    
    return PredictionResponse(
        analysis_id=analysis_record.id,
        prediction=pred_summary,
        classification=classification,
        confidence=confidence,
        risk_score=risk_score,
        risk_level=risk_level,
        timestamp=analysis_record.created_at.isoformat(),
        top_factors=[ExplanationFactor(**f) for f in top_factors],
        recommendations=recommendations,
        raw_features=raw_dict
    )

@router.get("/demo-scenarios", response_model=List[DemoScenario])
def list_demo_scenarios():
    return get_demo_scenarios()

@router.post("/demo/{scenario_id}", response_model=PredictionResponse)
def run_demo_scenario(
    scenario_id: str,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user)
):
    scenario = get_scenario_by_id(scenario_id)
    raw_dict = scenario.features.model_dump()
    
    pred_summary, classification, confidence, top_factors = ml_service.predict(raw_dict)
    risk_score, risk_level, recommendations = risk_service.calculate_risk(
        classification=classification,
        confidence=confidence,
        raw_data=raw_dict
    )
    
    user_id = current_user.id if current_user else None
    analysis_record = Analysis(
        user_id=user_id,
        source_type="demo",
        prediction=pred_summary,
        classification=classification,
        confidence=confidence,
        risk_score=risk_score,
        risk_level=risk_level,
        raw_features=raw_dict,
        top_factors=top_factors,
        created_at=datetime.utcnow()
    )
    db.add(analysis_record)
    db.commit()
    db.refresh(analysis_record)
    
    alert_service.create_alert_from_analysis(db, analysis_record, user_id)
    
    return PredictionResponse(
        analysis_id=analysis_record.id,
        prediction=pred_summary,
        classification=classification,
        confidence=confidence,
        risk_score=risk_score,
        risk_level=risk_level,
        timestamp=analysis_record.created_at.isoformat(),
        top_factors=[ExplanationFactor(**f) for f in top_factors],
        recommendations=recommendations,
        raw_features=raw_dict
    )

@router.post("/upload", response_model=BatchPredictionResponse)
async def upload_csv_analysis(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user)
):
    if not file.filename.endswith(".csv"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported file format. Please upload a valid CSV file."
        )
        
    try:
        contents = await file.read()
        df = pd.read_csv(io.BytesIO(contents))
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to parse CSV: {str(e)}"
        )
        
    if df.empty:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The uploaded CSV file contains no data rows."
        )
        
    # Run batch inference
    batch_raw_results = ml_service.predict_batch(df)
    
    batch_items: List[BatchItemResult] = []
    normal_c = 0
    suspicious_c = 0
    threat_c = 0
    total_risk = 0.0
    
    user_id = current_user.id if current_user else None
    
    # Store individual analyses (cap at 200 for batch DB persistence to prevent overload)
    persist_records = []
    for i, res in enumerate(batch_raw_results):
        row_data = df.iloc[i].to_dict()
        
        # Calculate risk score
        risk_s, risk_l, _ = risk_service.calculate_risk(
            classification=res["classification"],
            confidence=res["confidence"],
            raw_data=row_data
        )
        
        if res["prediction"] == "Normal":
            normal_c += 1
            item_status = "SAFE"
        elif res["prediction"] == "Suspicious":
            suspicious_c += 1
            item_status = "SUSPICIOUS"
        else:
            threat_c += 1
            item_status = "MALICIOUS"
            
        total_risk += risk_s
        
        batch_items.append(BatchItemResult(
            row_index=i + 1,
            prediction=res["prediction"],
            classification=res["classification"],
            confidence=round(res["confidence"], 3),
            risk_score=risk_s,
            risk_level=risk_l,
            dst_port=int(row_data.get("dst_port", 0)),
            protocol=str(row_data.get("protocol", "TCP")),
            status=item_status
        ))
        
        if i < 100:  # Persist top rows
            analysis_rec = Analysis(
                user_id=user_id,
                source_type="csv",
                prediction=res["prediction"],
                classification=res["classification"],
                confidence=res["confidence"],
                risk_score=risk_s,
                risk_level=risk_l,
                raw_features={k: str(v) for k, v in row_data.items()},
                top_factors=[],
                created_at=datetime.utcnow()
            )
            persist_records.append(analysis_rec)
            
    # Bulk insert
    if persist_records:
        db.bulk_save_objects(persist_records)
        db.commit()
        
    avg_risk = round(total_risk / max(1, len(batch_raw_results)), 1)
    
    # Record uploaded file if user is logged in
    if user_id:
        up_file = UploadedFile(
            user_id=user_id,
            filename=file.filename,
            row_count=len(batch_raw_results),
            normal_count=normal_c,
            threat_count=threat_c + suspicious_c,
            avg_risk_score=avg_risk,
            status="COMPLETED"
        )
        db.add(up_file)
        db.commit()
        
    summary_msg = (
        f"Successfully processed {len(batch_raw_results)} flow records. "
        f"Detected {normal_c} safe flows, {suspicious_c} suspicious anomalies, and {threat_c} malicious threat signatures."
    )
    
    return BatchPredictionResponse(
        total_processed=len(batch_raw_results),
        normal_count=normal_c,
        suspicious_count=suspicious_c,
        threat_count=threat_c,
        avg_risk_score=avg_risk,
        filename=file.filename,
        results=batch_items,
        summary_message=summary_msg
    )

@router.get("/history", response_model=List[AnalysisRecordResponse])
def get_analysis_history(
    risk_level: Optional[str] = Query(None, description="Filter by risk level: LOW, MODERATE, HIGH, CRITICAL"),
    prediction: Optional[str] = Query(None, description="Filter by prediction: Normal, Suspicious, Malicious"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db)
):
    query = db.query(Analysis)
    if risk_level:
        query = query.filter(Analysis.risk_level == risk_level.upper())
    if prediction:
        query = query.filter(Analysis.prediction.ilike(f"%{prediction}%"))
        
    records = query.order_by(desc(Analysis.created_at)).offset(offset).limit(limit).all()
    return records

@router.get("/{analysis_id}", response_model=AnalysisRecordResponse)
def get_analysis_detail(analysis_id: str, db: Session = Depends(get_db)):
    rec = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Analysis record not found")
    return rec
