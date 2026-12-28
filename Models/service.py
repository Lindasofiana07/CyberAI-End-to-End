
"""Loopback-only development API; alert log + dry-run response."""
from pathlib import Path
from uuid import uuid4
from threading import Lock
import json
import joblib
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from inference import predict_event, append_jsonl
from xai_runtime import RuntimeSHAP
import logging

HERE = Path(__file__).resolve().parent
MODEL = joblib.load(HERE / 'random_forest_pipeline.joblib')
META = json.loads((HERE / 'feature_metadata.json').read_text(encoding='utf-8'))
LOGS = HERE / 'runtime_logs'
LOGS.mkdir(exist_ok=True)
XAI = RuntimeSHAP(MODEL, META)
LOCK = Lock()
app = FastAPI(title='Cyber AI — local lab replay')

class Event(BaseModel):
    event_id: str | None = None
    features: dict[str, float | None]

@app.get('/health')
def health():
    return {'status':'ok','classes':META['classes'],'features':len(META['features']),
            'response_mode':'dry_run'}

@app.post('/predict')
def predict(payload: Event):
    try:
        with LOCK:
            result = predict_event(MODEL,META,payload.event_id or str(uuid4()),payload.features)
            if result['alert']:
                try:
                    result['xai'] = XAI.explain(
                        payload.features,
                        result['prediction'],
                        result['probabilities'][result['prediction']]
                    )
                except Exception as exc:
                    logging.exception("XAI failed")
                    result['xai'] = {
                        'status': 'error',
                        'error_type': type(exc).__name__
                    }
            append_jsonl(LOGS/'events.jsonl',result)
            if result['alert']:
                append_jsonl(LOGS/'alerts.jsonl',result)
        return result
    except ValueError as exc:
        raise HTTPException(status_code=422,detail=str(exc)) from exc
