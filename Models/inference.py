
"""Inference-only helper: no network scanning, traffic generation, or firewall changes."""
from datetime import datetime, timezone
from numbers import Real
from time import perf_counter
import math
import json
import pandas as pd

def predict_event(model, metadata, event_id, features):
    start = perf_counter()
    received = datetime.now(timezone.utc).isoformat()
    expected = metadata['features']
    if not isinstance(features, dict):
        raise ValueError('features must be an object')
    if set(features) != set(expected):
        raise ValueError(f"Schema mismatch: missing={sorted(set(expected)-set(features))}, "
                         f"unexpected={sorted(set(features)-set(expected))}")
    cleaned = {}
    for key in expected:
        val = features[key]
        if val is None:
            cleaned[key] = float('nan')
        elif isinstance(val, Real) and not isinstance(val, bool) and math.isfinite(float(val)):
            cleaned[key] = float(val)
        else:
            raise ValueError(f'Feature {key} must be a finite number or null')
    if all(math.isnan(v) for v in cleaned.values()):
        raise ValueError('At least one valid feature is required')
    X = pd.DataFrame([cleaned],columns=expected)
    prob = model.predict_proba(X)[0]
    classes = list(model.classes_)
    p = {str(c):float(v) for c,v in zip(classes,prob)}
    pred = str(classes[int(prob.argmax())])
    score = 1.0-p['Benign']
    threshold = metadata['alert_threshold']
    alert = threshold is not None and score >= threshold
    return {
        'event_id':str(event_id),'event_received_utc':received,
        'prediction':pred,'probabilities':p,'attack_score':float(score),
        'alert_threshold':threshold,'alert':bool(alert),
        'response_mode':'dry_run',
        'response_decision':'REVIEW_REQUIRED' if alert else 'MONITOR_ONLY',
        'inference_and_policy_ms':(perf_counter()-start)*1000
    }

def append_jsonl(path, event):
    with open(path,'a',encoding='utf-8') as f:
        f.write(json.dumps(event,ensure_ascii=False,allow_nan=False)+'\n')
