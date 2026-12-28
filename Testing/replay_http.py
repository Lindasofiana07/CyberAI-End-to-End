
"""Replay historical feature CSV into localhost API. Does not generate attacks."""
from pathlib import Path
from urllib.request import Request, urlopen
import argparse
import json
import math
import pandas as pd

HERE = Path(__file__).resolve().parent
URL = 'http://127.0.0.1:8000/predict'
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--csv',type=Path,required=True)
    parser.add_argument('--limit',type=int,default=30)
    parser.add_argument('--out',type=Path,default=HERE/'http_replay_results.jsonl')
    args = parser.parse_args()
    if args.limit <= 0:
        parser.error('--limit must be positive')
    metadata = json.loads((HERE/'feature_metadata.json').read_text())
    features = metadata['features']
    df = pd.read_csv(args.csv).head(args.limit)
    missing = set(features)-set(df.columns)
    if missing:
        raise ValueError(f'Missing input features: {sorted(missing)}')
    args.out.parent.mkdir(parents=True,exist_ok=True)
    with args.out.open('w',encoding='utf-8') as out:
        for i,row in df.iterrows():
            values = {}
            for c in features:
                v = float(row[c]) if pd.notna(row[c]) else None
                values[c] = v if v is None or math.isfinite(v) else None
            payload = {'event_id':f'http-{i:04d}','features':values}
            req = Request(URL,data=json.dumps(payload,allow_nan=False).encode(),
                          headers={'Content-Type':'application/json'},method='POST')
            with urlopen(req,timeout=30) as response:
                result = json.load(response)
            # Ground truth stays in client results, not the API request.
            result['actual'] = str(row['actual']) if 'actual' in df else None
            out.write(json.dumps(result,allow_nan=False)+'\n')
            print(result['event_id'],result['prediction'],result['response_decision'])
if __name__ == '__main__':
    main()
