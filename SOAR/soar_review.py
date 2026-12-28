import json
import getpass
from pathlib import Path
from datetime import datetime, timezone
from soar_safety import evaluate_policy

AUDIT = Path("logs/response_audit.jsonl")
REVIEWS = Path("logs/review_audit.jsonl")

def read_jsonl(path):
    if not path.exists():
        return []
    with path.open() as f:
        return [
            json.loads(line)
            for line in f
            if line.strip()
        ]

reviewed = {
    r["finding_id"]
    for r in read_jsonl(REVIEWS)
}

pending = [
    r for r in read_jsonl(AUDIT)
    if r.get("approval_required") is True
    and r["finding_id"] not in reviewed
]

print("=" * 55)
print("CYBER AI - HUMAN IN THE LOOP")
print("Response Mode: DRY RUN")
print("=" * 55)

if not pending:
    print("Tidak ada finding yang menunggu review.")
    raise SystemExit(0)

for i, event in enumerate(pending, 1):
    print(
        i,
        event["event_id"],
        event["prediction"],
        event["status"]
    )

choice = int(input("Pilih nomor event: "))

if not 1 <= choice <= len(pending):
    raise SystemExit("Nomor tidak valid.")

event = pending[choice - 1]

print(json.dumps(event, indent=2))

decision = input(
    "Keputusan analis (approve/reject): "
).strip().lower()

if decision not in ["approve", "reject"]:
    raise SystemExit("Keputusan tidak valid.")

actions = ["MONITOR_ONLY"]

if decision == "reject":
    status = "REJECTED"

else:
    policy = evaluate_policy(
        {"source": {"ip": event.get("source_ip")}},
        {
            "severity": event["severity"],
            "actions": event["proposed_actions"]
        }
    )

    if policy["whitelisted"]:
        status = "WHITELISTED_AFTER_REVIEW"

    elif policy["source_ip"] is None:
        status = "REVIEWED_NO_SOURCE_IP"

    else:
        status = "APPROVED_DRY_RUN"
        actions = event["proposed_actions"]

record = {
    "review_timestamp": datetime.now(
        timezone.utc
    ).isoformat(),
    "finding_id": event["finding_id"],
    "event_id": event["event_id"],
    "prediction": event["prediction"],
    "reviewer": getpass.getuser(),
    "decision": decision,
    "status": status,
    "actions": actions,
    "response_mode": "dry_run",
    "actual_blocking": False
}

with REVIEWS.open("a") as f:
    f.write(json.dumps(record) + "\n")

print("\nHASIL REVIEW:")
print(json.dumps(record, indent=2))
print("Review audit log:", REVIEWS)
