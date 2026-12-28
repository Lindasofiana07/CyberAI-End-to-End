import json
import subprocess
import getpass
import os
from pathlib import Path
from datetime import datetime, timezone

BASE = Path(__file__).resolve().parent
COMPOSE_DIR = Path.home() / "wazuh-docker/single-node"
AUDIT_LOG = BASE / "logs/response_audit.jsonl"

os.umask(0o077)
AUDIT_LOG.parent.mkdir(exist_ok=True)

with open(BASE / "playbooks.json") as f:
    config = json.load(f)

processed = set()

if AUDIT_LOG.exists():
    with open(AUDIT_LOG) as f:
        for line in f:
            record = json.loads(line)
            processed.add(record["finding_id"])

query = {
    "size": 1000,
    "query": {
        "term": {
            "event.dataset": "cyber-ai"
        }
    },
    "sort": [
        {"@timestamp": "desc"}
    ],
    "_source": [
        "@timestamp",
        "event.id",
        "event.action",
        "event.dataset",
        "event.provider",
        "event.reason"
    ]
}

print("=" * 55)
print("CYBER AI - SOAR ENGINE")
print("Response Mode: DRY RUN")
print("=" * 55)

password = (Path.home() / ".config/cyberai/soar_password").read_text()

curl_config = "user = " + json.dumps(
    "cyberai_soar:" + password
) + "\n"

del password

command = [
    "docker", "compose", "exec", "-T",
    "wazuh.indexer",
    "curl", "-fsS",
    "--max-time", "30",
    "--config", "-",
    "--cacert",
    "/usr/share/wazuh-indexer/config/certs/root-ca.pem",
    "-H", "Content-Type: application/json",
    "-X", "POST",
    "https://wazuh.indexer:9200/wazuh-findings-v5-security/_search",
    "-d", json.dumps(query)
]

result = subprocess.run(
    command,
    cwd=COMPOSE_DIR,
    input=curl_config,
    capture_output=True,
    text=True,
    timeout=45
)

del curl_config

if result.returncode != 0:
    print("ERROR:", result.stderr)
    raise SystemExit(1)

data = json.loads(result.stdout)
findings = data["hits"]["hits"]

print("Findings retrieved:", len(findings))

new_count = 0
duplicate_count = 0
skipped_count = 0

from soar_safety import evaluate_policy

for finding in findings:
    finding_id = finding["_index"] + ":" + finding["_id"]

    if finding_id in processed:
        duplicate_count += 1
        continue

    source = finding["_source"]
    event = source.get("event", {})
    attack = event.get("action")

    if event.get("dataset") != "cyber-ai":
        skipped_count += 1
        continue

    playbook = config["playbooks"].get(attack)

    if not playbook:
        skipped_count += 1
        continue

    record = {
        "response_timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "finding_id": finding_id,
        "event_id": event.get("id"),
        "finding_timestamp": source.get("@timestamp"),
        "prediction": attack,
        "severity": playbook["severity"],
        "source": "Wazuh Security Findings",
        "response_mode": "dry_run",
        "actions": playbook["actions"],
        "status": "SIMULATED",
        "actual_blocking": False
    }

    record.update(evaluate_policy(source, playbook))

    with open(AUDIT_LOG, "a") as f:
        f.write(json.dumps(record) + "\n")

    processed.add(finding_id)
    new_count += 1

    print("-" * 55)
    print("Event:", record["event_id"])
    print("Detection:", attack)
    print("Severity:", record["severity"])
    print("Actions:", ", ".join(record["actions"]))
    print("Status:", record["status"])

print("=" * 55)
print("SOAR RESPONSE SUMMARY")
print("New responses:", new_count)
print("Duplicates skipped:", duplicate_count)
print("Other findings skipped:", skipped_count)
print("Audit log:", AUDIT_LOG)
print("=" * 55)
