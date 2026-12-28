import json
import ipaddress
from pathlib import Path

CONFIG = Path(__file__).with_name("safety_policy.json")

def evaluate_policy(source, playbook):

    policy = json.loads(CONFIG.read_text())

    proposed = list(playbook["actions"])
    severity = playbook["severity"].lower()

    source_field = source.get("source", {})

    raw_ip = source.get("source.ip")

    if raw_ip is None and isinstance(source_field, dict):
        raw_ip = source_field.get("ip")

    try:
        ip = ipaddress.ip_address(raw_ip)
    except (ValueError, TypeError):
        ip = None

    networks = [
        ipaddress.ip_network(net)
        for net in policy["whitelist"]
    ]

    result = {
        "source_ip": str(ip) if ip else None,
        "proposed_actions": proposed,
        "whitelisted": False,
        "approval_required": False,
        "response_mode": "dry_run",
        "actual_blocking": False
    }

    if ip and any(ip in net for net in networks):

        result.update({
            "whitelisted": True,
            "status": "WHITELISTED",
            "actions": ["MONITOR_ONLY"]
        })

    elif ip is None:

        result.update({
            "approval_required": True,
            "status": "PENDING_REVIEW_NO_SOURCE_IP",
            "actions": ["ESCALATE_TO_ANALYST"]
        })

    elif severity in policy["approval_required_severities"]:

        result.update({
            "approval_required": True,
            "status": "PENDING_APPROVAL",
            "actions": ["ESCALATE_TO_ANALYST"]
        })

    else:

        result.update({
            "status": "SIMULATED",
            "actions": proposed
        })

    return result
