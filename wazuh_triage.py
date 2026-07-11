import os
import requests
import json
from collections import defaultdict
from datetime import datetime, timedelta

# --- Config ---
INDEXER_URL = "https://localhost:9200"
INDEX_PATTERN = "wazuh-alerts-4.x-*"
USERNAME = "admin"
PASSWORD = os.environ.get("WAZUH_INDEXER_PASSWORD")
LOOKBACK_MINUTES = 60
FAILURE_THRESHOLD = 3  # flag accounts with more failures than this

# --- Query: pull auth-related events from the lookback window ---
query = {
    "size": 500,
    "sort": [{"@timestamp": "asc"}],
    "query": {
        "bool": {
            "must": [
                {"terms": {"data.win.system.eventID": ["4624", "4625"]}},
                {"range": {"@timestamp": {"gte": f"now-{LOOKBACK_MINUTES}m"}}}
            ]
        }
    }
}

resp = requests.get(
    f"{INDEXER_URL}/{INDEX_PATTERN}/_search",
    auth=(USERNAME, PASSWORD),
    headers={"Content-Type": "application/json"},
    data=json.dumps(query),
    verify=False  # lab self-signed cert
)

if resp.status_code != 200:
    print(f"Query failed: {resp.status_code} - {resp.text}")
    exit(1)

hits = resp.json()["hits"]["hits"]
print(f"Pulled {len(hits)} events from the last {LOOKBACK_MINUTES} minutes.\n")

# --- Triage: group by target account ---
account_events = defaultdict(lambda: {"fails": 0, "successes": 0, "source_ips": set(), "first_seen": None, "last_seen": None})

for hit in hits:
    src = hit["_source"]
    event_id = src.get("data", {}).get("win", {}).get("system", {}).get("eventID")
    eventdata = src.get("data", {}).get("win", {}).get("eventdata", {})
    user = eventdata.get("targetUserName")
    ip = eventdata.get("ipAddress", "unknown")
    ts = src.get("@timestamp")

    if not user:
        continue

    acct = account_events[user]
    if acct["first_seen"] is None:
        acct["first_seen"] = ts
    acct["last_seen"] = ts
    acct["source_ips"].add(ip)

    if event_id == "4625":
        acct["fails"] += 1
    elif event_id == "4624":
        acct["successes"] += 1

# --- Report ---
print("=== Account Triage Summary ===\n")
for user, data in account_events.items():
    flag = "🚩 FLAGGED - possible spray/compromise" if (data["fails"] >= FAILURE_THRESHOLD and data["successes"] > 0) else ""
    print(f"Account: {user} {flag}")
    print(f"  Failures: {data['fails']} | Successes: {data['successes']}")
    print(f"  Source IP(s): {', '.join(data['source_ips'])}")
    print(f"  Window: {data['first_seen']} -> {data['last_seen']}")
    print()
