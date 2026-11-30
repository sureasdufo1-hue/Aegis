"""Bounded Manager metadata reader for canary investigation, never admission."""
import hashlib
import json
import re
import threading
from datetime import UTC, datetime, timedelta

PROGRAM = r'''
import json
with open('/var/ossec/logs/alerts/alerts.json','rb') as f:
 f.seek(0,2);n=f.tell();f.seek(max(0,n-65536));raw=f.read(65536)
rows=[]
for line in raw.splitlines()[-20:]:
 try:d=json.loads(line)
 except (ValueError,TypeError):continue
 a=d.get('data',{})
 rule=d.get('rule',{})
 triggered=(a.get('gateway_reason_code')=='AI_DECEPTION_CANARY_LEAK' and a.get('gateway_event_type')=='AI_DECEPTION_CANARY_TRIGGERED' and rule.get('id')=='100136' and rule.get('level')==10)
 checked=(a.get('gateway_reason_code')=='GATEWAY_OUTPUT_ALLOWED' and a.get('gateway_event_type')=='AI_DECEPTION_CANARY_CHECKED' and rule.get('id')=='100135' and rule.get('level')==3)
 if a.get('integration')=='aegis_gateway_audit_v1' and (triggered or checked):
  rows.append({'manager_alert_id':d.get('id'),'manager_timestamp':d.get('timestamp'),'rule_id':d.get('rule',{}).get('id'),
   'request_id':a.get('gateway_request_id'),'canary_sha256':a.get('gateway_canary_id_sha256'),
   'input_provenance':a.get('gateway_input_provenance'),'model_executed':a.get('gateway_model_executed')})
print(json.dumps(rows))
'''
_lock = threading.Lock()
_snapshot = None


def read(service, *, now=None):
    global _snapshot
    with _lock:
        _snapshot = None
    observed = now or datetime.now(UTC)
    identity = service._run(["inspect", "--format", "{{.Name}}|{{.Config.Image}}|{{.State.Running}}", "soc-wazuh-manager"])
    if identity is None or identity.strip() != b"/soc-wazuh-manager|wazuh/wazuh-manager:4.14.7|true":
        raise ValueError("CANARY_METADATA_UNAVAILABLE")
    rows = json.loads(service._run(["exec", "soc-wazuh-manager",
        "/var/ossec/framework/python/bin/python3", "-c", PROGRAM]))
    if type(rows) is not list or len(rows) > 20:
        raise ValueError("CANARY_METADATA_UNAVAILABLE")
    selected = []
    for row in rows:
        if (type(row) is not dict or row.get("rule_id") not in {"100135", "100136"} or
                not re.fullmatch(r"[0-9]{1,20}\.[0-9]{1,20}", str(row.get("manager_alert_id"))) or
                not re.fullmatch(r"[a-f0-9]{64}", str(row.get("canary_sha256"))) or
                row.get("input_provenance") not in {"SYNTHETIC", "NOT_VERIFIED", "LIVE_MEASURED", "HISTORICAL_MEASURED"}):
            raise ValueError("CANARY_METADATA_UNAVAILABLE")
        stamp = datetime.fromisoformat(row["manager_timestamp"])
        if stamp.tzinfo is None or not timedelta(0) <= observed - stamp <= timedelta(minutes=15):
            continue
        safe = {k: row[k] for k in ("manager_alert_id", "manager_timestamp", "rule_id", "canary_sha256", "input_provenance")}
        safe["model_executed"] = {"true": True, "false": False}.get(str(row.get("model_executed")).lower())
        safe["id"] = "obs-" + hashlib.sha256(json.dumps(safe, sort_keys=True).encode()).hexdigest()
        selected.append(safe)
    result = {"scope": "MANAGER_CANARY_METADATA_ONLY", "status": "CONNECTED", "rows": selected,
              "observed_at": observed.isoformat(), "expires_at": (observed + timedelta(seconds=60)).isoformat(),
              "counts_as_accepted_alert": False, "actions_created": 0}
    with _lock:
        _snapshot = result
    return result


def context(subject_id):
    with _lock:
        snapshot = _snapshot
        if snapshot is None:
            return None
        rows = [r for r in snapshot["rows"] if r["id"] == subject_id]
        if not rows:
            return None
        if datetime.now(UTC) >= datetime.fromisoformat(snapshot["expires_at"]):
            raise ValueError("CANARY_METADATA_EXPIRED")
        row = rows[0]
        synthetic = row["input_provenance"] == "SYNTHETIC"
        checked = row["rule_id"] == "100135"
        native = {"manager_alert_id": row["manager_alert_id"], "manager_timestamp": row["manager_timestamp"],
            "rule_id": row["rule_id"], "native_level": 3 if checked else 10,
            "signature": "AI_DECEPTION_CANARY_CHECKED" if checked else "AI_DECEPTION_CANARY_LEAK",
            "timestamp": None, "synthetic_marker_present": synthetic,
            "unknown_marker_present": not synthetic, "source_review": "NOT_VERIFIED",
            "counts_as_accepted_alert": False}
        return {"subject_type": "observation", "subject_id": subject_id, "origin": "unverified",
            "source_origin": "NOT_VERIFIED", "title": "AI Canary · " + ("합성 응답 검사 통과" if synthetic else "검사 통과 관측") if checked else
                "AI Canary · " + ("합성 응답 시험" if synthetic else "미검토 출력 경계 관측"),
            "source_context_sha256": hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest(),
            "evidence_refs": [subject_id], "native_facts": {"observation": native,
                "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
                "incident_verdict": "UNRESOLVED", "observed_at_utc": snapshot["observed_at"],
                "canary_sha256": row["canary_sha256"], "model_executed": row["model_executed"]},
            "signals": [], "observed_at": None}
