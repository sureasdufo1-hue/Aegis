"""Ship final digest-only audit records into an existing Wazuh 4.14.7 queue.

No external listener, credentials, image pull or service startup. Docker access
is privileged local operator access. Wazuh/ES reception requires separate proof.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analyzer.ai.gateway.audit import GatewayAuditError
from analyzer.ai.gateway.siem import PROVENANCES, relay_once
from dashboard.audit import InspectionAuditLog

QUEUE_SENDER = '''import json,socket,sys
rows=json.load(sys.stdin)
assert type(rows) is list and 0<len(rows)<=64
sock=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
sock.settimeout(5)
try:
 sock.connect('/var/ossec/queue/sockets/queue')
 for row in rows:
  raw=json.dumps(row,separators=(',',':'),allow_nan=False).encode()
  assert len(raw)<=4096 and row['integration']=='aegis_gateway_audit_v1'
  message=b'1:ai-gateway-audit:'+raw
  assert sock.send(message)==len(message)
finally:
 sock.close()
print(len(rows))
'''


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--docker", required=True, type=Path)
    parser.add_argument("--manager-id", required=True)
    parser.add_argument("--provenance", choices=sorted(PROVENANCES), default="NOT_VERIFIED")
    parser.add_argument("--follow-seconds", type=int, default=0)
    args = parser.parse_args(argv)
    try:
        if (not re.fullmatch(r"[a-f0-9]{64}", args.manager_id) or
                not 0 <= args.follow_seconds <= 28800 or
                any(not p.is_absolute() for p in (args.source, args.state, args.docker)) or
                not args.docker.is_file()):
            raise ValueError
        command = [str(args.docker), "--context", "desktop-linux"]

        def send(events):
            inspected = subprocess.run([*command, "inspect", "--format",
                "{{.Name}}|{{.Config.Image}}|{{.State.Running}}|{{.Id}}", args.manager_id],
                capture_output=True, timeout=10, check=True).stdout.decode().strip()
            if inspected != f"/soc-wazuh-manager|wazuh/wazuh-manager:4.14.7|true|{args.manager_id}":
                raise ValueError
            result = subprocess.run([*command, "exec", "-i", args.manager_id,
                "/var/ossec/framework/python/bin/python3", "-c", QUEUE_SENDER],
                input=json.dumps(events, allow_nan=False).encode(), capture_output=True, timeout=15, check=True)
            if result.stdout.strip() != str(len(events)).encode():
                raise ValueError

        # Existing OS-lock implementation checks plain paths and ancestors.
        lock = InspectionAuditLog(args.state)
        started, total, read_failures = time.monotonic(), 0, 0
        with lock._mutex, lock._locked(create=True):
            while True:
                try:
                    result = relay_once(args.source, args.state, send, provenance=args.provenance)
                    read_failures = 0
                    total += result["events_queued"]
                    print(json.dumps({**result, "total_events_queued": total}), flush=True)
                except GatewayAuditError:
                    # The writer uses a nonblocking OS lock. Temporary source
                    # unavailability is unknown, not a successful empty batch.
                    read_failures += 1
                    print(json.dumps({"status": "SOURCE_OR_CURSOR_UNAVAILABLE", "events_queued": None,
                                      "consecutive_failures": read_failures}), flush=True)
                    if not args.follow_seconds or read_failures >= 3:
                        raise
                if args.follow_seconds == 0 or time.monotonic() - started >= args.follow_seconds:
                    break
                time.sleep(min(2, max(0, args.follow_seconds - (time.monotonic() - started))))
        return 2 if read_failures else 0
    except KeyboardInterrupt:
        return 130
    except Exception:  # noqa: BLE001 - Never expose raw input or native stderr.
        print("GATEWAY_AUDIT_RELAY_UNAVAILABLE", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
