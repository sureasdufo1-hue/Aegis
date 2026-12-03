"""Persistent analyst triage & handover notes store for live public-asset SOC cases."""
from __future__ import annotations

import ipaddress
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ALLOWED_TRIAGE_STATUSES = frozenset({
    "OPEN",
    "IN_PROGRESS",
    "CONTAINED",
    "FALSE_POSITIVE",
    "CLOSED",
})
_CASE_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{2,80}\Z")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
MAX_NOTE_LEN = 1000
MAX_HANDOVER_LEN = 240


def _atomic_write(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f"{path.suffix}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n")
    os.replace(tmp, path)


class LiveCaseTriageStore:
    """Stores analyst status, verdict notes, and shift-handover guidance per live case_id."""

    def __init__(self, path: Path, *, clock=None) -> None:
        self.path = Path(path)
        self._clock = clock or (lambda: datetime.now(UTC))

    def load_all(self) -> dict[str, dict[str, Any]]:
        if not self.path.exists() or self.path.is_symlink():
            return {}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        cases = raw.get("cases") if isinstance(raw, dict) else None
        return dict(cases) if isinstance(cases, dict) else {}

    def upsert(
        self,
        *,
        case_id: str,
        status: str,
        analyst_note: str = "",
        handover_action: str = "",
        attacker_ip: str = "",
    ) -> dict[str, Any]:
        cid = str(case_id or "").strip()
        if not _CASE_ID_RE.fullmatch(cid):
            raise ValueError("INVALID_CASE_ID")

        st = str(status or "").strip().upper()
        if st not in ALLOWED_TRIAGE_STATUSES:
            raise ValueError("INVALID_TRIAGE_STATUS")

        clean_ip = str(attacker_ip or "").strip()
        if clean_ip:
            try:
                clean_ip = str(ipaddress.ip_address(clean_ip))
            except ValueError:
                raise ValueError("INVALID_ATTACKER_IP") from None

        clean_note = _CTRL_RE.sub(" ", str(analyst_note or "")).strip()[:MAX_NOTE_LEN]
        clean_handover = _CTRL_RE.sub(" ", str(handover_action or "")).strip()[:MAX_HANDOVER_LEN]

        all_cases = self.load_all()
        prev = all_cases.get(cid) or {}
        now_iso = self._clock().isoformat()
        rec: dict[str, Any] = {
            "case_id": cid,
            "attacker_ip": clean_ip or str(prev.get("attacker_ip") or ""),
            "status": st,
            "analyst_note": clean_note,
            "handover_action": clean_handover,
            "revision": int(prev.get("revision") or 0) + 1,
            "created_at_utc": str(prev.get("created_at_utc") or now_iso),
            "updated_at_utc": now_iso,
        }
        all_cases[cid] = rec
        _atomic_write(
            self.path,
            {
                "schema_version": 1,
                "updated_at_utc": now_iso,
                "cases": all_cases,
            },
        )
        return rec
