"""Trusted local receipt registration; no collector, shell, network or model."""
from __future__ import annotations

import hashlib
import json
import re

from dashboard.asset_runtime_observation import AssetRuntimeObservationSource
from dashboard.bootstrap import _absolute_path, _local_path, _read_file
from dashboard.integrated_assets import SourcePin


def load_host_asset_runtime(selected):
    """Only operator-pinned local JSON can select an existing collection receipt."""
    def need(value):
        if not value:
            raise ValueError("HOST_ASSET_RUNTIME_CONFIGURATION_UNAVAILABLE")

    def unique(pairs):
        value = {}
        for key, item in pairs:
            need(key not in value)
            value[key] = item
        return value

    try:
        need(type(selected) is dict and set(selected) == {"path", "sha256"} and
             type(selected["sha256"]) is str and re.fullmatch(r"[a-f0-9]{64}", selected["sha256"]))
        raw = _read_file(_absolute_path(selected["path"]), 65536)
        need(hashlib.sha256(raw).hexdigest() == selected["sha256"])
        value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique,
                           parse_constant=lambda _: need(False))
        need(type(value) is dict and set(value) == {"schema_version", "entries"} and
             type(value["schema_version"]) is int and value["schema_version"] == 1 and
             type(value["entries"]) is list and 0 < len(value["entries"]) <= 16)
        sources, work_bindings = {}, {}
        for row in value["entries"]:
            need(type(row) is dict and set(row) == {"root", "receipt", "expected_subject", "observation_work_ids"})
            need(type(row["receipt"]) is dict and set(row["receipt"]) == {"relative_path", "byte_length", "sha256"})
            source = AssetRuntimeObservationSource(_local_path(row["root"]), SourcePin(**row["receipt"]), row["expected_subject"])
            asset_id = row["expected_subject"]["asset_id"]
            need(asset_id not in sources)
            sources[asset_id] = source
            work_ids = row["observation_work_ids"]
            need(type(work_ids) is list and len(work_ids) <= 128 and len(set(work_ids)) == len(work_ids))
            for work_id in work_ids:
                need(type(work_id) is str and re.fullmatch(
                    r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}", work_id))
                work_bindings.setdefault(work_id, set()).add(asset_id)
                need(len(work_bindings[work_id]) <= 1)
        return sources, {key: frozenset(value) for key, value in work_bindings.items()}
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise ValueError("HOST_ASSET_RUNTIME_CONFIGURATION_UNAVAILABLE") from None
