"""Source-derived question targets preserved separately from model prose."""
from __future__ import annotations

import re

ROLES = frozenset({"REGISTERED_ADDRESS_CANDIDATE_NOT_CURRENT_IDENTITY", "SOURCE_OBSERVATION_NOT_VERIFIED",
                   "HISTORICAL_REFERENCE_NOT_CURRENT_FACT", "SUPPORTING_REFERENCE_NOT_VERDICT"})


def valid_target(value, references):
    if type(value) is not dict or set(value) != {"id", "label", "role", "field", "address", "source_sha256", "reference_sha256s"}:
        return False
    hashes = value["reference_sha256s"]
    return (type(value["id"]) is str and re.fullmatch(r"[CE][1-9][0-9]?", value["id"]) is not None and
            type(value["label"]) is str and 1 <= len(value["label"]) <= 200 and
            type(value["role"]) is str and value["role"] in ROLES and
            (value["field"] is None or type(value["field"]) is str) and value["field"] in {None, "src_ip", "dst_ip", "agent_ip"} and
            (value["address"] is None or type(value["address"]) is str and len(value["address"]) <= 80) and
            type(hashes) is dict and set(hashes) == set(references) and "O1" in hashes and
            all(type(digest) is str and re.fullmatch(r"[a-f0-9]{64}", digest) for digest in hashes.values()) and
            value["source_sha256"] == hashes["O1"])


def target_description(target):
    """Display only trusted target facts; never repair generated question text."""
    return target["label"] + (f" · {target['field']} = {target['address']}" if target["field"] else "")
