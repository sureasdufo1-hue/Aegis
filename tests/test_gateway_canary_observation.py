import json
from datetime import UTC, datetime, timedelta

import pytest

from dashboard import gateway_canary as canary
from dashboard.investigation_work import _context


@pytest.mark.parametrize("checked", [True, False])
def test_synthetic_marker_is_preserved_and_failure_clears_intake_cache(checked):
    class Source:
        broken = False

        def _run(self, args):
            if self.broken:
                return None
            if args[0] == "inspect":
                return b"/soc-wazuh-manager|wazuh/wazuh-manager:4.14.7|true"
            return json.dumps([{"manager_alert_id": "123.456", "manager_timestamp": (datetime.now(UTC) - timedelta(seconds=1)).isoformat(),
                "rule_id": "100135" if checked else "100136", "canary_sha256": "a" * 64, "input_provenance": "SYNTHETIC",
                "model_executed": "false"}]).encode()
    source = Source()
    snapshot = canary.read(source)
    identity = snapshot["rows"][0]["id"]
    value = _context(canary.context(identity))
    assert value["source_origin"] == "NOT_VERIFIED"
    assert value["native_facts"]["observation"]["synthetic_marker_present"] is True
    assert value["native_facts"]["model_executed"] is False
    assert value["native_facts"]["observation"]["signature"] == ("AI_DECEPTION_CANARY_CHECKED" if checked else "AI_DECEPTION_CANARY_LEAK")
    source.broken = True
    with pytest.raises(ValueError):
        canary.read(source)
    assert canary.context(identity) is None
