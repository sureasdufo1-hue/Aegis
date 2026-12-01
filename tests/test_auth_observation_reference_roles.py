"""Constructed authentication metadata; no new native authentication activity."""
from test_auth_observations import NOW, raw, snapshot
from test_observation_intelligence import build, work

from dashboard.auth_observations import authentication_observation_context


def test_auth_reference_labels_manager_time_and_keeps_unknown_field_roles():
    value = snapshot([raw("5760")])
    selected = work()
    selected["context"] = authentication_observation_context(value, value["rows"][0]["id"], now=NOW)
    intelligence = build(selected, now=NOW)
    observation, reference = intelligence["observation"], intelligence["references"][0]
    assert "Manager 기록 시각 " + observation["manager_timestamp"] in reference["text"]
    assert "원 시각" not in reference["text"]
    assert "발생 시각·목적 IP·탐지 서명은 미제공" in reference["text"]
    assert observation["timestamp"] is observation["dst_ip"] is observation["signature"] is None
    assert observation["agent_ip"] is not None and observation["decoder"] == "sshd"
