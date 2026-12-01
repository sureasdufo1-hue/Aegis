"""Legacy source preservation plus current offline draft/local API contracts.

The 8.17.3 Compose/config/pipeline assertions preserve historical source only;
they neither authorize activation nor prove safe configuration or native PASS.
Current 8.19.20 reader details are tested in test_elk_reader_contract.py. Source
presence does not attest a running container, license, ingestion or dashboard.
"""

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_docker_compose_elk_structure_and_port_isolation():
    compose_file = REPO_ROOT / "infrastructure" / "elk" / "docker-compose.elk.yml"
    assert compose_file.exists(), "docker-compose.elk.yml must exist"

    with open(compose_file, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    services = data.get("services", {})
    assert "soc-elasticsearch" in services, "soc-elasticsearch service must be defined"

    es = services["soc-elasticsearch"]
    assert "elasticsearch:8.17.3" in es["image"], "Elasticsearch must be pinned to 8.17.3"
    assert es["restart"] == "unless-stopped"

    # Verify Port Isolation: MUST NOT collide with Wazuh 9200
    ports = [str(p) for p in es.get("ports", [])]
    assert any("9201:9200" in p or "ES_PORT:-9201" in p for p in ports), \
        "Elasticsearch must be exposed on 9201 to prevent conflict with Wazuh 9200"
    assert not any("127.0.0.1:9200:9200" in p or p == "9200:9200" for p in ports), \
        "Elasticsearch must NOT bind to 9200 directly (collision with Wazuh Indexer)"

    # Verify Single-Node Discovery Environment
    env = es.get("environment", [])
    env_str = str(env)
    assert "discovery.type=single-node" in env_str, "Single-node discovery must be set"
    assert "xpack.security.enabled=true" in env_str, "X-Pack security must be enabled"

    # Verify Network Isolation
    networks = es.get("networks", [])
    assert "soc-elk-net" in networks, "Service must belong to soc-elk-net bridge"


def test_elasticsearch_yml_configuration():
    cfg_file = REPO_ROOT / "infrastructure" / "elk" / "config" / "elasticsearch.yml"
    assert cfg_file.exists(), "elasticsearch.yml must exist"

    content = cfg_file.read_text(encoding="utf-8")
    cfg = yaml.safe_load(content)

    assert cfg.get("cluster.name") == "soc-elk-cluster"
    assert cfg.get("node.name") == "soc-elasticsearch"
    assert cfg.get("discovery.type") == "single-node"
    assert cfg.get("xpack.security.enabled") is True
    assert cfg.get("network.host") == "0.0.0.0"


def test_kibana_structure_and_configuration():
    compose_file = REPO_ROOT / "infrastructure" / "elk" / "docker-compose.elk.yml"
    with open(compose_file, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    services = data.get("services", {})
    assert "soc-kibana" in services, "soc-kibana service must be defined"

    kib = services["soc-kibana"]
    assert "kibana:8.17.3" in kib["image"], "Kibana must be pinned to 8.17.3"
    assert kib["depends_on"]["soc-elasticsearch"]["condition"] == "service_healthy"

    # Verify Port Isolation: Port 5602 to eliminate collision with Wazuh 5601
    ports = [str(p) for p in kib.get("ports", [])]
    assert any("5602:5601" in p or "KIBANA_PORT:-5602" in p for p in ports), \
        "Kibana must be exposed on host port 5602"

    cfg_file = REPO_ROOT / "infrastructure" / "elk" / "config" / "kibana.yml"
    assert cfg_file.exists(), "kibana.yml must exist"
    cfg = yaml.safe_load(cfg_file.read_text(encoding="utf-8"))
    assert cfg.get("server.name") == "soc-kibana"
    assert cfg.get("server.port") == 5601
    assert "soc-elasticsearch:9200" in str(cfg.get("elasticsearch.hosts"))
    assert cfg.get("elasticsearch.username") == "kibana_system"


def test_env_elk_example_placeholders():
    env_example = REPO_ROOT / "infrastructure" / "elk" / ".env.elk.example"
    assert env_example.exists(), ".env.elk.example must exist"

    content = env_example.read_text(encoding="utf-8")
    assert "ELASTIC_PASSWORD=" in content
    assert "ES_PORT=9201" in content
    assert "KIBANA_PORT=5602" in content
    # Ensure no actual sensitive passwords are committed
    assert "changeme" in content.lower()


def test_elk_documentation_specifications_presence():
    elk_docs = REPO_ROOT / "docs" / "elk"
    assert elk_docs.exists(), "docs/elk directory must exist"

    required_docs = [
        "README.md",
        "01-ELK-ARCHITECTURE.md",
        "02-ELK-NETWORK-DESIGN.md",
        "03-LOG-SOURCE-INVENTORY.md",
        "04-DATA-STREAM-DESIGN.md",
        "05-ECS-MAPPING.md",
    ]

    for doc in required_docs:
        doc_path = elk_docs / doc
        assert doc_path.exists(), f"Required document {doc} must exist"
        content = doc_path.read_text(encoding="utf-8")
        assert len(content) > 500, f"Document {doc} must have substantive content"


def test_wazuh_vs_elk_port_matrix_non_interference():
    # The legacy path delegates to this single canonical source through Compose include.
    wazuh_compose = REPO_ROOT / "wazuh" / "docker" / "docker-compose.yml"
    elk_compose = REPO_ROOT / "infrastructure" / "elk" / "docker-compose.elk.yml"

    assert wazuh_compose.exists()
    assert elk_compose.exists()

    with open(wazuh_compose, "r", encoding="utf-8") as f:
        w_data = yaml.safe_load(f)
    with open(elk_compose, "r", encoding="utf-8") as f:
        e_data = yaml.safe_load(f)

    # Extract exposed host ports
    def extract_host_port(p_str: str) -> str:
        parts = p_str.split(":")
        if len(parts) == 3:
            return parts[1]
        elif len(parts) == 2:
            return parts[0]
        return p_str

    w_ports = [extract_host_port(str(p)) for s in w_data.get("services", {}).values() for p in s.get("ports", [])]
    e_ports = [extract_host_port(str(p)) for s in e_data.get("services", {}).values() for p in s.get("ports", [])]

    # Verify no host port overlap
    assert "9200" in w_ports, "Wazuh Indexer uses 9200"
    assert "9200" not in e_ports, "ELK must not bind host 9200"
    assert any("9201" in p for p in e_ports), "ELK must bind host 9201"


def test_logstash_structure_and_pipeline_configuration():
    compose_file = REPO_ROOT / "infrastructure" / "elk" / "docker-compose.elk.yml"
    with open(compose_file, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    services = data.get("services", {})
    assert "soc-logstash" in services, "soc-logstash service must be defined"

    ls = services["soc-logstash"]
    assert "logstash:8.17.3" in ls["image"], "Logstash must be pinned to 8.17.3"
    assert ls["depends_on"]["soc-elasticsearch"]["condition"] == "service_healthy"

    # Verify Ingestion Ports
    ports = [str(p) for p in ls.get("ports", [])]
    assert any("5044" in p for p in ports), "Beats port 5044 must be exposed"
    assert any("5514" in p and "udp" in p for p in ports), "Syslog UDP 5514 must be exposed"

    # Verify logstash.yml
    cfg_file = REPO_ROOT / "infrastructure" / "elk" / "config" / "logstash.yml"
    assert cfg_file.exists(), "logstash.yml must exist"
    cfg = yaml.safe_load(cfg_file.read_text(encoding="utf-8"))
    assert cfg.get("node.name") == "soc-logstash"
    assert cfg.get("queue.type") == "persisted"
    assert cfg.get("dead_letter_queue.enable") is True

    # Verify pipelines.yml
    pipelines_file = REPO_ROOT / "infrastructure" / "elk" / "config" / "pipelines.yml"
    assert pipelines_file.exists(), "pipelines.yml must exist"
    pipelines = yaml.safe_load(pipelines_file.read_text(encoding="utf-8"))
    pipeline_ids = [p["pipeline.id"] for p in pipelines]
    expected_ids = ["suricata-beats", "snort-alerts", "firewall-traffic", "wazuh-alerts"]
    for eid in expected_ids:
        assert eid in pipeline_ids, f"Pipeline {eid} must be defined in pipelines.yml"

    # Verify pipeline config files exist
    pipeline_dir = REPO_ROOT / "infrastructure" / "elk" / "pipeline"
    assert (pipeline_dir / "suricata.conf").exists()
    assert (pipeline_dir / "snort.conf").exists()
    assert (pipeline_dir / "firewall.conf").exists()
    assert (pipeline_dir / "wazuh.conf").exists()


def test_suricata_pipeline_configuration_and_ecs_mapping():
    conf_path = REPO_ROOT / "infrastructure" / "elk" / "pipeline" / "suricata.conf"
    assert conf_path.exists(), "suricata.conf must exist"

    content = conf_path.read_text(encoding="utf-8")
    assert "port => 5044" in content, "Beats input on 5044 must be configured"
    assert "logs-suricata.eve-default" in content, "Target index must be logs-suricata.eve-default"
    assert "[event][dataset]\" => \"suricata.eve\"" in content
    assert "[observer][name]\" => \"suricata\"" in content
    assert "[threat][framework]\" => \"MITRE ATT&CK\"" in content
    assert "[related][ip]" in content

    # Check verification script presence
    v_script = REPO_ROOT / "infrastructure" / "elk" / "scripts" / "verify_suricata_ingest.py"
    assert v_script.exists(), "verify_suricata_ingest.py must exist"


def test_snort_pipeline_configuration_and_ecs_mapping():
    conf_path = REPO_ROOT / "infrastructure" / "elk" / "pipeline" / "snort.conf"
    assert conf_path.exists(), "snort.conf must exist"

    content = conf_path.read_text(encoding="utf-8")
    assert "port => 5045" in content, "TCP input on 5045 must be configured"
    assert "logs-snort.alert-default" in content, "Target index must be logs-snort.alert-default"
    assert "[event][dataset]\" => \"snort.alert\"" in content
    assert "[observer][name]\" => \"snort\"" in content
    assert "[threat][framework]\" => \"MITRE ATT&CK\"" in content
    assert "[related][ip]" in content

    # Check verification script presence
    v_script = REPO_ROOT / "infrastructure" / "elk" / "scripts" / "verify_snort_ingest.py"
    assert v_script.exists(), "verify_snort_ingest.py must exist"


def test_firewall_pipeline_configuration_and_ecs_mapping():
    conf_path = REPO_ROOT / "infrastructure" / "elk" / "pipeline" / "firewall.conf"
    assert conf_path.exists(), "firewall.conf must exist"

    content = conf_path.read_text(encoding="utf-8")
    assert "port => 5514" in content, "Syslog UDP input on 5514 must be configured"
    assert "logs-firewall.traffic-default" in content, "Target index must be logs-firewall.traffic-default"
    assert "[event][dataset]\" => \"firewall.traffic\"" in content
    assert "[observer][name]\" => \"soc-gateway\"" in content
    assert "[event][module]\" => \"nftables\"" in content
    assert "[event][action]\" => \"drop\"" in content
    assert "[event][action]\" => \"forward\"" in content
    assert "[related][ip]" in content

    # Check verification script presence
    v_script = REPO_ROOT / "infrastructure" / "elk" / "scripts" / "verify_firewall_ingest.py"
    assert v_script.exists(), "verify_firewall_ingest.py must exist"


def test_wazuh_pipeline_configuration_and_ecs_mapping():
    conf_path = REPO_ROOT / "infrastructure" / "elk" / "pipeline" / "wazuh.conf"
    assert conf_path.exists(), "wazuh.conf must exist"

    content = conf_path.read_text(encoding="utf-8")
    assert "port => 5046" in content, "TCP input on 5046 must be configured"
    assert "alerts.json" in content, "File input for alerts.json must be configured"
    assert "logs-wazuh.alert-default" in content, "Target index must be logs-wazuh.alert-default"
    assert "[event][dataset]\" => \"wazuh.alert\"" in content
    assert "[observer][name]\" => \"wazuh\"" in content
    assert "[event][module]\" => \"wazuh\"" in content
    assert "[threat][framework]\" => \"MITRE ATT&CK\"" in content
    assert "[related][ip]" in content

    # Check verification script presence
    v_script = REPO_ROOT / "infrastructure" / "elk" / "scripts" / "verify_wazuh_ingest.py"
    assert v_script.exists(), "verify_wazuh_ingest.py must exist"


def test_cross_stream_search_and_aggregation_script_presence():
    script_path = REPO_ROOT / "infrastructure" / "elk" / "scripts" / "verify_cross_stream_search.py"
    assert script_path.exists(), "verify_cross_stream_search.py must exist"

    content = script_path.read_text(encoding="utf-8")
    assert "INDEX_PATTERN = \"logs-*\"" in content
    assert "10.77.20.20" in content
    assert "by_module" in content
    assert "by_technique" in content or "techniques" in content
    assert "severities" in content


def test_ilm_policy_and_verification_script():
    script_path = REPO_ROOT / "infrastructure" / "elk" / "scripts" / "verify_ilm_policy.py"
    assert script_path.exists(), "verify_ilm_policy.py must exist"

    content = script_path.read_text(encoding="utf-8")
    assert "soc-security-logs-ilm" in content
    assert "365d" in content
    assert "logs-suricata.eve-default" in content
    assert "logs-snort.alert-default" in content
    assert "logs-firewall.traffic-default" in content
    assert "logs-wazuh.alert-default" in content


def test_kibana_dashboard_and_provisioning_script():
    """Offline saved-object drafts cannot enrich or update Elasticsearch logs."""
    import runpy

    script_path = REPO_ROOT / "infrastructure" / "elk" / "scripts" / "provision_kibana_dashboard.py"
    assert script_path.exists(), "provision_kibana_dashboard.py must exist"

    content = script_path.read_text(encoding="utf-8")
    assert "_update_by_query" not in content
    assert "source.geo.location" not in content
    module = runpy.run_path(str(script_path), run_name="offline_kibana_source_test")
    unconfigured = module["build_draft"]("SYNTHETIC")
    assert unconfigured["query_ready"] is False
    assert all(panel["status"] == "FIELD_UNAVAILABLE" for panel in unconfigured["panels"])
    draft = module["build_draft"]("SYNTHETIC", fields=module["FIELD_TYPES"])
    assert draft["stream"] == "logs-wazuh.alert-default"
    assert draft["time_field"] == "event.ingested" and draft["provenance"] == "SYNTHETIC"
    dashboard = next(obj for obj in draft["objects"] if obj["type"] == "dashboard")
    import json

    assert len(json.loads(dashboard["attributes"]["panelsJSON"])) == 6
    assert dashboard["attributes"]["refreshInterval"]["pause"] is True


def test_correlation_rules_and_eql_queries():
    script_path = REPO_ROOT / "infrastructure" / "elk" / "scripts" / "verify_correlation_rules.py"
    assert script_path.exists(), "verify_correlation_rules.py must exist"

    content = script_path.read_text(encoding="utf-8")
    assert "INC-ELK-CORR-001" in content
    assert "sequence by source.ip.keyword" in content
    assert "nftables" in content
    assert "wazuh" in content
    assert "T1046" in content
    assert "T1190" in content
    assert "T1110" in content
    assert "T1078" in content


def test_fastapi_elk_endpoints(monkeypatch):
    """Only route forwarding/no-store is tested; synthetic functions do no IO."""
    from fastapi.testclient import TestClient

    import dashboard.app as api

    calls = []
    fixtures = {
        "get_elk_cluster_health": {"status": "CONNECTED", "cluster_status": "UNKNOWN"},
        "get_elk_stats": {"status": "CONNECTED", "total_documents": 0},
        "get_elk_events": {"status": "CONNECTED", "total": 0, "count": 0, "events": []},
        "get_elk_timeline": {"status": "CONNECTED", "total": 0, "timeline": []},
    }
    def stub(name):
        def selected(**kwargs):
            calls.append((name, kwargs))
            return fixtures[name]
        return selected
    for name in fixtures:
        monkeypatch.setattr(api, name, stub(name))
    client = TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 50000))
    for path, name in (("health", "get_elk_cluster_health"), ("stats", "get_elk_stats"),
                       ("events?limit=5", "get_elk_events"), ("timeline/10.77.20.20", "get_elk_timeline")):
        result = client.get("/api/elk/" + path)
        assert result.status_code == 200 and result.json() == fixtures[name]
        assert result.headers["cache-control"] == "no-store"
    assert calls[2][1]["limit"] == 5 and calls[2][1]["provenance"] is None
    assert calls[2][1]["agent_id"] is calls[2][1]["rule_id"] is None
    assert calls[3][1]["ip"] == "10.77.20.20"
    filtered = client.get("/api/elk/events?agent_id=00000002&rule_id=0000100130")
    assert filtered.status_code == 200 and filtered.headers["cache-control"] == "no-store"
    assert calls[-1][0] == "get_elk_events"
    assert calls[-1][1]["agent_id"] == "00000002" and calls[-1][1]["rule_id"] == "0000100130"
    before = len(calls)
    assert client.get("/api/elk/events?unknown=value").status_code == 400
    assert client.get("/api/elk/events?limit=1&limit=2").status_code == 400
    assert client.get("/api/elk/events?agent_id=001&agent_id=002").status_code == 400
    assert client.get("/api/elk/events?rule_id=5715&rule_id=5716").status_code == 400
    assert client.get("/api/elk/health", headers={"Origin": "https://example.invalid"}).status_code == 403
    remote = TestClient(api.app, base_url="http://127.0.0.1:8878", client=("10.77.20.20", 50001))
    assert remote.get("/api/elk/health").status_code == 403
    assert len(calls) == before


def test_elk_unavailable_is_not_reported_as_green():
    from fastapi.testclient import TestClient

    import dashboard.app as api
    import dashboard.elk_client as elk

    elk.configure_elk_reader(None)
    client = TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 50000))
    result = client.get("/api/elk/health")
    assert result.status_code == 503
    data = result.json()
    assert data["status"] == "UNAVAILABLE" and data["cluster_status"] == "UNKNOWN"
    assert data["nodes"] is None and data["kibana"]["available"] is None
    for path, total in (("events", "total"), ("stats", "total_documents"), ("timeline/10.77.20.20", "total")):
        result = client.get("/api/elk/" + path)
        assert result.status_code == 503 and result.json()[total] is None
        assert result.headers["cache-control"] == "no-store"


def test_elk_final_release_gate_script():
    script_path = REPO_ROOT / "infrastructure" / "elk" / "scripts" / "verify_elk_final_release.py"
    assert script_path.exists(), "verify_elk_final_release.py must exist"

    content = script_path.read_text(encoding="utf-8")
    assert "GATE-CONTAINER-01" in content
    assert "GATE-PORT-ISOLATION-01" in content
    assert "GATE-CLUSTER-GREEN-01" in content
    assert "GATE-TELEMETRY-COVERAGE-01" in content
    assert "GATE-CROSS-STREAM-01" in content
    assert "GATE-ILM-POLICY-01" in content
    assert "GATE-KIBANA-DASHBOARD-01" in content
    assert "GATE-FASTAPI-CONSOLE-01" in content











