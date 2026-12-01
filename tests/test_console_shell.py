"""Deferred console document contracts; not browser or accessibility acceptance."""
from html.parser import HTMLParser
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

import dashboard.app as dashboard_app


class Document(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.tags = []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


@pytest.fixture
def client():
    return TestClient(dashboard_app.app)


def test_console_shell_is_same_origin_and_has_no_inline_execution_surface(client):
    response = client.get("/")
    assert response.status_code == 200
    parsed = Document(response.text)
    scripts = [attrs for tag, attrs in parsed.tags if tag == "script"]
    assert scripts
    for attrs in scripts:
        source = attrs.get("src", "")
        assert source.startswith("/static/")
        assert not urlsplit(source).netloc
    for _tag, attrs in parsed.tags:
        assert not any(name.lower().startswith("on") for name in attrs)
        for name in ("src", "href"):
            value = attrs.get(name, "")
            assert not value.lower().startswith(("javascript:", "data:text/html"))
            if value.startswith(("http://", "https://", "//")):
                pytest.fail("Console shell must not load remote assets")
    policy = response.headers["content-security-policy"]
    assert "script-src 'self'" in policy
    assert "connect-src 'self'" in policy
    assert "object-src 'none'" in policy
    assert "frame-ancestors 'none'" in policy
    assert "'unsafe-inline'" not in policy
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("name", ["workspace.js", "investigation-work.js", "operations-overview.js",
                                  "operations-overview.css", "vendor/tabler-icons/activity.svg",
                                  "vendor/tabler-icons/terminal-2.svg", "vendor/tabler-icons/world-www.svg",
                                  "vendor/tabler-icons/clipboard-list.svg", "vendor/tabler-icons/database.svg"])
def test_workspace_script_is_published_only_through_the_console_static_boundary(client, name):
    response = client.get(f"/static/{name}")
    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-cache"


def test_shell_bootstraps_no_embedded_example_case_or_predeclared_success(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "IR-06" not in response.text
    assert "TRUE_POSITIVE" not in response.text
    assert "CONTAINED" not in response.text
    assert "95/100" not in response.text
    assert "0.4s" not in response.text
    assert "1.2s" not in response.text
    assert "attackSimulatorModal" not in response.text
    assert "openIncidentReportModal" not in response.text
    assert "incidentReportModal" not in response.text


def test_shell_exposes_status_and_primary_navigation_without_js_execution(client):
    response = client.get("/")
    parsed = Document(response.text)
    assert any(tag == "main" for tag, _attrs in parsed.tags)
    assert any(tag == "nav" for tag, _attrs in parsed.tags)
    assert any(attrs.get("aria-live") in ("polite", "assertive") or attrs.get("role") == "status"
               for _tag, attrs in parsed.tags)
    assert any(tag == "button" and attrs.get("type", "button") == "button"
               for tag, attrs in parsed.tags)
    assert "운영 현황" in response.text
    assert "조사 작업대" in response.text


@pytest.mark.parametrize("path", ["/static/threat_matrix.html", "/static/world-110m.json",
                                 "/static/../templates/index.html"])
def test_legacy_assets_cannot_be_reopened_through_the_console_static_mount(client, path):
    assert client.get(path).status_code == 404


def test_legacy_visualization_entry_is_explicitly_retired(client):
    response = client.get("/threat-matrix")
    assert response.status_code == 410
