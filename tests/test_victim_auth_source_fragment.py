"""Source selection policy only; runtime delivery requires separate evidence."""
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

FRAGMENT = Path(__file__).resolve().parents[1] / 'wazuh/agents/victim-auth-source.localfile.xml'


def test_fragment_replaces_journal_scope_without_adding_an_auth_collector():
    root = ET.parse(FRAGMENT).getroot()
    assert root.tag == 'localfile'
    assert [child.tag for child in root] == ['log_format', 'location', 'filter']
    assert root.findtext('location') == root.findtext('log_format') == 'journald'
    assert root.find('filter').attrib == {'field': 'SYSLOG_IDENTIFIER', 'ignore_if_missing': 'yes'}


@pytest.mark.parametrize('identifier', ['sshd', 'sshd-session', 'sshd-auth'])
def test_ssh_journal_copy_is_excluded(identifier):
    pattern = ET.parse(FRAGMENT).getroot().findtext('filter')
    assert re.fullmatch(pattern, identifier) is None


@pytest.mark.parametrize('identifier', ['python3', 'soc-victim-web', 'sudo', 'systemd', 'sshd-monitor', ''])
def test_other_journal_identifiers_are_retained(identifier):
    pattern = ET.parse(FRAGMENT).getroot().findtext('filter')
    assert re.fullmatch(pattern, identifier) is not None
