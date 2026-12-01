"""Exercise the read-only report with synthetic cmdlets, never real Hyper-V."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SHELL = shutil.which('pwsh') or shutil.which('powershell')
SCRIPT = Path(__file__).resolve().parents[1] / 'infrastructure/hyper-v/Test-SocPortMirroring.ps1'
pytestmark = pytest.mark.skipif(SHELL is None, reason='Native PowerShell is required for this report test')


def run_report(mode):
    command = r'''
function Get-VMNetworkAdapter {
    [CmdletBinding()] param([string]$VMName)
    if ($env:SOC_MIRROR_TEST_MODE -eq 'denied') { throw 'access denied fixture' }
    if ($VMName -eq 'soc-victim') {
        $name = if ($env:SOC_MIRROR_TEST_MODE -eq 'wrong-name') { 'wrong-name' } else { 'nic-victim' }
        [pscustomobject]@{Name=$name; SwitchName='soc-vsw-victim'; PortMirroringMode='Source'; MacAddress='TEST-VICTIM'; IPAddresses=@()}
    } else {
        [pscustomobject]@{Name='nic-monitor'; SwitchName='soc-vsw-victim'; PortMirroringMode='Destination'; MacAddress='TEST-MONITOR'; IPAddresses=@()}
        if ($env:SOC_MIRROR_TEST_MODE -eq 'duplicate') {
            [pscustomobject]@{Name='nic-monitor'; SwitchName='soc-vsw-victim'; PortMirroringMode='Destination'; MacAddress='TEST-DUPLICATE'}
        }
        $mgmtMode = if ($env:SOC_MIRROR_TEST_MODE -eq 'wrong-mgmt') { 'Destination' } else { 'None' }
        [pscustomobject]@{Name='nic-mgmt'; SwitchName='soc-vsw-mgmt'; PortMirroringMode=$mgmtMode; MacAddress='TEST-MGMT'}
    }
}
$report = & $env:SOC_MIRROR_TEST_SCRIPT
$report | ConvertTo-Json -Depth 8 -Compress
'''
    env = {**os.environ, 'SOC_MIRROR_TEST_MODE': mode, 'SOC_MIRROR_TEST_SCRIPT': str(SCRIPT)}
    proc = subprocess.run([SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', command],
                          env=env, capture_output=True, text=True, encoding='utf-8', timeout=30)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.lstrip('\ufeff'))


def test_correct_configuration_does_not_prove_guest_ip_or_packets():
    report = run_report('correct')
    assert report['ConfigurationResult'] == 'PASS'
    assert report['OverallResult'] == 'BLOCKED'
    assert report['SensorNoIPCompliant'] is None
    assert report['SensorNoIPVerification'] == report['PacketVisibility'] == 'NOT VERIFIED'


@pytest.mark.parametrize('mode', ['wrong-name', 'duplicate', 'wrong-mgmt'])
def test_observed_bad_configuration_fails_configuration_only(mode):
    report = run_report(mode)
    assert report['ConfigurationResult'] == 'FAIL'
    assert report['OverallResult'] == 'BLOCKED'
    assert report['SensorNoIPCompliant'] is None


def test_permission_failure_is_blocked_not_an_invented_runtime_failure():
    report = run_report('denied')
    assert report['ConfigurationResult'] == report['OverallResult'] == 'BLOCKED'
    assert report['VictimAdapter'] is None
