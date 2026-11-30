"""Trusted console stop signal must leave the owned model context normally."""
import runpy
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from dashboard import bootstrap, host_model


def test_stop_file_exits_server_then_releases_owned_model_context(tmp_path, monkeypatch):
    signal = tmp_path / 'operator.stop'
    events = []
    state = {'model_status': 'ACTIVE'}
    application = SimpleNamespace(state=SimpleNamespace(host_console_bootstrap=state))
    monkeypatch.setattr(bootstrap, 'configure_host_console', lambda _: (application, {'port': 8878}))
    @contextmanager
    def model_context(app, config):
        events.append('model_entered')
        try:
            yield None
        finally:
            events.append('model_released')
    monkeypatch.setattr(host_model, 'optional_host_model', model_context)
    class Server:
        should_exit = False
        def __init__(self, config):
            assert config['host'] == '127.0.0.1'
        def run(self):
            events.append('server_entered')
            signal.write_text('explicit local stop')
            deadline = time.monotonic() + 3
            while not self.should_exit and time.monotonic() < deadline:
                time.sleep(0.01)
            assert self.should_exit
            events.append('server_exited')
    monkeypatch.setitem(sys.modules, 'uvicorn', SimpleNamespace(Server=Server, Config=lambda app, **kw: kw))
    main = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'scripts/run_soc_console.py'))['main']
    assert main(['--config', str(tmp_path / 'config.json'), '--stop-file', str(signal)]) == 0
    assert events == ['model_entered', 'server_entered', 'server_exited', 'model_released']


def test_existing_stop_file_is_rejected_before_model_or_server_start(tmp_path):
    signal = tmp_path / 'already.stop'
    signal.touch()
    main = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'scripts/run_soc_console.py'))['main']
    with pytest.raises(SystemExit):
        main(['--config', str(tmp_path / 'config.json'), '--stop-file', str(signal)])
