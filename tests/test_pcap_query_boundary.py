"""Synthetic query boundaries using the actual request model without app startup."""
import ast
from pathlib import Path

from fastapi import HTTPException
import pydantic
import pytest

from dashboard.pcap_carver import PcapCarverEngine, PcapIntegrityError


@pytest.fixture
def request_boundary(tmp_path):
    source = Path(__file__).resolve().parents[1] / 'dashboard/app.py'
    wanted = {'PcapCarveRequest', 'carve_pcap_session'}
    nodes = [node for node in ast.parse(source.read_bytes()).body
             if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name in wanted]
    assert len(nodes) == 2
    for node in nodes:
        node.decorator_list = []
    namespace = {name: getattr(pydantic, name) for name in
                 ('BaseModel', 'Field', 'ConfigDict', 'StrictBool', 'StrictInt', 'StrictStr')}
    namespace.update(HTTPException=HTTPException, PcapIntegrityError=PcapIntegrityError,
                     pcap_carver_engine=PcapCarverEngine(tmp_path, tmp_path / 'absent-manifest.json'))
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(source), 'exec'), namespace)
    return namespace['PcapCarveRequest'], namespace['carve_pcap_session']


@pytest.mark.parametrize('extra', [
    {'start_time': '2000-01-01T00:00:00Z'},
    {'end_time': '2000-01-01T00:00:00Z'},
    {'unexpected_filter': 'value'},
])
def test_engine_rejects_unknown_keys_before_reading_any_original(tmp_path, monkeypatch, extra):
    engine = PcapCarverEngine(tmp_path, tmp_path / 'not-present.json')
    reads = []

    def forbid_read(filename):
        reads.append(filename)
        raise AssertionError('Unsupported query must be rejected before original access')

    monkeypatch.setattr(engine, 'get_verified_capture', forbid_read)
    with pytest.raises(ValueError, match='Unsupported PCAP query'):
        engine.carve_by_query({'filename': 'capture.pcap', **extra})
    assert reads == []


@pytest.mark.parametrize('extra', [
    {'start_time': '2000-01-01T00:00:00Z'}, {'end_time': '2000-01-01T00:00:00Z'},
    {'unexpected_filter': 'value'},
])
def test_api_model_rejects_unknown_fields(request_boundary, extra):
    Request, _ = request_boundary
    with pytest.raises(pydantic.ValidationError):
        Request(filename='capture.pcap', **extra)


def test_api_model_retains_existing_engine_port_and_proto_aliases(request_boundary):
    Request, _ = request_boundary
    model = Request(filename='capture.pcap', port='22', proto=6)
    assert model.model_dump(exclude_none=True) == {
        'filename': 'capture.pcap', 'port': '22', 'proto': 6, 'bidirectional': False,
    }


@pytest.mark.parametrize('field', ['src_port', 'dest_port', 'dst_port', 'port', 'protocol', 'proto', 'sid'])
@pytest.mark.parametrize('value', [True, False, 22.0])
def test_api_model_does_not_coerce_boolean_or_float_to_integer_filter(request_boundary, field, value):
    Request, _ = request_boundary
    with pytest.raises(pydantic.ValidationError):
        Request(filename='capture.pcap', **{field: value})


@pytest.mark.parametrize('value', [0, 1, 'true', 'false'])
def test_api_bidirectional_requires_an_actual_boolean(request_boundary, value):
    Request, _ = request_boundary
    with pytest.raises(pydantic.ValidationError):
        Request(filename='capture.pcap', bidirectional=value)


@pytest.mark.parametrize('query', [
    {'dest_port': 22, 'port': 80},
    {'dst_port': '22', 'port': '80'},
    {'protocol': 'TCP', 'proto': 'UDP'},
])
def test_retained_alias_conflicts_still_reach_existing_handler_400(request_boundary, query):
    Request, handler = request_boundary
    with pytest.raises(HTTPException) as caught:
        handler(Request(**query))
    assert caught.value.status_code == 400
    assert 'Conflicting aliases' in caught.value.detail


@pytest.mark.parametrize('query', [
    {'src_port': 22, 'dest_port': '80', 'protocol': 'TCP'},
    {'port': '22', 'proto': 6, 'bidirectional': True},
    {'sid': 9000005, 'protocol': 1, 'bidirectional': False},
])
def test_valid_declared_integer_string_and_boolean_types_remain_unchanged(request_boundary, query):
    Request, _ = request_boundary
    dumped = Request(**query).model_dump(exclude_none=True)
    assert all(dumped[key] == value and type(dumped[key]) is type(value) for key, value in query.items())
