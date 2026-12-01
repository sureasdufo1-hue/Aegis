"""Test generator provenance and file safety without rendering any images."""
import ast
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import generate_all_report_evidence_images as illustrations
from scripts.verify_master_release_gate import _validate_artifact


class FakeImage:
    def __init__(self, provenance='SYNTHETIC'):
        self.info = {'data_provenance': provenance}

    def save(self, stream, **kwargs):
        stream.write(b'non-raster unit-test fixture')


@pytest.fixture
def destination(tmp_path, monkeypatch):
    directory = tmp_path / 'docs/ai/synthetic/terminal_illustrations'
    monkeypatch.setattr(illustrations, 'BASE_DIR', tmp_path)
    monkeypatch.setattr(illustrations, 'OUTPUT_DIR', directory)
    return directory / 'example.jpg'


def test_new_illustration_has_explicit_metadata_and_cannot_satisfy_runtime_gate(destination):
    illustrations.save_illustration(FakeImage(), destination)
    metadata = json.loads(destination.with_name(destination.name + '.metadata.json').read_text(encoding='utf-8'))
    assert metadata['data_provenance'] == 'SYNTHETIC'
    assert metadata['runtime_gate_status'] == 'BLOCKED'
    assert metadata['sha256'] == hashlib.sha256(destination.read_bytes()).hexdigest()
    assert metadata['visible_label'] == illustrations.SYNTHETIC_LABEL
    root = illustrations.BASE_DIR
    result = _validate_artifact({'kind': 'screenshot', 'path': destination.relative_to(root).as_posix(),
                                 'sha256': metadata['sha256']}, root)
    assert result['status'] == 'BLOCKED'


def test_existing_image_is_never_overwritten(destination):
    destination.parent.mkdir(parents=True)
    destination.write_bytes(b'existing original')
    with pytest.raises(FileExistsError):
        illustrations.save_illustration(FakeImage(), destination)
    assert destination.read_bytes() == b'existing original'


def test_existing_metadata_is_never_overwritten(destination):
    destination.parent.mkdir(parents=True)
    sidecar = destination.with_name(destination.name + '.metadata.json')
    sidecar.write_text('retained metadata', encoding='utf-8')
    with pytest.raises(FileExistsError):
        illustrations.save_illustration(FakeImage(), destination)
    assert sidecar.read_text(encoding='utf-8') == 'retained metadata'
    assert not destination.exists()


def test_runtime_canvas_is_rejected_without_output(destination):
    with pytest.raises(ValueError, match='synthetic illustration canvas'):
        illustrations.save_illustration(FakeImage('RUNTIME'), destination)
    assert not destination.parent.exists()


def test_output_cannot_escape_synthetic_directory(destination):
    outside = illustrations.BASE_DIR / 'evidence/original.jpg'
    with pytest.raises(ValueError):
        illustrations.save_illustration(FakeImage(), outside)
    assert not outside.exists()


def test_canvas_reserves_visible_provenance_footer_without_rendering(monkeypatch):
    image = FakeImage()
    calls = []

    class FakeDraw:
        def rectangle(self, *args, **kwargs):
            calls.append(('rectangle', args, kwargs))

        def text(self, *args, **kwargs):
            calls.append(('text', args, kwargs))

    monkeypatch.setattr(illustrations, 'Image', SimpleNamespace(new=lambda mode, size, color: calls.append(('canvas', size)) or image))
    monkeypatch.setattr(illustrations, 'ImageDraw', SimpleNamespace(Draw=lambda value: FakeDraw()))
    monkeypatch.setattr(illustrations, 'ImageFont', object())
    monkeypatch.setattr(illustrations, 'get_console_font', lambda size: object())
    result, _ = illustrations.create_tty_base(1350, 730)
    assert result.info['data_provenance'] == 'SYNTHETIC'
    assert ('canvas', (1350, 778)) in calls
    assert any(call[0] == 'text' and call[1][1] == illustrations.SYNTHETIC_LABEL for call in calls)


def test_missing_renderer_fails_before_output(monkeypatch, destination):
    monkeypatch.setattr(illustrations, 'Image', None)
    with pytest.raises(RuntimeError, match='Pillow is required'):
        illustrations.create_tty_base()
    assert not destination.parent.exists()


def test_generator_entrypoints_cannot_bypass_labelled_save_helper():
    tree = ast.parse(Path(illustrations.__file__).read_text(encoding='utf-8'))
    generators = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name.startswith('generate_')]
    assert len(generators) == 13
    for function in generators:
        calls = [node for node in ast.walk(function) if isinstance(node, ast.Call)]
        assert any(isinstance(call.func, ast.Name) and call.func.id == 'save_illustration' for call in calls)
        assert not any(isinstance(call.func, ast.Attribute) and call.func.attr == 'save' for call in calls)
