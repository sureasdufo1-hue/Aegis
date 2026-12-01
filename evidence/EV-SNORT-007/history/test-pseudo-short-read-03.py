"""Root-run stdlib probe: compile only AST-selected pseudo/need, never import job."""
import ast
import hashlib
import json
from pathlib import Path


SOURCE = Path(__file__).with_name('guest-native-job-03.py')
EXPECTED_SOURCE_SHA256 = '70fe1f4944daa55d7380073317272a7b04c006366021d8fa4e64f0b2a10a59d3'


class ShortReader:
    def __init__(self, pieces):
        self.pieces = list(pieces)
        self.requests = []
        self.eof_reads = 0
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.closed = True

    def read(self, size):
        assert 1 <= size <= 65536
        self.requests.append(size)
        if not self.pieces:
            self.eof_reads += 1
            return b''
        piece = self.pieces.pop(0)
        assert piece
        result = piece[:size]
        if len(piece) > size:
            self.pieces.insert(0, piece[size:])
        return result


def main():
    raw = SOURCE.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    assert digest == EXPECTED_SOURCE_SHA256, digest
    tree = ast.parse(raw, filename=str(SOURCE))
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                 and node.name in {'pseudo', 'need'}]
    assert sorted(node.name for node in functions) == ['need', 'pseudo']
    readers = []

    def fake_open(path, mode, buffering):
        assert path == 'injected-proc-file' and mode == 'rb' and buffering == 0
        return readers[-1]

    selected = ast.Module(body=functions, type_ignores=[])
    namespace = {'open': fake_open}
    exec(compile(ast.fix_missing_locations(selected), '<selected-functions-only>', 'exec'), namespace)
    cases = []
    for name, pieces, limit, expected in [
        ('short_reads_until_eof', [b'a', b'bc', b'def'], 6, b'abcdef'),
        ('empty_eof', [], 0, b''),
        ('exact_limit_requires_eof', [b'ab', b'cd'], 4, b'abcd'),
        ('multiple_chunks_and_cap', [b'x' * 70000, b'z'], 70001, b'x' * 70000 + b'z'),
    ]:
        reader = ShortReader(pieces)
        readers.append(reader)
        observed = namespace['pseudo']('injected-proc-file', limit)
        assert observed == expected and reader.eof_reads == 1 and reader.closed
        cases.append({'name': name, 'result': 'PASS', 'bytes': len(observed),
                      'actual_read_calls': len(reader.requests), 'eof_reads': reader.eof_reads})
    for name, pieces, limit in [
        ('short_read_then_over_limit', [b'a', b'b'], 1),
        ('zero_limit_nonempty', [b'a'], 0),
    ]:
        reader = ShortReader(pieces)
        readers.append(reader)
        try:
            namespace['pseudo']('injected-proc-file', limit)
        except RuntimeError as exc:
            assert str(exc) == 'PSEUDO_FILE_BYTE_BOUND' and reader.closed
        else:
            raise AssertionError('over-limit input accepted')
        cases.append({'name': name, 'result': 'PASS',
                      'actual_read_calls': len(reader.requests), 'closed_after_rejection': reader.closed})
    print(json.dumps({'result': 'PASS', 'scope': 'INJECTED_STDLIB_SHORT_READ_UNIT_PROBE',
                      'job_source_sha256': digest, 'job_import_or_native_execution': False,
                      'tests': cases}, sort_keys=True))


if __name__ == '__main__':
    main()
