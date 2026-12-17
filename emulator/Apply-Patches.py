"""Reconstruct exact historical source replacements from minimal changed lines."""
from pathlib import Path
import argparse
import hashlib
import json


def reconstruct(raw, row):
    if row.get('base_transform', 'none') == 'lf-to-crlf':
        if b'\r\n' in raw:
            raise ValueError('Unexpected original line endings')
        raw = raw.replace(b'\n', b'\r\n')
    elif row.get('base_transform', 'none') != 'none':
        raise ValueError('Unknown source normalization')
    result = bytearray()
    position = 0
    for span in row['spans']:
        offset = span['offset']
        old = bytes.fromhex(span['old_hex'])
        if not position <= offset <= len(raw) or raw[offset:offset+len(old)] != old:
            raise ValueError('Unexpected source span: ' + row['path'])
        result.extend(raw[position:offset])
        result.extend(bytes.fromhex(span['new_hex']))
        position = offset + len(old)
    result.extend(raw[position:])
    output = bytes(result)
    if hashlib.sha256(output).hexdigest() != row['patched_sha256']:
        raise ValueError('Output source hash differs: ' + row['path'])
    return output


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    args = parser.parse_args()
    root = args.source.resolve()
    bundle = Path(__file__).resolve().parent
    expected = json.loads((bundle / 'source-manifest.json').read_text(encoding='utf-8'))
    deltas = json.loads((bundle / 'source-deltas.json').read_text(encoding='utf-8'))
    by_path = {r['path']: r for r in expected['files']}
    if {r['path'] for r in deltas['files']} != set(by_path) or len(deltas['files']) != len(by_path):
        raise ValueError('Source delta membership differs')
    pending = []
    for row in deltas['files']:
        for field in ('original_sha256', 'patched_sha256'):
            if row[field] != by_path[row['path']][field]:
                raise ValueError('Source identity differs')
        target = (root / row['path']).resolve()
        if not target.is_relative_to(root):
            raise ValueError('Source path escapes root')
        raw = target.read_bytes()
        identity = hashlib.sha256(raw).hexdigest()
        if identity == row['patched_sha256']:
            continue
        if identity != row['original_sha256']:
            raise ValueError('Unexpected original source: ' + row['path'])
        pending.append((target, reconstruct(raw, row)))
    # Validate every input and output before changing any file.
    for target, output in pending:
        target.write_bytes(output)
    print('Four source identities verified; exact historical outputs; changed files: ' + str(len(pending)))


if __name__ == '__main__':
    main()
