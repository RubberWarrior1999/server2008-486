"""Verify this source snapshot without importing historical modules or starting VMs."""
from pathlib import Path, PurePosixPath
import ast
import hashlib
import json
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / 'FILES-SHA256.json'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inside(relative):
    parts = PurePosixPath(relative)
    if parts.is_absolute() or '..' in parts.parts:
        raise ValueError('Unsafe manifest path: ' + relative)
    result = (ROOT / relative).resolve()
    if not result.is_relative_to(ROOT):
        raise ValueError('Path escapes publication: ' + relative)
    return result


def files():
    return sorted(p for p in ROOT.rglob('*') if p.is_file()
                  and '.git' not in p.relative_to(ROOT).parts
                  and '__pycache__' not in p.relative_to(ROOT).parts
                  and p != MANIFEST)


def main():
    paths = files()
    if sys.argv[1:] == ['--write-manifest']:
        MANIFEST.write_text(json.dumps({
            'format': 1,
            'scope': 'Public text snapshot; excludes this inventory and .git',
            'files': [{'path': p.relative_to(ROOT).as_posix(),
                       'bytes': p.stat().st_size, 'sha256': digest(p)} for p in paths]
        }, indent=2) + '\n', encoding='utf-8')
    elif sys.argv[1:]:
        raise SystemExit('Usage: verify_publication.py [--write-manifest]')
    rows = json.loads(MANIFEST.read_text(encoding='utf-8'))['files']
    expected = {row['path'] for row in rows}
    actual = {p.relative_to(ROOT).as_posix() for p in paths}
    if expected != actual or len(expected) != len(rows):
        raise ValueError('Inventory membership differs')
    forbidden = {'.iso', '.wim', '.img', '.vhd', '.vhdx', '.qcow2', '.dmp',
                 '.raw', '.rom', '.exe', '.dll', '.sys', '.zlib', '.zip', '.gz', '.png'}
    python_count = json_count = 0
    for row in rows:
        p = inside(row['path'])
        if p.is_symlink() or p.suffix.lower() in forbidden:
            raise ValueError('Unexpected binary or link: ' + row['path'])
        if p.stat().st_size != row['bytes'] or digest(p) != row['sha256']:
            raise ValueError('File changed: ' + row['path'])
        text = p.read_text(encoding='utf-8-sig')
        if '\0' in text:
            raise ValueError('Unexpected NUL in text: ' + row['path'])
        if p.suffix == '.py':
            ast.parse(text, filename=row['path']); python_count += 1
        elif p.suffix == '.json':
            json.loads(text); json_count += 1
    provenance = json.loads((ROOT / 'SOURCE-PROVENANCE.json').read_text(encoding='utf-8'))
    for row in provenance['entries']:
        if digest(inside(row['path'])) != row.get('published_sha256', row['sha256']):
            raise ValueError('Archived source differs: ' + row['path'])
    source = json.loads((ROOT / 'emulator/source-manifest.json').read_text(encoding='utf-8'))
    deltas = json.loads((ROOT / 'emulator/source-deltas.json').read_text(encoding='utf-8'))
    keyed = {r['path']: r for r in source['files']}
    if len(deltas['files']) != len(keyed) or {r['path'] for r in deltas['files']} != set(keyed):
        raise ValueError('Emulator delta membership differs')
    for row in deltas['files']:
        if row.get('base_transform', 'none') not in ('none', 'lf-to-crlf'):
            raise ValueError('Unknown source line-ending normalization')
        if row['path'] not in keyed or any(row[k] != keyed[row['path']][k]
                                         for k in ('original_sha256', 'patched_sha256')):
            raise ValueError('Emulator delta source identity differs')
        for span in row['spans']:
            bytes.fromhex(span['old_hex']); bytes.fromhex(span['new_hex'])
    print(json.dumps({'status': 'pass', 'files': len(rows),
                      'python_syntax': python_count, 'json_valid': json_count,
                      'archive_sources_exact': sum(not r.get('derivative') for r in provenance['entries']),
                      'archive_derivatives_verified': sum(bool(r.get('derivative')) for r in provenance['entries']),
                      'emulator_deltas_manifest_matched': len(deltas['files']),
                      'guest_boot_tested_by_this_command': False}, indent=2))


if __name__ == '__main__':
    main()
