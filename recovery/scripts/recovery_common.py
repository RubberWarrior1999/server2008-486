"""Hash-guarded, zlib-compressed XOR patches against an exact original input."""
from pathlib import Path
import hashlib, json, zlib

ROOT = Path(__file__).resolve().parent.parent

def sha(data):
    return hashlib.sha256(data).hexdigest()

def file_sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

def xor_bytes(base, target, length):
    result = bytearray(length)
    for start in range(0, length, 65536):
        end = min(start + 65536, length)
        value = int.from_bytes(base[start:end], 'little') ^ int.from_bytes(target[start:end], 'little')
        result[start:end] = value.to_bytes(end-start, 'little')
    return bytes(result)

def inside(relative):
    path = (ROOT / relative).resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError('Path outside recovery package')
    return path

def create_patch(base, target):
    before = sha(base) if base is not None else None
    after = sha(target)
    kind = 'xor' if base is not None else 'full'
    name = f'patches/{before or "asset"}-{after}.zlib'
    payload = xor_bytes(base, target, len(target)) if base is not None else target
    compressed = zlib.compress(payload, 9)
    path = inside(name)
    if path.exists():
        if path.read_bytes() != compressed:
            raise ValueError('Patch collision')
    else:
        path.write_bytes(compressed)
    return {'kind': kind, 'file': name, 'base_sha256': before,
            'sha256': after, 'bytes': len(target), 'compressed_sha256': sha(compressed)}

def apply_patch(spec, base=None):
    compressed = inside(spec['file']).read_bytes()
    if sha(compressed) != spec['compressed_sha256']:
        raise ValueError('Corrupted patch: ' + spec['file'])
    if spec['kind'] == 'xor' and (base is None or sha(base) != spec['base_sha256']):
        raise ValueError('Wrong original input: ' + spec['file'])
    raw = zlib.decompress(compressed)
    if len(raw) != spec['bytes']:
        raise ValueError('Wrong delta length')
    result = xor_bytes(base, raw, len(raw)) if spec['kind'] == 'xor' else raw
    if sha(result) != spec['sha256']:
        raise ValueError('Reconstructed output hash mismatch')
    return result

def load_manifest():
    return json.loads((ROOT / 'recovery.json').read_text(encoding='utf-8'))
