"""Install pinned, public build dependencies into a local cache; no pip/admin needed."""
from pathlib import Path, PurePosixPath
import hashlib
import io
import json
import os
import shutil
import tempfile
import urllib.request
import zipfile


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def download(row, directory, offline=False):
    target = directory / row['archive']
    if target.exists():
        if target.stat().st_size != row['bytes'] or digest(target) != row['sha256']:
            raise ValueError('Cached download differs: ' + target.name)
        return target
    if offline:
        raise FileNotFoundError('Offline cache missing: ' + target.name)
    directory.mkdir(parents=True, exist_ok=True)
    print('Downloading pinned dependency:', row['archive'], flush=True)
    request = urllib.request.Request(row['url'], headers={'User-Agent': 'Server2008-486-builder/1'})
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as stream:
            temporary = Path(stream.name)
            with urllib.request.urlopen(request, timeout=60) as response:
                total = 0
                while chunk := response.read(1024 * 1024):
                    total += len(chunk)
                    if total > row['bytes']:
                        raise ValueError('Dependency exceeds pinned size')
                    stream.write(chunk)
        if temporary.stat().st_size != row['bytes'] or digest(temporary) != row['sha256']:
            raise ValueError('Dependency download hash differs')
        temporary.replace(target)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()
    return target


def extract_checked(archive, target):
    """Only bounded ordinary ZIP files; preserve licenses and dependency metadata."""
    if target.exists():
        inventory = json.loads((target / 'installed-files.json').read_text(encoding='utf-8'))
        with zipfile.ZipFile(archive) as z:
            reference = [{'path': i.filename, 'sha256': hashlib.sha256(z.read(i)).hexdigest()}
                         for i in z.infolist() if not i.is_dir()]
        if inventory != reference:
            raise ValueError('Installed dependency inventory differs from pinned archive')
        for row in inventory:
            path = (target / row['path']).resolve()
            if not path.is_relative_to(target.resolve()) or digest(path) != row['sha256']:
                raise ValueError('Installed dependency changed')
        actual = {p.relative_to(target).as_posix() for p in target.rglob('*') if p.is_file()
                  and '__pycache__' not in p.parts and p.name != 'installed-files.json'}
        if actual != {row['path'] for row in inventory}:
            raise ValueError('Installed dependency membership changed')
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=target.name + '-', dir=target.parent))
    try:
        inventory = []
        with zipfile.ZipFile(archive) as z:
            if sum(i.file_size for i in z.infolist()) > 32 * 1024 * 1024:
                raise ValueError('Dependency archive too large')
            seen = set()
            for entry in z.infolist():
                relative = PurePosixPath(entry.filename)
                if relative.is_absolute() or '..' in relative.parts or '\\' in entry.filename or ':' in entry.filename:
                    raise ValueError('Unsafe dependency path')
                if (entry.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError('Dependency symlink refused')
                if entry.is_dir():
                    continue
                key = relative.as_posix()
                if key.casefold() in seen or key == 'installed-files.json':
                    raise ValueError('Duplicate/reserved dependency name')
                seen.add(key.casefold())
                path = stage / key
                path.parent.mkdir(parents=True, exist_ok=True)
                raw = z.read(entry)
                path.write_bytes(raw)
                inventory.append({'path': key, 'sha256': hashlib.sha256(raw).hexdigest()})
        (stage / 'installed-files.json').write_text(json.dumps(inventory, indent=2) + '\n', encoding='utf-8')
        stage.rename(target)
    finally:
        if stage.exists():
            # A newly created temporary directory inside the chosen dependency cache only.
            if not stage.resolve().is_relative_to(target.parent.resolve()):
                raise ValueError('Unexpected temporary path')
            shutil.rmtree(stage)


def prepare(root, cache, offline=False):
    lock = json.loads((root / 'dependencies.lock.json').read_text(encoding='utf-8'))
    paths = {}
    for name, row in lock.items():
        archive = download(row, cache / 'downloads', offline)
        target = cache / (name + '-' + row['version'])
        extract_checked(archive, target)
        paths[name] = target
    if not (paths['wimlib'] / 'wimlib-imagex.exe').is_file() or not (paths['pycdlib'] / 'pycdlib/__init__.py').is_file():
        raise ValueError('Dependency layout differs')
    return paths
