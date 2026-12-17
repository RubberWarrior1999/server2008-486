"""Integrate the PE layout correction into every selected stage-8 source."""
from pathlib import Path
import hashlib
import json
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import PLAN, WORKSPACE, REPORTS, utc_now
from wim_read7 import Wim
from normalize_pe import normalize, native_file_checksum
from build_bootmgr5 import unpack, repack
import pycdlib

RUN = PLAN / 'ejecuciones/20261128-I486-advanced-first'
WORK = RUN / 'media-r2'
SOURCE = WORKSPACE / 'Windows-Vista-SP2-x86-486-ACPI-experimental.iso'
OUTPUT = WORKSPACE / 'Windows-Vista-SP2-x86-486-ACPI-r2.iso'
EXE = PLAN / 'herramientas-etapa9/wimlib-1.14.5/wimlib-imagex.exe'


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def file_hash(stream):
    return hashlib.file_digest(stream, 'sha256').hexdigest()


def command(arguments, label, stdin=None):
    with (WORK / f'{label}.stdout.txt').open('wb') as out, (WORK / f'{label}.stderr.txt').open('wb') as err:
        result = subprocess.run([str(EXE), *map(str, arguments)], input=stdin.encode() if stdin else None,
                                stdout=out, stderr=err, timeout=1800)
    if result.returncode:
        raise RuntimeError(f'{label}: {result.returncode}')


def check(wim, index, profile, replacements):
    key = f'{wim.stem}:{index}'
    count = 0
    with Wim(wim) as reader:
        image = reader.image(index)
        operations = [r for r in profile['operations'] if r['profile'] == key]
        preserved = [r for r in profile['preserve'] if r['profile'] == key]
        for row in operations:
            replacement = replacements.get(row['desired_sha256'])
            expected = replacement['sha256'] if replacement else row['desired_sha256']
            actual = reader.read(image, row['image_path'])
            assert hashlib.sha256(actual).hexdigest() == expected, (key, row['image_path'])
            count += 1
        for row in preserved:
            actual = reader.read(image, row['image_path'])
            assert hashlib.sha256(actual).hexdigest() == row['sha256'], (key, row['image_path'])
    return {'image': key, 'operations_verified': count, 'preserved_verified': len(preserved)}


def main():
    assert digest(SOURCE) == 'b8e96a648f35c4706a69b89a0fbcbb51f324527701b6178cf8a8fb29d85c96d5'
    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)
    WORK.mkdir(exist_ok=True)
    if any(WORK.iterdir()):
        raise ValueError('Existing build state must be reviewed before retry')
    profile = json.loads((REPORTS / 'etapa8-perfil-servicing.json').read_text())
    normalized = json.loads((RUN / 'pe-normalization.json').read_text())
    replacements = {r['source_sha256']: r for r in normalized['results']}
    for row in replacements.values():
        assert digest(row['destination']) == row['sha256']
    # BOOTMGR is a packed application with the same stale-certificate gap.
    embedded = PLAN / 'candidatos-etapa7/bootmgr.paired-pit-stage7.experimental.exe'
    embedded_bytes = embedded.read_bytes()
    fixed_embedded, gaps = normalize(embedded_bytes)
    assert gaps
    stored, computed = native_file_checksum(fixed_embedded)
    assert stored == computed
    packed_source = Path(next(r['desired_path'] for r in profile['operations'] if r['profile'] == 'iso:0'
                              and r['image_path'].lower() == 'bootmgr'))
    packed_bytes = packed_source.read_bytes()
    assert unpack(packed_bytes)[0] == embedded_bytes
    packed_fixed, compression = repack(packed_bytes, fixed_embedded)
    fixed_app_path = WORK / 'bootmgr-normalized-app.exe'
    fixed_app_path.write_bytes(fixed_embedded)
    fixed_packed_path = WORK / 'BOOTMGR.normalized'
    fixed_packed_path.write_bytes(packed_fixed)
    packed_hash = hashlib.sha256(packed_bytes).hexdigest()
    replacements[packed_hash] = {'source': str(packed_source), 'destination': str(fixed_packed_path),
                                'source_sha256': packed_hash, 'sha256': digest(fixed_packed_path),
                                'before_bytes': len(packed_bytes), 'after_bytes': len(packed_fixed),
                                'gaps_removed': gaps, 'embedded_app': str(fixed_app_path),
                                'native_decompression_roundtrip': True, 'compression': compression}
    mastering = json.loads((REPORTS / 'etapa10-iso-construida.json').read_text())
    source_wims = json.loads((REPORTS / 'etapa10-wim-integrados.json').read_text())
    optical = pycdlib.PyCdlib()
    optical.open(str(SOURCE))
    results = []
    for name, indices in [('boot', [1, 2]), ('install', [1])]:
        path = WORK / f'{name}.wim'
        if name == 'boot':
            shutil.copyfile(RUN / 'audit-boot.wim', path)
        else:
            optical.get_file_from_iso(str(path), joliet_path=f'/sources/{name}.wim')
        baseline = next(r for r in source_wims['results'] if r['wim'] == name)
        assert digest(path) == baseline['sha256']
        images = []
        for index in indices:
            check(path, index, profile, {})
            changes = [r for r in profile['operations'] if r['profile'] == f'{name}:{index}'
                       and r['desired_sha256'] in replacements]
            script = ''.join(f'add "{Path(replacements[r["desired_sha256"]]["destination"]).as_posix()}" '
                             f'"/{r["image_path"].replace(chr(92), chr(47))}"\n' for r in changes)
            (WORK / f'{name}-{index}.commands.txt').write_text(script, encoding='utf-8')
            command(['update', path, index, '--check', '--no-acls', '--threads=2'], f'{name}-{index}-update', script)
            images.append({**check(path, index, profile, replacements), 'changed_paths': len(changes)})
            print(json.dumps(images[-1]), flush=True)
        command(['verify', path], f'{name}-verify')
        results.append({'wim': name, 'path': str(path), 'sha256': digest(path), 'bytes': path.stat().st_size,
                        'images': images, 'integrity_verify': 'pass'})
    report = {'generated_utc': utc_now(), 'source_iso_sha256': digest(SOURCE), 'wims': results,
              'replacements': list(replacements.values()), 'embedded_bootmgr_checksum_pass': True}
    (RUN / 'media-r2-integration.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    for row in results:
        original = next(f for f in mastering['verified_files'] if f['path'].lower() == f'/sources/{row["wim"]}.wim')
        optical.rm_file(iso_path=original['iso9660'])
        optical.add_file(row['path'], iso_path=original['iso9660'], joliet_path=original['joliet'])
    root_bootmgr = next(f for f in mastering['verified_files'] if f['path'].lower() == '/bootmgr')
    assert root_bootmgr['sha256'] == packed_hash
    optical.rm_file(iso_path=root_bootmgr['iso9660'])
    optical.add_file(str(fixed_packed_path), iso_path=root_bootmgr['iso9660'], joliet_path=root_bootmgr['joliet'])
    optical.write(str(OUTPUT), blocksize=1024*1024)
    optical.close()
    output = pycdlib.PyCdlib()
    output.open(str(OUTPUT))
    hashes = {f'/sources/{r["wim"]}.wim': r['sha256'] for r in results}
    hashes['/bootmgr'] = digest(fixed_packed_path)
    verified = 0
    for row in mastering['verified_files']:
        expected = hashes.get(row['path'].lower(), row['sha256'])
        for key, value in [('joliet_path', row['joliet']), ('iso_path', row['iso9660'])]:
            with output.open_file_from_iso(**{key: value}) as stream:
                assert file_hash(stream) == expected, (key, value)
        verified += 1
    catalog_extent = output.get_record(iso_path='/ACPIBOOT.CAT;1').extent_location()
    helper_path = next(f['iso9660'] for f in mastering['verified_files'] if f['path'] == '/boot/ACPIBOOT.IMG')
    with OUTPUT.open('rb') as stream:
        stream.seek(catalog_extent * 2048)
        catalog = stream.read(2048)
    assert sum(struct.unpack('<16H', catalog[:32])) & 65535 == 0
    assert catalog[30:32] == b'\x55\xaa' and catalog[32:34] == b'\x88\x04'
    assert struct.unpack_from('<H', catalog, 38)[0] == 1
    assert struct.unpack_from('<I', catalog, 40)[0] == output.get_record(iso_path=helper_path).extent_location()
    output.close()
    report.update({'status': 'candidate_r2_integrated_and_verified', 'output_iso': str(OUTPUT),
                   'output_sha256': digest(OUTPUT), 'output_bytes': OUTPUT.stat().st_size,
                   'verified_payloads_both_namespaces': verified, 'boot_catalog_check': 'pass',
                   'source_iso_unchanged': digest(SOURCE) == report['source_iso_sha256'],
                   'runtime_boot_validated': False})
    (RUN / 'media-r2-integration.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    OUTPUT.with_suffix('.iso.sha256').write_text(report['output_sha256'] + '  ' + OUTPUT.name + '\n', encoding='utf-8')
    print(json.dumps({k:v for k,v in report.items() if k not in ['wims', 'replacements']}), flush=True)


if __name__ == '__main__':
    main()
