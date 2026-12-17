"""Derive a direct-CX8 diagnostic revision from the fully verified r5 media."""
from pathlib import Path
import json
import shutil
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import PLAN, WORKSPACE, REPORTS, utc_now
import build_media_r2 as previous
import pycdlib

RUN = previous.RUN
WORK = RUN / 'media-r6'
OUTPUT = WORKSPACE / 'Windows-Vista-SP2-x86-486-ACPI-r6.iso'


def main():
    parent = json.loads((RUN / 'media-r5-integration.json').read_text())
    fix = json.loads((RUN / 'direct-cx8-r6.json').read_text())
    assert parent['status'] == 'candidate_r5_integrated_and_verified'
    source = Path(parent['output_iso'])
    assert previous.digest(source) == parent['output_sha256']
    assert previous.digest(fix['destination']) == fix['sha256']
    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)
    WORK.mkdir(exist_ok=False)
    previous.WORK = WORK
    profile = json.loads((REPORTS / 'etapa8-perfil-servicing.json').read_text())
    replacements_before = {r['source_sha256']: r for r in parent['replacements']}
    old_kernel = next(r for r in parent['replacements'] if r['sha256'] == fix['source_sha256'])
    assert old_kernel['sha256'] == fix['source_sha256']
    replacements_after = dict(replacements_before)
    replacements_after[old_kernel['source_sha256']] = {**old_kernel, 'destination': fix['destination'], 'sha256': fix['sha256']}
    mastering = json.loads((REPORTS / 'etapa10-iso-construida.json').read_text())
    results = []
    for baseline in parent['wims']:
        name = baseline['wim']
        path = WORK / f'{name}.wim'
        assert previous.digest(baseline['path']) == baseline['sha256']
        shutil.copyfile(baseline['path'], path)
        images = []
        for index in ([1, 2] if name == 'boot' else [1]):
            previous.check(path, index, profile, replacements_before)
            changes = [r for r in profile['operations'] if r['profile'] == f'{name}:{index}'
                       and r['desired_sha256'] == old_kernel['source_sha256']]
            assert changes
            script = ''.join(f'add "{Path(fix["destination"]).as_posix()}" '
                             f'"/{r["image_path"].replace(chr(92), chr(47))}"\n' for r in changes)
            (WORK / f'{name}-{index}.commands.txt').write_text(script, encoding='utf-8')
            previous.command(['update', path, index, '--check', '--no-acls', '--threads=2'], f'{name}-{index}-update', script)
            images.append({**previous.check(path, index, profile, replacements_after), 'changed_paths': len(changes)})
            print(json.dumps(images[-1]), flush=True)
        previous.command(['verify', path], f'{name}-verify')
        results.append({'wim': name, 'path': str(path), 'sha256': previous.digest(path),
                        'bytes': path.stat().st_size, 'images': images, 'integrity_verify': 'pass'})
    report = {'generated_utc': utc_now(), 'source_iso': str(source), 'source_iso_sha256': parent['output_sha256'],
              'wims': results, 'kernel_fix': fix, 'replacements': list(replacements_after.values()),
              'scope': 'Direct kernel CX8 at 55 audited sites. Cached family >=5 plus CX8 uses native instructions; UP resident RAM uses the W2K-style fallback. Existing user and slow memory backend retained.'}
    (RUN / 'media-r6-integration.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    optical = pycdlib.PyCdlib()
    optical.open(str(source))
    for row in results:
        original = next(f for f in mastering['verified_files'] if f['path'].lower() == f'/sources/{row["wim"]}.wim')
        optical.rm_file(iso_path=original['iso9660'])
        optical.add_file(row['path'], iso_path=original['iso9660'], joliet_path=original['joliet'])
    optical.write(str(OUTPUT), blocksize=1024*1024)
    optical.close()
    output = pycdlib.PyCdlib()
    output.open(str(OUTPUT))
    hashes = {f'/sources/{r["wim"]}.wim': r['sha256'] for r in results}
    bootmgr = next(r for r in parent['replacements'] if Path(r['destination']).name == 'BOOTMGR.normalized')
    hashes['/bootmgr'] = bootmgr['sha256']
    for row in mastering['verified_files']:
        expected = hashes.get(row['path'].lower(), row['sha256'])
        for key, value in [('joliet_path', row['joliet']), ('iso_path', row['iso9660'])]:
            with output.open_file_from_iso(**{key: value}) as stream:
                assert previous.file_hash(stream) == expected, value
    extent = output.get_record(iso_path='/ACPIBOOT.CAT;1').extent_location()
    helper = next(f['iso9660'] for f in mastering['verified_files'] if f['path'] == '/boot/ACPIBOOT.IMG')
    with OUTPUT.open('rb') as stream:
        stream.seek(extent * 2048)
        catalog = stream.read(2048)
    assert sum(struct.unpack('<16H', catalog[:32])) & 65535 == 0
    assert catalog[30:32] == b'\x55\xaa' and catalog[32:34] == b'\x88\x04'
    assert struct.unpack_from('<H', catalog, 38)[0] == 1
    assert struct.unpack_from('<I', catalog, 40)[0] == output.get_record(iso_path=helper).extent_location()
    output.close()
    assert previous.digest(source) == parent['output_sha256']
    report.update({'status': 'candidate_r6_integrated_and_verified', 'output_iso': str(OUTPUT),
                   'output_sha256': previous.digest(OUTPUT), 'output_bytes': OUTPUT.stat().st_size,
                   'verified_payloads_both_namespaces': len(mastering['verified_files']),
                   'boot_catalog_check': 'pass', 'source_iso_unchanged': True, 'runtime_boot_validated': False})
    (RUN / 'media-r6-integration.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    OUTPUT.with_suffix('.iso.sha256').write_text(report['output_sha256'] + '  ' + OUTPUT.name + '\n', encoding='utf-8')
    print(json.dumps({k: report[k] for k in ['status', 'output_iso', 'output_sha256', 'output_bytes']}), flush=True)


if __name__ == '__main__':
    main()
