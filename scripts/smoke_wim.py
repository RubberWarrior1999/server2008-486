"""Small synthetic WIM round trip using the prepared portable dependencies."""
from pathlib import Path
import argparse
import json
import os
import subprocess
import sys
from build_dependencies import prepare

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True, help='New directory outside the repository')
    parser.add_argument('--cache-dir', type=Path, default=ROOT / '.cache')
    args = parser.parse_args()
    work = args.directory.resolve()
    if work.exists() or work.is_relative_to(ROOT):
        parser.error('Choose a new directory outside the repository')
    tools = prepare(ROOT, args.cache_dir.resolve(), offline=True)
    work.mkdir(parents=True)
    source = work / 'synthetic files/Windows/System32'
    source.mkdir(parents=True)
    expected = b'Server 2008 portable builder: synthetic WIM resource.\r\n'
    (source / 'build-probe.txt').write_bytes(expected)
    exe = tools['wimlib'] / 'wimlib-imagex.exe'
    image = work / 'synthetic.wim'
    for command, label in (([exe, '--version'], 'version'),
                           ([exe, 'capture', work / 'synthetic files', image, 'Synthetic probe', '--compress=LZX', '--check'], 'capture'),
                           ([exe, 'verify', image], 'verify')):
        with (work / (label + '.log')).open('w', encoding='utf-8') as log:
            subprocess.run(list(map(str, command)), stdout=log, stderr=subprocess.STDOUT, check=True)
    os.environ['S08_WIM_SCRATCH'] = str(work / 'wimgapi-scratch')
    sys.path.insert(0, str(ROOT / 'recovery/scripts'))
    from wim_reader import Wim
    with Wim(image) as wim:
        handle = wim.image(1)
        if wim.read(handle, 'Windows/System32/build-probe.txt') != expected:
            raise ValueError('Synthetic resource readback differs')
        resources = [r for r in wim.walk(handle) if not r['attrs'] & 16]
        if len(resources) != 1:
            raise ValueError('Unexpected synthetic tree')
    result = {'status': 'pass', 'synthetic_resource_bytes_verified': len(expected),
              'wimlib_capture_and_verify': True, 'wimgapi_read_and_walk': True,
              'windows_iso_built': False, 'guest_boot_or_installation_test': False}
    (work / 'verification.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
