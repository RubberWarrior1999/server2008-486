"""Build Server 2008 Enterprise x86 r2 from a clean checkout and an exact original ISO."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'scripts'))
from build_dependencies import prepare


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--work-dir', type=Path)
    parser.add_argument('--revision', choices=('r1', 'r2'), default='r2')
    parser.add_argument('--cache-dir', type=Path, default=ROOT / '.cache')
    parser.add_argument('--offline', action='store_true', help='Use previously prepared pinned dependencies only')
    parser.add_argument('--prepare-only', action='store_true', help='Prepare dependencies and verify bundled assets; no ISO needed')
    parser.add_argument('--check-only', action='store_true', help='Reconstruct all patches from the original without creating output WIMs/ISO')
    parser.add_argument('--verify-only', action='store_true', help='Verify an existing completed build')
    args = parser.parse_args()
    if sys.version_info < (3, 11) or sys.maxsize <= 2**32 or os.name != 'nt' or platform.machine().lower() not in ('amd64', 'x86_64'):
        parser.error('Requires Windows x64 and 64-bit Python 3.11 or later')
    if not args.prepare_only and not all((args.original, args.output, args.work_dir)):
        parser.error('--original, --output and --work-dir are required for a build')
    if args.prepare_only and (args.check_only or args.verify_only):
        parser.error('--prepare-only cannot be combined with build modes')
    if args.check_only and args.verify_only:
        parser.error('Choose only one verification mode')
    manifest = json.loads((ROOT / 'recovery/recovery.json').read_text(encoding='utf-8'))
    if not args.prepare_only:
        original, output, work = (p.resolve() for p in (args.original, args.output, args.work_dir))
        if output.is_relative_to(ROOT) or work.is_relative_to(ROOT):
            parser.error('Keep generated media and work directories outside the repository')
        if not args.verify_only and (output.exists() or work.exists() or output.with_suffix(output.suffix + '.sha256').exists()):
            parser.error('Output and work directory must be new; existing builds are never overwritten')
        if args.cache_dir.resolve().is_relative_to(work):
            parser.error('The dependency cache must be outside the work directory')
        print('Checking original ISO identity...', flush=True)
        if original.stat().st_size != manifest['source_iso']['bytes']:
            raise ValueError('Wrong original ISO size')
        with original.open('rb') as stream:
            identity = hashlib.file_digest(stream, 'sha256').hexdigest()
        if identity != manifest['source_iso']['sha256']:
            raise ValueError('Wrong original ISO SHA-256')
        ancestor = work.parent
        while not ancestor.exists():
            ancestor = ancestor.parent
        if not args.verify_only and shutil.disk_usage(ancestor).free < 15 * 1024**3:
            raise ValueError('At least 15 GiB of free build space is required')
    # Verify the asset set before downloading or launching third-party tools.
    sys.path.insert(0, str(ROOT / 'recovery/scripts'))
    from recovery_common import verify_assets
    summary = verify_assets()
    print('Bundled assets verified:', summary['assets'], flush=True)
    dependencies = prepare(ROOT, args.cache_dir.resolve(), args.offline)
    if args.prepare_only:
        print('Dependencies and bundled assets ready. No ISO built.', flush=True)
        return 0
    environment = dict(os.environ)
    environment['PYTHONPATH'] = str(dependencies['pycdlib'])
    environment['PYTHONDONTWRITEBYTECODE'] = '1'
    environment['S08_WIMLIB'] = str(dependencies['wimlib'] / 'wimlib-imagex.exe')
    environment['S08_WIM_SCRATCH'] = str(work / 'wimgapi-scratch')
    command = [sys.executable, '-B', str(ROOT / 'recovery/scripts/regenerar_iso.py'),
               '--original', str(original), '--output', str(output), '--work-dir', str(work),
               '--revision', args.revision]
    for option, enabled in (('--check-only', args.check_only), ('--verify-only', args.verify_only)):
        if enabled:
            command.append(option)
    return subprocess.run(command, env=environment).returncode


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError) as error:
        raise SystemExit('Build stopped: ' + str(error))
