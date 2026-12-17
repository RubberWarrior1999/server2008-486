"""Small local research helpers. Never opens a disk image or changes a source PE."""
from pathlib import Path
import hashlib
import json
import sys
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent
PLAN = ROOT.parent
WORKSPACE = PLAN.parent
VISTA = WORKSPACE / 'vista-overdrive-acpi'
ORIGINALS = VISTA / 'clean-lfh-20261007/original-component-inventory'
LIBRARY_ROOT = WORKSPACE / 'xp486-cpuid/tools/python'
sys.path.insert(0, str(LIBRARY_ROOT))
REPORTS = ROOT / 'informes'
CANDIDATES = ROOT / 'candidatos'


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def write_json(name, value):
    REPORTS.mkdir(exist_ok=True)
    destination = REPORTS / name
    if destination.parent != REPORTS or destination.suffix != '.json':
        raise ValueError('Report must be a JSON leaf inside the report directory')
    payload = json.dumps(value, indent=2, ensure_ascii=False) + '\n'
    if len(payload.encode('utf-8')) > 8 * 1024 * 1024:
        raise ValueError('Unexpectedly large research report')
    temporary = destination.with_suffix('.json.tmp')
    temporary.write_text(payload, encoding='utf-8')
    temporary.replace(destination)
    return destination


def source_paths():
    paths = list(ORIGINALS.rglob('*.dll'))
    observed = VISTA / 'installed-firstboot-observed'
    for name in ['Windows_System32_winload.exe', 'Windows_System32_Boot_winload.exe']:
        p = observed / name
        if p.is_file():
            paths.append(p)
    return sorted(set(paths))
