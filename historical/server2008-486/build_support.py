"""Shared local-only build helpers for the Server 2008 Enterprise experiment."""
from audit_source import *
import copy, ctypes, os, shutil, struct, subprocess

VISTA = WORK/'vista-486-r13'
MEDIA = ROOT/'r1/media'
BIN = ROOT/'r1/bin'
HIVES = ROOT/'hives'
for folder in (MEDIA,BIN,HIVES): folder.mkdir(parents=True,exist_ok=True)
WIMLIB = WORK/'vista-486-plan-20261026/herramientas-etapa9/wimlib-1.14.5/wimlib-imagex.exe'
spec = importlib.util.spec_from_file_location('server_guest_hive',VISTA/'guest_hive.py')
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)
guest.ROOT = ROOT
Hive = guest.Hive

def pinned_file(path, expected):
    path = Path(path)
    if digest(path) != expected: raise ValueError('Input hash mismatch: '+str(path))
    return path

def write_once(path, raw):
    path = Path(path)
    path.parent.mkdir(parents=True,exist_ok=True)
    if path.exists():
        if path.read_bytes() != raw: raise ValueError('Refuse to replace differing output: '+str(path))
    else: path.write_bytes(raw)
    return path

def wim_command(args,label,stdin=None):
    result = subprocess.run([str(WIMLIB),*map(str,args)],input=stdin,
                            encoding='utf-8',capture_output=True)
    (REPORTS/(label+'.stdout.txt')).write_text(result.stdout,encoding='utf-8')
    (REPORTS/(label+'.stderr.txt')).write_text(result.stderr,encoding='utf-8')
    if result.returncode: raise RuntimeError(label+': '+result.stderr[-2500:])
    return result

def edit_bcd(raw,label,profile,dvd=False):
    """Modify only loader policies in a copy of Server's own BCD/template."""
    assert profile in ('486','native')
    source = write_once(HIVES/(label+'-source'),raw)
    output = HIVES/(label+'-'+profile)
    with Hive(source) as hive:
        before = hive.snapshot()
        expected = copy.deepcopy(before)
        loaders = 0
        for guid, obj in before.items():
            kind = int.from_bytes(obj['type'][1],'little')
            changes = {}
            if kind == 0x10100002: changes = {'16000048':(3,b'\x01'),'16000049':(3,b'\0')}
            if kind in (0x10200003,0x20200003):
                loaders += 1
                changes = {'16000048':(3,b'\x01'),'16000049':(3,b'\0'),
                           '22000011':(1,('nt486krn.exe\0' if profile=='486' else 'ntoskrnl.exe\0').encode('utf-16le')),
                           '22000012':(1,('hal486.dll\0' if profile=='486' else 'halnat.dll\0').encode('utf-16le')),
                           '26000010':(3,b'\0')}
                # This initial HOT433A/ACPI-PIC target is UP/non-PAE in both
                # profiles; only the 486 profile installs software CX8.
                changes.update({'25000020':(3,(2).to_bytes(8,'little')),
                                '25000021':(3,(2).to_bytes(8,'little')),
                                '25000061':(3,(1).to_bytes(8,'little'))})
                if profile == '486':
                    previous = obj['elements'].get('12000030',(1,b'\0\0'))
                    assert previous[0] == 1
                    text = previous[1].decode('utf-16le').rstrip('\0')
                    assert 'VISTA_486_CI_OFF' not in text.upper()
                    changes['12000030'] = (1,(text+' /VISTA_486_CI_OFF\0').encode('utf-16le'))
            if dvd and profile == 'native':
                for element,(typ,data) in obj['elements'].items():
                    updated = data
                    for text in ('\\sources\\boot.wim','\\Sources\\boot.wim'):
                        updated = updated.replace(text.encode('utf-16le'),'\\NATIVEX\\boot.wim'.encode('utf-16le'))
                    if updated != data: changes[element] = (typ,updated)
            for element,(typ,data) in changes.items():
                hive.put('Objects\\'+guid+'\\Elements\\'+element,'Element',typ,data)
                expected[guid]['elements'][element] = (typ,data)
        assert loaders
        if not output.exists(): hive.save(output)
    with Hive(output) as check: assert check.snapshot() == expected
    if dvd and profile == 'native':
        assert any('\\NATIVEX\\boot.wim'.encode('utf-16le') in data
                   for obj in expected.values() for _,data in obj['elements'].values())
    save(label+'-'+profile+'-BCD-proof.json',{'status':'pass','source_sha256':hashlib.sha256(raw).hexdigest(),
         'path':str(output),'sha256':digest(output),'only_expected_values_changed':True,
         'devices_paths_defaults_and_inheritance_preserved':True,
         'only_native_DVD_boot_wim_path_relocated':bool(dvd and profile=='native'),
         'loaders':loaders,'profile':profile,'host_BCD_or_registry_modified':False})
    return output

def payload_row(path, **extra):
    path = Path(path)
    return {'source':str(path),'bytes':path.stat().st_size,'sha256':digest(path),**extra}
