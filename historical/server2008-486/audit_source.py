"""Read-only Server 2008 ISO/WIM audit against the preserved Vista originals.

Extracts private research inputs into this project; never mounts an image,
changes the source ISO or modifies a VM.
"""
from pathlib import Path
from datetime import datetime, timezone
import hashlib, importlib.util, json, sys, xml.etree.ElementTree as ET

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
WORK = ROOT.parent
ISO = WORK / 'en_windows_server_2008_with_sp2_x86_dvd_342333.iso'
sys.path.insert(0, str(WORK / 'windows7-overdrive-acpi/tools/python'))
import pycdlib, pefile
sys.path.insert(0, str(WORK / 'windows7-486'))
import wim_read
# Keep the borrowed reader's scratch files inside the new project.
wim_read.ROOT = ROOT / 'reader'
(wim_read.ROOT / 'r2').mkdir(parents=True, exist_ok=True)
SOURCE = ROOT / 'source'
REPORTS = ROOT / 'reports'
SOURCE.mkdir(exist_ok=True)
REPORTS.mkdir(exist_ok=True)

def digest(path, algorithm='sha256'):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest()

def save(name, value):
    (REPORTS / name).write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')

def pe_info(raw):
    pe = pefile.PE(data=raw, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])
    version = None
    if getattr(pe, 'VS_FIXEDFILEINFO', None):
        value = pe.VS_FIXEDFILEINFO[0]
        version = '.'.join(str(v) for v in [value.FileVersionMS >> 16, value.FileVersionMS & 65535,
                                            value.FileVersionLS >> 16, value.FileVersionLS & 65535])
    result = {'machine': hex(pe.FILE_HEADER.Machine), 'file_version': version,
              'image_size': pe.OPTIONAL_HEADER.SizeOfImage, 'PE_timestamp': pe.FILE_HEADER.TimeDateStamp}
    pe.close()
    return result

def main():
    before = (ISO.stat().st_size, ISO.stat().st_mtime_ns)
    hashes = {alg: hashlib.new(alg) for alg in ('sha1', 'sha256')}
    with ISO.open('rb') as stream:
        while chunk := stream.read(4*1024*1024):
            for value in hashes.values(): value.update(chunk)
    print(json.dumps({'stage': 'ISO hashed', 'sha256': hashes['sha256'].hexdigest()}), flush=True)
    image = pycdlib.PyCdlib()
    image.open(str(ISO))
    namespace = 'udf' if image.has_udf() else 'joliet' if image.has_joliet() else 'iso'
    key = namespace + '_path'
    files = []
    for directory, _, names in image.walk(**{key: '/'}):
        for name in names:
            path = directory.rstrip('/') + '/' + name
            files.append(path)
    by_lower = {p.lower().removesuffix(';1'): p for p in files}
    extracted = {}
    for name in ('sources/boot.wim', 'sources/install.wim', 'bootmgr', 'boot/bcd', 'sources/winsetup.dll'):
        source_path = by_lower.get('/' + name)
        if not source_path: continue
        target = SOURCE / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            with target.open('xb') as stream:
                image.get_file_from_iso_fp(stream, **{key: source_path})
        with image.open_file_from_iso(**{key: source_path}) as stream:
            expected = hashlib.file_digest(stream, 'sha256').hexdigest()
        assert digest(target) == expected
        extracted[name] = {'path': str(target), 'bytes': target.stat().st_size, 'sha256': expected}
        print(json.dumps({'stage':'extracted and verified', 'file':name}), flush=True)
    label = image.pvd.volume_identifier.decode('ascii').rstrip()
    boot = image.eltorito_boot_catalog is not None
    image.close()
    save('iso-inventory.json', {'source':str(ISO), 'bytes':before[0],
        'hashes':{k:v.hexdigest() for k,v in hashes.items()}, 'hash_authenticity_verified_against_publisher':False,
        'volume_label':label, 'namespace':namespace, 'El_Torito_catalog_present':boot,
        'files':files, 'extracted':extracted})
    originals = json.loads((WORK/'Vista-486-documentation-and-reproduction/manifests/original-input-identities.json').read_text())
    aliases = {'ntoskrnl.exe':'kernel','halacpi.dll':'hal','ntdll.dll':'ntdll','ci.dll':'ci',
               'winload.exe':'winload','mcupdate_GenuineIntel.dll':'mcupdate','acpi.sys':'acpi','bootmgr':'packed_bootmgr'}
    references = {name: originals[key]['sha256'] for name,key in aliases.items()}
    driver_manifest = json.loads((WORK/'vista-486-r13/direct-driver-components.json').read_text())
    drivers = {r['name'].lower(): r['source_sha256'] for r in driver_manifest['components']}
    references.update(drivers)
    for path in (WORK/'vista-486-r13/inputs/originals').iterdir():
        if path.is_file() and path.suffix.lower() in ('.dll','.exe','.sys'):
            name = path.name.removeprefix('Vista-')
            references.setdefault(name, digest(path))
    core_names = ['ntoskrnl.exe','ntkrnlpa.exe','hal.dll','halacpi.dll','halmacpi.dll','ntdll.dll',
                  'ci.dll','winload.exe','mcupdate_GenuineIntel.dll','winlogon.exe','kernel32.dll',
                  'user32.dll','winsat.exe']
    paths = ['Windows/System32/'+n for n in core_names]
    paths += ['Windows/System32/drivers/'+n for n in sorted(set(drivers)|{'acpi.sys','ndis.sys','disk.sys','ataport.sys','pciide.sys','spsys.sys'})]
    paths += ['Windows/System32/oobe/setup.exe','Windows/System32/oobe/windeploy.exe','Windows/System32/oobe/msoobe.exe']
    images, components, inventories = [], [], []
    for kind in ('boot','install'):
        with wim_read.Wim(SOURCE/'sources'/f'{kind}.wim') as wim:
            xml = wim.xml()
            (REPORTS/f'{kind}-images.xml').write_text(xml,encoding='utf-8')
            metadata = ET.fromstring(xml)
            for entry in metadata.findall('IMAGE'):
                index = int(entry.attrib['INDEX'])
                windows = entry.find('WINDOWS')
                row = {'wim':kind,'index':index,'name':entry.findtext('NAME'),
                       'description':entry.findtext('DESCRIPTION'), 'display_name':entry.findtext('DISPLAYNAME'), 'flags':entry.findtext('FLAGS'),
                       'edition':windows.findtext('EDITIONID') if windows is not None else None,
                       'architecture':windows.findtext('ARCH') if windows is not None else None,
                       'installation_type':windows.findtext('INSTALLATIONTYPE') if windows is not None else None,
                       'version':{v.tag:v.text for v in windows.find('VERSION')} if windows is not None and windows.find('VERSION') is not None else {}}
                images.append(row)
                handle = wim.image(index)
                output = ROOT/'inputs'/f'{kind}-{index}'
                for path in paths:
                    item = {'wim':kind,'index':index,'path':path}
                    try:
                        raw = wim.read(handle,path)
                    except OSError as error:
                        if error.winerror not in (2,3): raise
                        item['present'] = False
                        components.append(item)
                        continue
                    checksum = hashlib.sha256(raw).hexdigest()
                    name = path.rsplit('/',1)[-1]
                    target = output/path
                    target.parent.mkdir(parents=True,exist_ok=True)
                    if target.exists(): assert target.read_bytes() == raw
                    else: target.write_bytes(raw)
                    item.update(present=True, bytes=len(raw), sha256=checksum, **pe_info(raw))
                    reference = references.get(name, references.get(name.lower()))
                    if reference:
                        item['Vista_original_sha256'] = reference
                        item['identical_to_Vista_original'] = checksum == reference
                    components.append(item)
                inventory = list(wim.children(handle,'Windows\\System32\\drivers'))
                inventories.append({'wim':kind,'index':index,'drivers':inventory})
                print(json.dumps({'stage':'image audited', **row}),flush=True)
                save('component-comparison.json', {'images':images,'components':components})
    save('driver-directory-inventory.json', {'images':inventories})
    matches = [r for r in components if r.get('identical_to_Vista_original') is True]
    different = [r for r in components if r.get('identical_to_Vista_original') is False]
    assert before == (ISO.stat().st_size, ISO.stat().st_mtime_ns)
    result = {'status':'read_only_source_audit_complete', 'utc':datetime.now(timezone.utc).isoformat(),
              'ISO':str(ISO), 'sha256':hashes['sha256'].hexdigest(), 'source_ISO_unchanged':True,
              'images':images,'compared_component_occurrences':len(matches)+len(different),
              'identical_to_Vista_occurrences':len(matches),'different_from_Vista_occurrences':len(different),
              'patched_ISO_created':False,'VM_started':False,'boot_or_installation_validated':False}
    save('source-audit.json',result)
    print(json.dumps(result),flush=True)

if __name__=='__main__': main()
