"""Freeze hash-checked Vista-compatible payloads under the new Server project."""
from build_support import *

def main():
    manifest = json.loads((WORK/'Vista-486-documentation-and-reproduction/reproduction.json').read_text())
    original = json.loads((WORK/'Vista-486-documentation-and-reproduction/manifests/original-input-identities.json').read_text())
    core = {'ntdll.dll':'ntdll','ci.dll':'ci','winload.exe':'winload',
            'mcupdate_GenuineIntel.dll':'mcupdate','bootmgr':'packed_bootmgr'}
    result = {'486':{},'native':{},'originals':original}
    vista_wim = pinned_file(VISTA/'media/rc5/install.wim',manifest['inputs']['rc5_install_wim']['sha256'])
    with wim_read.Wim(vista_wim) as wim:
        handle = wim.image(1)
        for name, identity in core.items():
            path = 'Windows/Boot/PCAT/bootmgr' if name=='bootmgr' else 'Windows/System32/'+name
            raw = wim.read(handle,path)
            source = write_once(BIN/('486-'+name),raw)
            original_path = Path(original[identity]['path'].replace('$WORKSPACE',str(WORK)))
            pinned_file(original_path,original[identity]['sha256'])
            result['486'][name] = payload_row(source,source_sha256=original[identity]['sha256'],
                source_sha1=digest(original_path,'sha1'),component=identity)
        for name, identity in [('nt486krn.exe','kernel'),('hal486.dll','hal')]:
            raw = wim.read(handle,'Windows/System32/'+name)
            source = write_once(BIN/name,raw)
            result['486'][name] = payload_row(source,original_identity=identity,
                                            source_sha256=original[identity]['sha256'],private_alias=True)
        # Preserve the exact final Winlogon behavior if the earlier patch altered it.
        baseline = ROOT/'inputs/install-2/Windows/System32/winlogon.exe'
        raw = wim.read(handle,'Windows/System32/winlogon.exe')
        if hashlib.sha256(raw).hexdigest() != digest(baseline):
            result['486']['winlogon.exe'] = payload_row(write_once(BIN/'486-winlogon.exe',raw),
                source_sha256=digest(baseline),source_sha1=digest(baseline,'sha1'),component='winlogon')
    drivers = json.loads((VISTA/'direct-driver-components.json').read_text())
    admission = json.loads((VISTA/'reports/driver-image-admission.json').read_text())
    fixed = {r['driver']:r for r in admission['components']}
    result['drivers'] = []
    for driver in drivers['components']:
        if not driver['changes']: continue
        row = fixed[driver['name']]
        assert row['candidate_admission']['section_created'] and row['candidate_admission']['NTSTATUS']=='0x0'
        source = pinned_file(driver['source'],driver['source_sha256'])
        patched = pinned_file(row['candidate'],row['candidate_sha256'])
        dest = write_once(BIN/'drivers'/driver['name'],patched.read_bytes())
        result['drivers'].append(payload_row(dest,name=driver['name'],source_sha256=driver['source_sha256'],
            source_sha1=digest(source,'sha1'),direct_sites=len(driver['changes']),
            virtual_section_extent_corrected=True,site_manifest=str(VISTA/'direct-driver-components.json')))
    native_profile = json.loads((VISTA/'native/rc2/native-profile.json').read_text())
    native_wim = pinned_file(VISTA/'native/rc2/install.wim',manifest['inputs']['native_install_wim']['sha256'])
    with wim_read.Wim(native_wim) as wim:
        handle = wim.image(1)
        for name,identity in [('winload.exe','winload'),('mcupdate_GenuineIntel.dll','mcupdate')]:
            source = write_once(BIN/('native-'+name),wim.read(handle,'Windows/System32/'+name))
            origin = Path(original[identity]['path'].replace('$WORKSPACE',str(WORK)))
            result['native'][name] = payload_row(source,source_sha256=original[identity]['sha256'],
                source_sha1=digest(origin,'sha1'),component=identity)
        result['native']['halnat.dll'] = payload_row(write_once(BIN/'halnat.dll',wim.read(handle,'Windows/System32/halnat.dll')),
            source_sha256=original['hal']['sha256'],private_alias=True)
        native_bootmgr = wim.read(handle,'Windows/Boot/PCAT/bootmgr')
        origin = Path(original['packed_bootmgr']['path'].replace('$WORKSPACE',str(WORK)))
        result['native']['bootmgr'] = payload_row(write_once(BIN/'native-bootmgr',native_bootmgr),
            source_sha256=original['packed_bootmgr']['sha256'],source_sha1=digest(origin,'sha1'),component='packed_bootmgr')
    native_bootnat = pinned_file(native_profile['dvd_bootmgr'],manifest['inputs']['native_bootmgr']['sha256'])
    result['native']['BOOTNAT'] = payload_row(write_once(BIN/'BOOTNAT',native_bootnat.read_bytes()))
    # Same no-CR4 core and CPU classifier that reached Setup on the P24T.
    acpi = pinned_file(VISTA/'native/ACPIBOOT.IMG',manifest['inputs']['acpi_cpu_image']['sha256'])
    sys.path.insert(0,str(WORK/'windows7-overdrive-acpi'))
    from fat_image import FatImage
    fat = FatImage(acpi)
    menu = fat.read('/MENU.LST')
    server_menu = menu.replace(b'Vista CPU profile',b'Server 2008 CPU profile').replace(b'Install Windows Vista',b'Install Windows Server 2008 Enterprise')
    assert menu != server_menu
    fat.replace('/MENU.LST',server_menu)
    boot_image = write_once(BIN/'ACPIBOOT.IMG',bytes(fat.data))
    check = FatImage(boot_image)
    assert check.read('/GRLDR') == FatImage(acpi).read('/GRLDR')
    assert check.read('/MENU.LST') == server_menu
    for entry in FatImage(acpi).list():
        if entry['path'] != '/MENU.LST': assert check.read(entry['path']) == FatImage(acpi).read(entry['path'])
    assert boot_image.read_bytes()[:1048576] == acpi.read_bytes()[:1048576]
    result['bootstrap'] = payload_row(boot_image,menu=server_menu.decode(),
        source_sha256=digest(acpi),CPU_selector_and_no_CR4_core_preserved=True,
        HOT433A_ACPI_tables_unchanged=True)
    save('r1-payloads.json',result)
    print(json.dumps({'status':'pass','drivers':len(result['drivers']),
        'direct_driver_sites':sum(r['direct_sites'] for r in result['drivers']),
        '486_components':list(result['486']), 'native_components':list(result['native'])}),flush=True)

if __name__ == '__main__': main()
