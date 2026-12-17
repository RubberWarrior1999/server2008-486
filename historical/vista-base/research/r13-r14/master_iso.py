"""Master Vista r13 with preserved r12 names/files and one ACPI boot entry."""
from prepare_media import *
import posixpath,struct,sys,argparse
from pycdlib import utils

class VistaIso(pycdlib.PyCdlib):
    def _joliet_name_and_parent_from_path(self,path):
        # Vista's source DVD has two 75/78-character manifest names. Preserve
        # Microsoft's existing Joliet extension; do not rename Setup payloads.
        parts=utils.split_path(path);name=parts.pop()
        assert len(name.decode('utf-8'))<=103
        parent=self._find_joliet_record(b'/'+b'/'.join(parts))
        return name.decode('utf-8').encode('utf-16_be'),parent

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--verify-reproduction',action='store_true');parser.add_argument('--cr4-fix',action='store_true');parser.add_argument('--rc3',action='store_true');parser.add_argument('--rc4',action='store_true');parser.add_argument('--rc5',action='store_true');parser.add_argument('--cpu-auto',action='store_true');parser.add_argument('--cpu-auto-rc2',action='store_true');args=parser.parse_args()
    if args.cpu_auto_rc2:args.cpu_auto=True
    if args.cpu_auto:args.rc5=True
    assert sum([args.rc3,args.rc4,args.rc5])<=1
    if args.rc3 or args.rc4 or args.rc5:args.cr4_fix=True
    audit=json.loads((REPORTS/'r12-iso-audit.json').read_text());source=Path(audit['source']);assert digest(source)==audit['sha256']
    state=json.loads((ROOT/('wim-build-rc5.json' if args.rc5 else 'wim-build-rc4.json' if args.rc4 else 'wim-build-rc3.json' if args.rc3 else 'wim-build.json')).read_text());assert state['status']=='pass'
    plan=json.loads((ROOT/'media-plan.json').read_text());files={};wims={r['wim']:r for r in state['wims']}
    replacements={f'/sources/{name}.wim':Path(r['path']) for name,r in wims.items()}
    replacements['/boot/bcd']=Path(plan['dvd_bcd']['source'])
    if args.cr4_fix:replacements['/boot/acpiboot.img']=ROOT/'bin/ACPIBOOT-no-cr4.img'
    if args.cpu_auto:
        native=json.loads((ROOT/('native/rc2/native-profile.json' if args.cpu_auto_rc2 else 'native/native-profile.json')).read_text());assert native['status']=='pass'
        selector=json.loads((ROOT/'native/selector-native-tests.json').read_text());assert selector['status']=='pass'
        grubtests=json.loads((ROOT/'native/grub-selector-tests.json').read_text());assert grubtests['status']=='pass'
        bootstrap=json.loads((REPORTS/'cpu-bootstrap.json').read_text())
        assert digest(bootstrap['path'])==bootstrap['sha256']
        replacements['/boot/acpiboot.img']=Path(bootstrap['path'])
    folder=ROOT/'media/iso-root';folder.mkdir(exist_ok=True)
    src=pycdlib.PyCdlib();src.open(str(source))
    try:
        for row in audit['files']:
            path=row['path'];target=folder/path.lstrip('/');target.parent.mkdir(parents=True,exist_ok=True)
            if path.lower() in replacements:target=replacements[path.lower()]
            else:
                if not target.exists():
                    with target.open('xb') as f:src.get_file_from_iso_fp(f,iso_path=row['iso9660'])
                assert digest(target)==row['sha256']
            files[path]={'file':target,'iso9660':row['iso9660'],'joliet':row['joliet'],'sha256':digest(target)}
    finally:src.close()
    for name,row in wims.items():assert digest(row['path'])==row['sha256']
    note=ROOT/'media/VISTA-R13.TXT'
    note.write_text('Vista SP2 x86 486 r13 experimental\r\n'
        'CX8: user CAS4, 55 retained kernel detours, 180 direct sites in 15 drivers.\r\n'
        '12 driver sites retain kernel exception fallback; whole-image paging excluded.\r\n'
        'Direct dispatch checks EFLAGS.ID, CPU family and CX8; no CPUID uses software.\r\n'
        'Private Vista kernel/HAL, r12 Winload hash filter and BOOTMGR envelope retained.\r\n'
        'Vista-specific CI option /VISTA_486_CI_OFF in DVD and installed templates.\r\n'
        'Single ACPI boot entry. Use the ACPI DVD path on every boot.\r\n'
        'Optional Vista-486-swap-256MB.img supplies a 96 MiB WinPE pagefile.\r\n'
        'Emulated installation and no-CPUID boot validation recorded separately.\r\n'
        'No complete fresh installation or physical-hardware validation claimed.\r\n',encoding='ascii')
    files['/VISTA-R13.TXT']={'file':note,'iso9660':'/VISTA_R13.TXT;1','joliet':'/VISTA-R13.TXT','sha256':digest(note)}
    if args.rc3 or args.rc4 or args.rc5:
        ci=json.loads((REPORTS/('ci-catalog-init-component.json' if args.rc5 else 'ci-phase2-component.json')).read_text());tests=json.loads((REPORTS/('ci-catalog-init-tests.json' if args.rc5 else 'ci-phase2-tests.json')).read_text())
        assert tests['status']=='pass' and tests['candidate_sha256']==ci['sha256']==state['CI_candidate_sha256']
        rc3note=ROOT/'media/rc3/VISTA-RC3.TXT'
        rc3note.write_text('Vista 486 r13 RC3 experimental\r\n'
            'Adds native CI phase-2 initialization before CI-off PE boot-driver verification.\r\n'
            'Initialization failures preserve PEAuth untrusted state and return FALSE.\r\n'
            'All four CI.dll paths in boot/install WIMs updated; other RC2 components retained.\r\n'
            'Use the optical ACPI path with the Vista system HDD as the first hard disk.\r\n'
            'No extra ACPI boot HDD: it interfered with native BCD system-disk selection.\r\n'
            'Checkpoint recovery and clean-install validation are recorded separately.\r\n',encoding='ascii')
        files['/VISTA-RC3.TXT']={'file':rc3note,'iso9660':'/VISTA_RC3.TXT;1','joliet':'/VISTA-RC3.TXT','sha256':digest(rc3note)}
    if args.rc4 or args.rc5:
        rc4note=ROOT/'media/rc4/VISTA-RC4.TXT'
        rc4note.write_text('Vista 486 r13 RC4 experimental\r\n'
            'Retains the RC3 native CI phase-2 repair and no-CPUID ACPI optical boot.\r\n'
            'Corrects virtual section extents in all 15 direct-CAS drivers.\r\n'
            'Only section extent/checksum change; CAS code and addresses retained.\r\n'
            'WinSAT media/MFMedia tests require actual CPUID MMX support.\r\n'
            'Unsupported media uses failure state, with no fabricated score.\r\n'
            '48 guard tests passed. Host non-executable image validation passed.\r\n'
            'Guest installation/runtime validation remains pending.\r\n',encoding='ascii')
        files['/VISTA-RC4.TXT']={'file':rc4note,'iso9660':'/VISTA_RC4.TXT;1','joliet':'/VISTA-RC4.TXT','sha256':digest(rc4note)}
    if args.rc5:
        rc5note=ROOT/'media/rc5/VISTA-RC5.TXT'
        rc5note.write_text('Vista 486 r13 RC5 experimental\r\n'
            'Retains RC4 driver section extents, WinSAT MMX guard and optical ACPI boot.\r\n'
            'Initializes native CI phase 2 before common catalog lookup locks.\r\n'
            'Covers catalog callers running before the PE boot verification worker.\r\n'
            'Initialization errors return their negative status before acquiring locks.\r\n'
            'No APC counter, license result or catalog signature result is bypassed.\r\n'
            '128 wrapper, 4 catalog/APC regression and 8 native phase-2 tests passed.\r\n'
            'Guest runtime and full installation validation recorded separately.\r\n',encoding='ascii')
        files['/VISTA-RC5.TXT']={'file':rc5note,'iso9660':'/VISTA_RC5.TXT;1','joliet':'/VISTA-RC5.TXT','sha256':digest(rc5note)}
    if args.cpu_auto:
        paths={'/BOOTNAT':(Path(native['dvd_bootmgr']),'/BOOTNAT;1'),
               '/Natv/BCD':(Path(native['dvd_bcd']),'/NATV/BCD;1')}
        for row in native['wims']:
            assert digest(row['path'])==row['sha256']
            paths['/NATIVEX/'+row['wim']+'.wim']=(Path(row['path']),'/NATIVEX/'+row['wim'].upper()+'.WIM;1')
        tag=ROOT/'native/VISTANAT.TAG';tag.write_text('VISTA-NATIVE-R14-CPU-AUTO\r\n',encoding='ascii')
        paths['/VISTANAT.TAG']=(tag,'/VISTANAT.TAG;1')
        note=ROOT/'native/CPU-PROFILES.TXT'
        note.write_text('Vista SP2 x86 r14 CPU auto selection\r\n'
            'Before Windows: test EFLAGS.ID, then CPUID max leaf and effective family.\r\n'
            'No CPUID, no leaf 1 or family <=4: preserved patched RC5 boot/install WIMs.\r\n'
            'Family >=5: separate native kernel, NTDLL, CI, microcode and drivers.\r\n'
            'GenuineIntel family5/model3: P24T OverDrive, every stepping.\r\n'
            'Only its five HAL PM timer reads use a PIT-calibrated native TSC adapter.\r\n'
            'Other native CPUs delegate those reads to the original HAL port routine.\r\n'
            'No software CX8 or synthetic 100 MHz clock in the native profile.\r\n'
            'Platform HAL still needs minimal loader image-hash filters; kernel CI policy is original.\r\n'
            'Native WinPE uses /installfrom for NATIVEX/install.wim.\r\n'
            'An installed Windows keeps its selected profile when CPU is changed later.\r\n'
            'The ACPI injection tables remain specific to HOT-433A; CPU detection does not detect boards.\r\n'
            'Native profile boot and fresh installation validation recorded separately.\r\n',encoding='ascii')
        if args.cpu_auto_rc2:
            note=ROOT/'native/rc2/CPU-PROFILES.TXT'
            note.write_text('Vista SP2 x86 r14 RC2 CPU auto selection\r\n'
                'No CPUID or effective family <=4: preserved patched RC5 profile.\r\n'
                'Family >=5: native kernel, NTDLL, CI and CAS driver paths.\r\n'
                'Intel family5/model3: P24T-only HAL PM timer adapter, all steppings.\r\n'
                'Vista microcode detector rejects pre-P6 CPUs before unsupported MSR 0x8B.\r\n'
                'P6 and later retain the original microcode signature and native update code.\r\n'
                'WinSAT retains the actual-MMX guard; MMX CPUs execute native media code.\r\n'
                'No software CX8 or synthetic 100 MHz clock in the native profile.\r\n'
                'Minimal loader image-hash filters admit the platform HAL; no custom kernel CI hook.\r\n'
                'Native WinPE uses /installfrom for NATIVEX/install.wim.\r\n'
                'Existing installs retain their selected profile after a later CPU change.\r\n'
                'HOT-433A-specific ACPI injection; not a motherboard compatibility detector.\r\n'
                'Runtime boot and full fresh installation evidence recorded separately.\r\n',encoding='ascii')
        paths['/CPU-PROFILES.TXT']=(note,'/CPUPROF.TXT;1')
        for path,(target,iso_path) in paths.items():
            files[path]={'file':target,'iso9660':iso_path,'joliet':path,'sha256':digest(target)}
    sys.path.insert(0,str(W7));from iso_reproducible import configure
    repro=configure(1242691200)
    iso=VistaIso();iso.new(interchange_level=3,joliet=3,vol_ident='VISTA486_SP2_R13')
    directories={}
    for row in files.values():
        a,b=posixpath.dirname(row['iso9660']),posixpath.dirname(row['joliet'])
        while a!='/':
            assert a not in directories or directories[a]==b
            directories[a]=b;a,b=posixpath.dirname(a),posixpath.dirname(b)
    for a,b in sorted(directories.items(),key=lambda r:(r[0].count('/'),r[0])):iso.add_directory(iso_path=a,joliet_path=b)
    for path,row in sorted(files.items()):iso.add_file(str(row['file']),iso_path=row['iso9660'],joliet_path=row['joliet'])
    optical=next(r for p,r in files.items() if p.lower()=='/boot/acpiboot.img')
    iso.add_eltorito(optical['iso9660'],bootcatfile='/ACPIBOOT.CAT;1',joliet_bootcatfile='/ACPIBOOT.CAT',boot_load_size=1,boot_load_seg=0x7c0,boot_info_table=False,media_name='hdemul')
    target=(ROOT/'media/r13-rebuild.iso') if args.verify_reproduction else WORKSPACE/'Windows-Vista-SP2-x86-486-ACPI-r13.iso'
    if args.cr4_fix:target=(ROOT/'media/r13-rc2-rebuild.iso') if args.verify_reproduction else WORKSPACE/'Windows-Vista-SP2-x86-486-ACPI-r13-rc2.iso'
    if args.rc3:target=(ROOT/'media/r13-rc3-rebuild.iso') if args.verify_reproduction else WORKSPACE/'Windows-Vista-SP2-x86-486-ACPI-r13-rc3.iso'
    if args.rc4:target=(ROOT/'media/r13-rc4-rebuild.iso') if args.verify_reproduction else WORKSPACE/'Windows-Vista-SP2-x86-486-ACPI-r13-rc4.iso'
    if args.rc5:target=(ROOT/'media/r13-rc5-rebuild.iso') if args.verify_reproduction else WORKSPACE/'Windows-Vista-SP2-x86-486-ACPI-r13-rc5.iso'
    if args.cpu_auto:target=(ROOT/'media/r14-cpu-auto-rebuild.iso') if args.verify_reproduction else WORKSPACE/'Windows-Vista-SP2-x86-486-Pentium-ACPI-r14-cpu-auto.iso'
    if args.cpu_auto_rc2:target=(ROOT/'media/r14-rc2-cpu-auto-rebuild.iso') if args.verify_reproduction else WORKSPACE/'Windows-Vista-SP2-x86-486-Pentium-ACPI-r14-rc2-cpu-auto.iso'
    assert not target.exists()
    iso.write(str(target),blocksize=1024*1024);iso.close()
    check=pycdlib.PyCdlib();check.open(str(target));verified=[]
    for path,row in files.items():
        for key in ('iso9660','joliet'):
            with check.open_file_from_iso(**{('iso_path' if key=='iso9660' else 'joliet_path'):row[key]}) as f:assert hashlib.file_digest(f,'sha256').hexdigest()==row['sha256']
        verified.append({'path':path,'bytes':row['file'].stat().st_size,'sha256':row['sha256'],'iso9660':row['iso9660'],'joliet':row['joliet']})
    extent=check.get_record(iso_path='/ACPIBOOT.CAT;1').extent_location()
    with target.open('rb') as f:f.seek(extent*2048);cat=f.read(2048)
    assert sum(struct.unpack('<16H',cat[:32]))&65535==0 and cat[30:32]==b'\x55\xaa'
    assert cat[32:34]==b'\x88\x04' and not any(cat[64:])
    assert struct.unpack_from('<I',cat,40)[0]==check.get_record(iso_path=optical['iso9660']).extent_location()
    check.close();checksum=digest(target);target.with_suffix('.iso.sha256').write_text(checksum+'  '+target.name+'\n',encoding='ascii')
    revision='-rc5' if args.rc5 else '-rc4' if args.rc4 else '-rc3' if args.rc3 else '-rc2' if args.cr4_fix else ''
    if args.cpu_auto:revision='-r14-cpu-auto'
    if args.cpu_auto_rc2:revision='-r14-rc2-cpu-auto'
    if args.verify_reproduction:
        release=json.loads((REPORTS/('iso'+revision+'.json')).read_text());assert checksum==release['sha256'] and target.stat().st_size==release['bytes']
        report('iso'+revision+'-reproducibility.json',{'status':'pass','release_sha256':checksum,'rebuilt_path':str(target),'rebuilt_sha256':checksum,'bytes':target.stat().st_size,'identical_complete_ISO_bytes':True})
    else:report('iso'+revision+'.json',{'path':str(target),'bytes':target.stat().st_size,'sha256':checksum,'verified_files':verified,'boot_entries':1,'catalog_valid':True,'namespaces':['ISO9660','Joliet'],'source_sha256':audit['sha256'],'reproducibility':repro,'boot_validated':False,'clean_install_validated':False})
    print(json.dumps({'iso':str(target),'sha256':checksum,'bytes':target.stat().st_size,'verified_files':len(verified)}),flush=True)

if __name__=='__main__':main()
