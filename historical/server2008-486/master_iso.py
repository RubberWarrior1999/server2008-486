"""Master and read back Server 2008 Enterprise r1 with both CPU profiles."""
from build_support import *
import argparse, io, posixpath, re, zipfile
from pycdlib import utils

class ServerIso(pycdlib.PyCdlib):
    def _joliet_name_and_parent_from_path(self,path):
        parts = utils.split_path(path)
        name = parts.pop()
        assert len(name.decode('utf-8')) <= 103
        parent = self._find_joliet_record(b'/'+b'/'.join(parts))
        return name.decode('utf-8').encode('utf-16_be'),parent

def freeze_sources():
    output = MEDIA/'S08-BUILD-SOURCES.ZIP'
    with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as archive:
        paths = list(ROOT.glob('*.py'))
        paths += list((ROOT/'r1/launchers').rglob('*.c'))
        paths += list((ROOT/'r1/launchers').rglob('*.sh'))
        for path in sorted(paths):
            info = zipfile.ZipInfo(path.relative_to(ROOT).as_posix(),(2009,5,19,0,0,0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info,path.read_bytes())
    return output

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,default=WORK/'Windows-Server-2008-SP2-x86-Enterprise-486-Pentium-ACPI-r1.iso')
    parser.add_argument('--verify-reproduction',action='store_true')
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists(): raise ValueError('Refuse to overwrite an ISO: '+str(output))
    source_info = json.loads((REPORTS/'iso-inventory.json').read_text())
    pinned_file(ISO,source_info['hashes']['sha256'])
    plan = json.loads((REPORTS/'r1-integration-plan.json').read_text())
    built = json.loads((REPORTS/'r1-wim-build.json').read_text())
    assert built['status']=='pass' and built['Enterprise_only']
    payloads = json.loads((REPORTS/'r1-payloads.json').read_text())
    isa = json.loads((REPORTS/'r1-driver-coverage.json').read_text())
    assert isa['status']=='pass'
    wims = {(r['profile'],r['wim']):pinned_file(r['path'],r['sha256']) for r in built['wims']}
    replacements = {'/sources/boot.wim':wims['486','boot'],'/sources/install.wim':wims['486','install'],
                    '/bootmgr':pinned_file(payloads['486']['bootmgr']['source'],payloads['486']['bootmgr']['sha256']),
                    '/boot/bcd':pinned_file(plan['DVD_BCD']['486']['source'],plan['DVD_BCD']['486']['sha256'])}
    files = {}
    loose = SOURCE/'dvd-files'
    src = pycdlib.PyCdlib()
    src.open(str(ISO))
    # Microsoft's source is UDF-only (its ISO9660 namespace is a readme).
    # Preserve all UDF payload paths as Joliet, using the long-name extension
    # already tested with Vista's identical Setup, and add BIOS-readable aliases.
    for path in source_info['files']:
        target = replacements.get(path.lower())
        if target is None:
            target = loose/path.lstrip('/')
            target.parent.mkdir(parents=True,exist_ok=True)
            if not target.exists():
                with target.open('xb') as stream:
                    src.get_file_from_iso_fp(stream,**{source_info['namespace']+'_path':path})
            with src.open_file_from_iso(**{source_info['namespace']+'_path':path}) as stream:
                assert digest(target)==hashlib.file_digest(stream,'sha256').hexdigest()
        files[path] = {'file':target,'joliet':path,'sha256':digest(target)}
    src.close()
    def add(path,target,alias):
        assert path.casefold() not in {p.casefold() for p in files}
        files[path] = {'file':Path(target),'iso9660':alias,'joliet':path,'sha256':digest(target)}
    add('/boot/ACPIBOOT.IMG',payloads['bootstrap']['source'],'/BOOT/ACPIBOOT.IMG;1')
    add('/BOOTNAT',payloads['native']['BOOTNAT']['source'],'/BOOTNAT;1')
    add('/Natv/BCD',plan['DVD_BCD']['native']['source'],'/NATV/BCD;1')
    for kind in ('boot','install'):
        add('/NATIVEX/'+kind+'.wim',wims['native',kind],'/NATIVEX/'+kind.upper()+'.WIM;1')
    tag = write_once(MEDIA/'S08DVD.TAG',b'SERVER2008-ENTERPRISE-R1-CPU-AUTO\r\n')
    add('/S08DVD.TAG',tag,'/S08DVD.TAG;1')
    note = MEDIA/'S08-R1.TXT'
    note.write_text('Windows Server 2008 Enterprise SP2 x86 486/Pentium r1 experimental\r\n'
        'Enterprise Full only; original install index 2 exported as index 1.\r\n'
        'No CPUID/no leaf1/family<=4: patched 486 kernel/HAL/NTDLL/CI/drivers.\r\n'
        'Family>=5: native kernel/NTDLL/CI/CAS drivers, platform HAL and loader filters.\r\n'
        'Intel family5/model3 all steppings: P24T-only PIT-calibrated TSC HAL adapter.\r\n'
        'P5 microcode detector guard retains original P6+ update code.\r\n'
        '486: user CAS4, 55 kernel direct CAS sites and matched direct-driver patches.\r\n'
        'CI phase2 initialized before catalog locks; corrected driver PE virtual extents.\r\n'
        'Original Server SAM, SECURITY, SOFTWARE and account/role/license defaults retained.\r\n'
        'SYSTEM only changes CrashControl AutoReboot=0 for diagnosing BSODs.\r\n'
        'Both profiles target UP/non-PAE HOT433A/ACPI-PIC with one CPU.\r\n'
        'ACPI injection is specific to HOT433A; CPU selector does not identify boards.\r\n'
        'Use optical ACPI boot on every boot. Windows HDD must be first BIOS HDD.\r\n'
        'Optional Server2008-486-swap-256MB.img supplies 96 MiB of WinPE paging.\r\n'
        'No user accounts/passwords precreated. Native Server setup chooses credentials.\r\n'
        'Reproducibility, guest boot and full installation are separate validations.\r\n'
        'First candidate: guest boot/full clean installation/physical hardware pending.\r\n',encoding='ascii')
    add('/S08-R1.TXT',note,'/S08_R1.TXT;1')
    add('/S08-BUILD-SOURCES.ZIP',freeze_sources(),'/S08BUILD.ZIP;1')
    # Generate deterministic aliases for all source files, including names
    # which had no ISO9660 representation on the original UDF-only disc.
    aliases, occupied = {'/':'/'}, set()
    directories = set()
    for path in files:
        parent = posixpath.dirname(path)
        while parent!='/':
            directories.add(parent)
            parent = posixpath.dirname(parent)
    def make_alias(path,leaf):
        parent,name = path.rsplit('/',1)
        parent = parent or '/'
        if leaf and '.' in name:
            stem,extension = name.upper().rsplit('.',1)
            candidate = re.sub('[^A-Z0-9_]','_',stem)+'.'+re.sub('[^A-Z0-9_]','_',extension)
        else:
            candidate = re.sub('[^A-Z0-9_]','_',name.upper())
        if len(candidate)>30:
            candidate = candidate[:21]+'_'+hashlib.sha256(name.encode()).hexdigest()[:7].upper()
        value = aliases[parent].rstrip('/')+'/'+candidate+(';1' if leaf else '')
        assert value not in occupied,value
        occupied.add(value)
        return value
    for directory in sorted(directories,key=lambda p:(p.count('/'),p)):
        aliases[directory] = make_alias(directory,False)
    for path,row in files.items(): row['iso9660'] = make_alias(path,True)
    sys.path.insert(0,str(WORK/'windows7-486'))
    from iso_reproducible import configure
    reproducibility = configure(1242691200)
    iso = ServerIso()
    iso.new(interchange_level=3,joliet=3,vol_ident='S08ENT486_SP2_R1')
    for directory in sorted(directories,key=lambda p:(p.count('/'),p)):
        iso.add_directory(iso_path=aliases[directory],joliet_path=directory)
    for path,row in sorted(files.items()):
        iso.add_file(str(row['file']),iso_path=row['iso9660'],joliet_path=row['joliet'])
    iso.add_eltorito('/BOOT/ACPIBOOT.IMG;1',bootcatfile='/ACPIBOOT.CAT;1',joliet_bootcatfile='/ACPIBOOT.CAT',
                    boot_load_size=1,boot_load_seg=0x7c0,boot_info_table=False,media_name='hdemul')
    iso.write(str(output),blocksize=1024*1024)
    iso.close()
    check = pycdlib.PyCdlib()
    check.open(str(output))
    verified = []
    for path,row in files.items():
        for namespace,alias in [('iso_path',row['iso9660']),('joliet_path',row['joliet'])]:
            with check.open_file_from_iso(**{namespace:alias}) as stream:
                assert hashlib.file_digest(stream,'sha256').hexdigest()==row['sha256'],path
        verified.append({'path':path,'bytes':row['file'].stat().st_size,'sha256':row['sha256'],
                         'iso9660':row['iso9660'],'joliet':row['joliet'],'local_source':str(row['file'])})
    record = check.get_record(iso_path='/ACPIBOOT.CAT;1')
    with output.open('rb') as stream:
        stream.seek(record.extent_location()*2048)
        catalogue = stream.read(2048)
    assert catalogue[30:32]==b'\x55\xaa' and sum(struct.unpack('<16H',catalogue[:32]))&65535==0
    assert catalogue[32:34]==b'\x88\x04' and not any(catalogue[64:])
    assert struct.unpack_from('<I',catalogue,40)[0]==check.get_record(iso_path='/BOOT/ACPIBOOT.IMG;1').extent_location()
    check.close()
    checksum = digest(output)
    output.with_suffix('.iso.sha256').write_text(checksum+'  '+output.name+'\n',encoding='ascii')
    result = {'status':'pass','ISO':str(output),'bytes':output.stat().st_size,'sha256':checksum,'verified_files':verified,
              'boot_catalogue_valid':True,'boot_entries':1,'namespaces':['ISO9660','Joliet'],
              'reproducibility':reproducibility,'source_ISO_sha256':source_info['hashes']['sha256'],
              'Enterprise_only':True,'boot_validated':False,'full_installation_validated':False}
    if args.verify_reproduction:
        release = json.loads((REPORTS/'r1-ISO.json').read_text())
        assert checksum==release['sha256'] and result['bytes']==release['bytes']
        save('r1-reproducibility.json',{'status':'pass','complete_ISOs_bit_identical':True,
             'release_ISO':release['ISO'],'second_ISO':str(output),'sha256':checksum,'bytes':result['bytes'],
             'frozen_WIMs_not_recompiled_for_second_master':True})
    else: save('r1-ISO.json',result)
    print(json.dumps({k:result[k] for k in ('status','ISO','bytes','sha256','Enterprise_only')}),flush=True)

if __name__ == '__main__': main()
