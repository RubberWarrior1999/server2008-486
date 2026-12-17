"""Master one experimental BIOS DVD using verified WIMs and the retained ACPI bootstrap."""
from pathlib import Path
import sys,io,re,struct,hashlib,time,logging,contextlib
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import *
from context10 import SOURCE,OUTPUT,HELPER,WORK,FatImage,digest
import pycdlib
from pycdlib import utils

class SourceCompatibleISO(pycdlib.PyCdlib):
    """Preserve only the two long Joliet names already present in this source."""
    allowed_long_names=set()
    def _joliet_name_and_parent_from_path(self,path):
        parts=utils.split_path(path);name=parts.pop()
        if len(name)<=64:return super()._joliet_name_and_parent_from_path(path)
        if path not in self.allowed_long_names or len(name.decode('utf-8').encode('utf-16_be'))>220:
            raise ValueError('Unexpected long Joliet name')
        return name.decode('utf-8').encode('utf-16_be'),self._find_joliet_record(b'/'+b'/'.join(parts))

MENU=b'''timeout 8
default 0
fallback 1
title Start installed Vista 486
find --ignore-floppies --ignore-cd --set-root /BOOTMGR
chainloader /BOOTMGR
boot
title Install Vista 486 SP2 - experimental
cdrom --init
map --hook
root (cd0)
chainloader /BOOTMGR
boot
'''

def stream_hash(stream):
    result=hashlib.sha256()
    while data:=stream.read(1024*1024):result.update(data)
    return result.hexdigest()

def helper_bytes(context):
    assert digest(HELPER)==context['helper_sha256'];image=FatImage(HELPER)
    config=image.read('/G2VISTA').decode('ascii')
    config=config.replace('original Vista DVD.','experimental Vista 486 DVD.')
    image.replace('/G2VISTA',config.encode('ascii'));image.replace('/MENU.LST',MENU)
    for row in context['helper_root_files']:
        if row['path'] not in ['/G2VISTA','/MENU.LST']:assert sha256(image.read(row['path']))==row['sha256']
    raw=bytes(image.data);assert raw[:512]==HELPER.read_bytes()[:512]
    p,number=struct.unpack_from('<II',raw,454)
    assert raw[510:512]==b'\x55\xaa' and (p+number)*512==len(raw)
    return raw,config

def main():
    if not __debug__:raise RuntimeError('Assertions required')
    verify_existing='--verify-existing' in sys.argv
    if OUTPUT.exists() and not verify_existing:raise FileExistsError(OUTPUT)
    if verify_existing and not OUTPUT.exists():raise FileNotFoundError(OUTPUT)
    context=json.loads((REPORTS/'etapa10-contexto-medios.json').read_text())
    wims=json.loads((REPORTS/'etapa10-wim-integrados.json').read_text());assert wims['status']=='patched_wims_integrated_and_verified'
    profile=json.loads((REPORTS/'etapa8-perfil-servicing.json').read_text())
    assert digest(SOURCE)==context['source_iso_sha256']
    replacements={'/sources/'+r['wim']+'.wim':Path(r['path']) for r in wims['results']}
    for row in profile['operations']:
        if row['profile']=='iso:0':replacements['/'+row['image_path'].replace('\\','/').lower()]=Path(row['desired_path'])
    for r in wims['results']:assert digest(r['path'])==r['sha256']
    helper,config=helper_bytes(context)
    source=pycdlib.PyCdlib();source.open(str(SOURCE));out=SourceCompatibleISO()
    out.allowed_long_names={utils.normpath(r['path']) for r in context['files'] if len(Path(r['path']).name)>64}
    # Match the source's ISO9660/Joliet format; no newer UDF revision is needed.
    out.new(interchange_level=3,joliet=3,vol_ident='VISTA486_SP2')
    records={};aliases={'/':'/'};occupied=set();expected={};names={};last=0
    with contextlib.ExitStack() as stack:
        for row in context['files']:
            path=row['path']
            if path.lower()=='/autounattend.xml':continue
            if path.lower() in replacements:
                target=replacements[path.lower()];fp=stack.enter_context(target.open('rb'));length=target.stat().st_size
                expected[path]=digest(target)
            else:
                fp=stack.enter_context(source.open_file_from_iso(**{context['iso_lookup_kind']:row['source_lookup']}))
                length=row['bytes'];expected[path]=stream_hash(fp);fp.seek(0)
            records[path]=(fp,length)
        bootimage='/boot/ACPIBOOT.IMG';assert bootimage.lower() not in {p.lower() for p in records}
        records[bootimage]=(io.BytesIO(helper),len(helper));expected[bootimage]=sha256(helper)
        notes=b'''Windows Vista SP2 x86 - 486 experimental installation medium\r\n\r\nTarget: Shuttle HOT-433A, one 486-class CPU, 256 MiB RAM, BIOS boot.\r\nDefault optical boot uses the retained GRUB2 / ACPI / GRUB4DOS diagnostic chain.\r\nBIOS El Torito hard-disk emulation support is required for this optical path.\r\nStrict BIOS memory and diagnostic I/O checks deliberately halt on mismatches.\r\nThe bootstrap image is inside this DVD; it is not an installation hard disk.\r\nKernel/HAL aliases: nt486krn.exe and hal486.dll.\r\nSetup runs once with /nosyscheck; actual RAM use is unchanged.\r\nNo product key or unattended account settings are supplied.\r\n\r\nThis medium has file/container checks, not a validated clean installation.\r\nNo 86Box boot, OOBE/login or restart test has been performed for this build.\r\nKeep this DVD selected across Setup restarts to repeat ACPI injection.\r\nThe menu first tries installed Windows, with Setup as fallback.\r\nRTM/SP1 rollback, power management and routine servicing are unsupported.\r\nThe older standalone GRUB/ACPI helper remains usable if a BIOS cannot boot\r\nthis optical emulation entry; that route still needs platform validation.\r\nThe direct Microsoft optical entry does not inject ACPI.\r\n'''
        records['/VISTA486.TXT']=(io.BytesIO(notes),len(notes));expected['/VISTA486.TXT']=sha256(notes)
        directories=set()
        for p in records:
            parent=Path(p).parent.as_posix()
            while parent!='/':directories.add(parent);parent=Path(parent).parent.as_posix()
        def alias(path,file):
            parent,name=path.rsplit('/',1);parent=parent or '/'
            if file and '.' in name:
                stem,extension=name.upper().rsplit('.',1)
                candidate=re.sub('[^A-Z0-9_]','_',stem)+'.'+re.sub('[^A-Z0-9_]','_',extension)
            else:candidate=re.sub('[^A-Z0-9_]','_',name.upper())
            if len(candidate)>30:candidate=candidate[:21]+'_'+sha256(name.encode())[:7].upper()
            result=aliases[parent].rstrip('/')+'/'+candidate+(';1' if file else '')
            if result in occupied:raise ValueError('ISO alias collision: '+result)
            occupied.add(result);return result
        for path in sorted(directories,key=lambda p:(p.count('/'),p)):
            aliases[path]=alias(path,False);out.add_directory(iso_path=aliases[path],joliet_path=path)
        for path,(fp,length) in sorted(records.items()):
            aliases[path]=alias(path,True);parent,name=path.rsplit('/',1)
            joliet=path
            names[path]=joliet;out.add_fp(fp,length,iso_path=aliases[path],joliet_path=joliet)
        # Initial load is one 512-byte MBR, not the size of the emulated device.
        # pycdlib warns when comparing these two distinct quantities for hdemul.
        log=io.StringIO();handler=logging.StreamHandler(log);logger=logging.getLogger('pycdlib.eltorito');logger.addHandler(handler)
        out.add_eltorito(aliases[bootimage],bootcatfile='/ACPIBOOT.CAT;1',joliet_bootcatfile='/ACPIBOOT.CAT',
            boot_load_size=1,boot_load_seg=0x7c0,boot_info_table=False,media_name='hdemul')
        logger.removeHandler(handler)
        direct=next(p for p in records if p.lower()=='/boot/etfsboot.com')
        out.add_eltorito(aliases[direct],boot_load_size=(records[direct][1]+511)//512,boot_info_table=False)
        def progress(done,total,*_):
            nonlocal last
            percent=int(done*100/total)
            if percent>=last+10 or done==total:
                print(json.dumps({'phase':'write_iso','percent':percent}),flush=True);last=percent
        if not verify_existing:out.write(str(OUTPUT),blocksize=1024*1024,progress_cb=progress)
        out.close()
    source.close()
    check=pycdlib.PyCdlib();check.open(str(OUTPUT));verified=[]
    for path,value in expected.items():
        with check.open_file_from_iso(joliet_path=names[path]) as fp:actual=stream_hash(fp)
        assert actual==value,path
        with check.open_file_from_iso(iso_path=aliases[path]) as fp:assert stream_hash(fp)==value,('ISO9660',path)
        verified.append({'path':path,'bytes':records[path][1],'sha256':value,'iso9660':aliases[path],'joliet':names[path]})
    # Boot catalog records are synthetic in pycdlib and have no ordinary inode.
    catalog_extent=check.get_record(iso_path='/ACPIBOOT.CAT;1').extent_location()
    with OUTPUT.open('rb') as f:f.seek(catalog_extent*2048);catalog=f.read(2048)
    assert sum(struct.unpack('<16H',catalog[:32]))&65535==0 and catalog[30:32]==b'\x55\xaa'
    assert catalog[32]==0x88 and catalog[33]==4 and struct.unpack_from('<H',catalog,38)[0]==1
    assert struct.unpack_from('<I',catalog,40)[0]==check.get_record(iso_path=aliases[bootimage]).extent_location()
    check.close();assert digest(SOURCE)==context['source_iso_sha256'] and digest(HELPER)==context['helper_sha256']
    write_json('etapa10-iso-construida.json',{'generated_utc':utc_now(),'status':'experimental_iso_mastered_and_file_verified',
        'path':str(OUTPUT),'bytes':OUTPUT.stat().st_size,'sha256':digest(OUTPUT),'verified_files':verified,
        'files_verified_in_iso9660_and_joliet':len(verified),'boot_catalog_checksum_valid':True,
        'default_boot_media':'El Torito hard disk emulation, retained GRUB2/ACPI/GRUB4DOS bootstrap',
        'default_initial_load_sectors_512':1,'embedded_bootstrap_sha256':sha256(helper),'embedded_bootstrap_bytes':len(helper),
        'helper_source_unchanged':True,'helper_modified_only_script_labels_and_menu':True,'helper_config':config,
        'helper_menu':MENU.decode(),'mastering_warning':log.getvalue(),'direct_microsoft_boot_entry_also_present':True,
        'source_autounattend_excluded':True,'source_iso_unchanged':True,'runtime_boot_or_clean_install_validated':False})
    print(json.dumps({'status':'experimental_iso_mastered_and_file_verified','path':str(OUTPUT),'bytes':OUTPUT.stat().st_size,
        'verified_files':len(verified),'sha256':digest(OUTPUT)}),flush=True)

if __name__=='__main__':main()
