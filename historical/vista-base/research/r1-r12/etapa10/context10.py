"""Inspect retained ISO/ACPI bootstrap inputs before media integration."""
from pathlib import Path
import sys,hashlib
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import *
import pycdlib
sys.path.insert(0,str(WORKSPACE/'windows7-overdrive-acpi'))
from fat_image import FatImage

SOURCE=WORKSPACE/'en_windows_vista_ultimate_sp2_x86_dvd.iso'
OUTPUT=WORKSPACE/'Windows-Vista-SP2-x86-486-ACPI-experimental.iso'
WORK=PLAN/'construccion-medio-20261028'
HELPER=VISTA/'clean-lfh-20261007/full-control-vm/grub2-vista.img'

def digest(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def main():
    inventory=json.loads((REPORTS/'etapa7-inventario-medios.json').read_text());assert digest(SOURCE)==inventory['iso_sha256']
    iso=pycdlib.PyCdlib();iso.open(str(SOURCE));kind='udf_path' if iso.has_udf() else 'joliet_path' if iso.has_joliet() else 'iso_path'
    files=[]
    for directory,_,names in iso.walk(**{kind:'/'}):
        for name in names:
            path=directory.rstrip('/')+'/'+name
            clean=path.rsplit(';',1)[0] if kind=='iso_path' else path
            record=iso.get_record(**{kind:path})
            files.append({'path':clean,'source_lookup':path,'bytes':record.get_data_length()})
    iso.close();fat=FatImage(HELPER)
    roots=[{**row,'sha256':sha256(fat.read(row['path']))} for row in fat.list()]
    assert fat.read('/FADT')==(VISTA/'tables/FADT').read_bytes() and fat.read('/DSDT')==(VISTA/'tables/DSDT').read_bytes()
    config=fat.read('/G2VISTA').decode('ascii');menu=fat.read('/MENU.LST').decode('ascii')
    assert 'acpi -2' in config and 'cutmem 0x90000 0x91000' in config and 'ntldr /GRLDR' in config
    (PLAN/'evidencias/etapa10-G2VISTA-original.txt').write_text(config,encoding='utf-8')
    (PLAN/'evidencias/etapa10-MENU-original.txt').write_text(menu,encoding='utf-8')
    out={'generated_utc':utc_now(),'source_iso':str(SOURCE),'source_iso_sha256':inventory['iso_sha256'],
        'iso_lookup_kind':kind,'files':files,'helper_path':str(HELPER),'helper_sha256':digest(HELPER),'helper_bytes':HELPER.stat().st_size,
        'helper_root_files':roots,'helper_config':config,'helper_menu':menu,'fadt_dsdt_match_tested_tables':True,
        'output_iso':str(OUTPUT),'work_directory':str(WORK),'source_untouched':True}
    write_json('etapa10-contexto-medios.json',out)
    print(json.dumps({'source_lookup':kind,'source_files':len(files),'non_wim_bytes':sum(x['bytes'] for x in files if not x['path'].lower().endswith('.wim')),
        'helper_bytes':out['helper_bytes'],'helper_files':[(x['path'],x['size']) for x in roots], 'helper_menu':menu,
        'helper_config_tail':config[-900:]}))

if __name__=='__main__':main()
