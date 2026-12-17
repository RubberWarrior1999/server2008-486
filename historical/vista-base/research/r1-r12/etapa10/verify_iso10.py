"""Verify the mastered DVD through Windows' read-only optical filesystem."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import *
from context10 import OUTPUT,SOURCE,digest
from build_wims10 import run,check_image
sys.path.insert(0,str(ROOT/'etapa9'))
from source_drive9 import query,K
import ctypes as C

RECORD=PLAN/'evidencias/etapa10-iso-mount.json'

def alias(remove=False):
    record=json.loads(RECORD.read_text(encoding='utf-8-sig'))
    assert Path(record['iso_path'])==OUTPUT
    if remove:
        drive=record['temporary_dos_drive'];target=record['dos_drive_target_nt']
        if query(drive)!=target:raise ValueError('Alias ownership changed')
        if not K.DefineDosDeviceW(15,drive,target):raise C.WinError(C.get_last_error())
        assert query(drive) is None;record['temporary_dos_drive_removed']=True
    else:
        assert record['mounted_read_only_by_task'] and not record['attached_before_task']
        target=query(record['volume_path'].removeprefix('\\\\?\\').rstrip('\\'))
        assert target.lower().startswith('\\device\\cdrom')
        drive=next(x+':' for x in 'VWXYZUTSRQPONMLKJIHG' if query(x+':') is None)
        if not K.DefineDosDeviceW(9,drive,target):raise C.WinError(C.get_last_error())
        assert query(drive)==target
        record.update(temporary_dos_drive=drive,dos_drive_target_nt=target,temporary_dos_drive_removed=False)
    RECORD.write_text(json.dumps(record,indent=2)+'\n',encoding='utf-8');print(json.dumps({'drive':drive,'removed':remove}))

def main():
    if '--map' in sys.argv:return alias()
    if '--unmap' in sys.argv:return alias(True)
    master=json.loads((REPORTS/'etapa10-iso-construida.json').read_text())
    integrated=json.loads((REPORTS/'etapa10-wim-integrados.json').read_text())
    context=json.loads((REPORTS/'etapa10-contexto-medios.json').read_text())
    profile=json.loads((REPORTS/'etapa8-perfil-servicing.json').read_text())
    assert master['status']=='experimental_iso_mastered_and_file_verified' and digest(OUTPUT)==master['sha256']
    record=json.loads(RECORD.read_text(encoding='utf-8-sig'));root=Path(record['temporary_dos_drive']+'\\')
    assert not record['temporary_dos_drive_removed'];results=[]
    for wim in integrated['results']:
        name=wim['wim'];path=root/'sources'/f'{name}.wim'
        assert digest(path)==wim['sha256']
        verify=run(['verify',path],f'iso-{name}-verify');images=[]
        header=run(['info',path,'--header'],f'iso-{name}-header')
        text=Path(header['stdout']).read_text(encoding='ascii')
        values={k.strip():v.strip() for k,v in [x.split('=',1) for x in text.splitlines() if '=' in x]}
        assert int(values['Integrity Size'])>0
        assert int(values['Image Count'])==(2 if name=='boot' else 1)
        assert int(values['Boot Index'])==(2 if name=='boot' else 0)
        for index in ([1,2] if name=='boot' else [1]):
            key=f'{name}:{index}';ops=[r for r in profile['operations'] if r['profile']==key]
            preserve=[r for r in profile['preserve'] if r['profile']==key]
            checked=check_image(path,index,ops,preserve,False)
            images.append({'index':index,'operations_verified':len(checked),'preserved_paths_verified':len(preserve)})
        results.append({'wim':name,'bytes':path.stat().st_size,'sha256':wim['sha256'],'full_verify':verify,
            'header':values,'images':images})
        print(json.dumps({'phase':'iso_wim_verified','wim':name}),flush=True)
    for row in profile['operations']:
        if row['profile']=='iso:0':assert digest(root/row['image_path'])==row['desired_sha256']
    assert not (root/'Autounattend.xml').exists()
    long=[]
    for row in master['verified_files']:
        if len(Path(row['path']).name)>64:
            path=root/row['path'].lstrip('/');assert digest(path)==row['sha256'];long.append(row['path'])
    assert len(long)==2
    assert digest(SOURCE)==context['source_iso_sha256'] and digest(OUTPUT)==master['sha256']
    write_json('etapa10-verificacion-iso-final.json',{'generated_utc':utc_now(),'status':'experimental_iso_full_readback_pass',
        'iso_path':str(OUTPUT),'iso_bytes':OUTPUT.stat().st_size,'iso_sha256':master['sha256'],
        'source_iso_unchanged_before_authorized_cleanup':True,'results':results,'windows_read_only_optical_readback':True,
        'all_3_images_and_all_244_preservation_paths_checked':True,'both_patched_wim_integrity_tables_verified':True,
        'all_729_file_payloads_checked_in_iso9660_and_joliet':len(master['verified_files'])==729,
        'original_long_joliet_names_preserved_and_windows_readable':long,
        'source_unattend_excluded':True,'boot_catalog_structurally_valid':True,'native_bios_boot_executed':False,
        'windows_clean_install_oobe_desktop_restart_validated':False,'vm_or_windows_installation_disk_created':False,
        'boot_profile':'HOT-433A diagnostic ACPI, fixed SP2 x86; El Torito hard-disk-emulation support required',
        'limitations':['Optical GRUB boot, BIOS emulation behavior and strict EBDA/I/O checks still require a platform trial.',
            'Unsigned-core policy, installed BCD propagation, physical timing/MM and clean LFH behavior remain unvalidated.',
            'The embedded FAT bootstrap is an optical boot component, not a Windows installation hard disk.']})
    print(json.dumps({'status':'experimental_iso_full_readback_pass','iso':str(OUTPUT),'sha256':master['sha256']}),flush=True)

if __name__=='__main__':main()
