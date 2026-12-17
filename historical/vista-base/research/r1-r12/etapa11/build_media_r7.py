"""Rebuild only boot.wim to reclaim orphaned resources and WinPE RAM.

All selected binary hashes stay identical to r6. Preserve both boot images and
boot index 2; never alter the currently mounted r6 ISO or the guest disk.
"""
from pathlib import Path
import json
import shutil
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN,WORKSPACE,REPORTS,utc_now
import build_media_r2 as previous
import pycdlib

RUN=previous.RUN
WORK=RUN/'media-r7'
OUTPUT=WORKSPACE/'Windows-Vista-SP2-x86-486-ACPI-r7.iso'


def header(path):
    with Path(path).open('rb') as stream:raw=stream.read(208)
    assert raw[:8]==b'MSWIM\0\0\0'
    return {'image_count':struct.unpack_from('<I',raw,0x2c)[0],
            'boot_index':struct.unpack_from('<I',raw,0x78)[0]}


def main():
    parent=json.loads((RUN/'media-r6-integration.json').read_text())
    assert parent['status']=='candidate_r6_integrated_and_verified'
    source=Path(parent['output_iso']);assert previous.digest(source)==parent['output_sha256']
    assert not OUTPUT.exists()
    WORK.mkdir(exist_ok=False);previous.WORK=WORK
    profile=json.loads((REPORTS/'etapa8-perfil-servicing.json').read_text())
    replacements={r['source_sha256']:r for r in parent['replacements']}
    original=next(r for r in parent['wims'] if r['wim']=='boot')
    assert previous.digest(original['path'])==original['sha256']
    path=WORK/'boot.wim';shutil.copyfile(original['path'],path)
    old_header=header(path);assert old_header=={'image_count':2,'boot_index':2}
    before=path.stat().st_size
    previous.command(['optimize',path,'--check','--recompress','--compress=LZX:50','--threads=1'],'boot-optimize')
    assert header(path)==old_header
    images=[previous.check(path,index,profile,replacements) for index in [1,2]]
    previous.command(['verify',path],'boot-verify')
    after=path.stat().st_size;assert after<before
    boot={'wim':'boot','path':str(path),'sha256':previous.digest(path),'bytes':after,
          'images':images,'integrity_verify':'pass','header':old_header}
    install=next(r for r in parent['wims'] if r['wim']=='install')
    assert previous.digest(install['path'])==install['sha256']
    install={**install,'integrity_verification_inherited_from_unchanged_r6':True}
    report={'generated_utc':utc_now(),'source_iso':str(source),'source_iso_sha256':parent['output_sha256'],
            'wims':[boot,install],'replacements':parent['replacements'],
            'scope':'No binary changes from r6. Rebuilt LZX boot.wim with both images and boot index 2, dropping unreachable old resources.',
            'boot_wim_before_bytes':before,'boot_wim_after_bytes':after,
            'boot_ramdisk_reduction_bytes':before-after,'boot_ramdisk_reduction_mib':(before-after)/1048576,
            'selected_binary_hashes_identical_to_r6':True,'guest_ram_mib':256,
            'kernel_fallback_policy_unchanged':True,'runtime_boot_validated':False}
    (RUN/'media-r7-integration.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps({'boot_before':before,'boot_after':after,'reclaimed_mib':(before-after)/1048576}),flush=True)
    mastering=json.loads((REPORTS/'etapa10-iso-construida.json').read_text())
    original_file=next(f for f in mastering['verified_files'] if f['path'].lower()=='/sources/boot.wim')
    optical=pycdlib.PyCdlib();optical.open(str(source))
    optical.rm_file(iso_path=original_file['iso9660'])
    optical.add_file(str(path),iso_path=original_file['iso9660'],joliet_path=original_file['joliet'])
    optical.write(str(OUTPUT),blocksize=1024*1024);optical.close()
    output=pycdlib.PyCdlib();output.open(str(OUTPUT))
    expected={'/sources/boot.wim':boot['sha256'],'/sources/install.wim':install['sha256']}
    expected['/bootmgr']=next(r['sha256'] for r in parent['replacements'] if Path(r['destination']).name=='BOOTMGR.normalized')
    for row in mastering['verified_files']:
        digest=expected.get(row['path'].lower(),row['sha256'])
        for key in ['iso9660','joliet']:
            with output.open_file_from_iso(**{('iso_path' if key=='iso9660' else 'joliet_path'):row[key]}) as stream:
                assert previous.file_hash(stream)==digest,row['path']
    extent=output.get_record(iso_path='/ACPIBOOT.CAT;1').extent_location()
    helper=next(r['iso9660'] for r in mastering['verified_files'] if r['path']=='/boot/ACPIBOOT.IMG')
    with OUTPUT.open('rb') as stream:stream.seek(extent*2048);catalog=stream.read(2048)
    assert sum(struct.unpack('<16H',catalog[:32]))&65535==0
    assert catalog[30:32]==b'\x55\xaa' and catalog[32:34]==b'\x88\x04'
    assert struct.unpack_from('<H',catalog,38)[0]==1
    assert struct.unpack_from('<I',catalog,40)[0]==output.get_record(iso_path=helper).extent_location()
    output.close();assert previous.digest(source)==parent['output_sha256']
    report.update({'status':'candidate_r7_integrated_and_verified','output_iso':str(OUTPUT),
        'output_sha256':previous.digest(OUTPUT),'output_bytes':OUTPUT.stat().st_size,
        'verified_payloads_both_namespaces':len(mastering['verified_files']),
        'boot_catalog_check':'pass','source_iso_unchanged':True})
    (RUN/'media-r7-integration.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    OUTPUT.with_suffix('.iso.sha256').write_text(report['output_sha256']+'  '+OUTPUT.name+'\n',encoding='utf-8')
    print(json.dumps({k:report[k] for k in ['status','output_iso','output_sha256','boot_ramdisk_reduction_mib']}),flush=True)


if __name__=='__main__':main()
