"""Integrate the tested multi-edge PIT fix; retain a compact two-image boot WIM."""
from pathlib import Path
import json
import shutil
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import WORKSPACE,REPORTS,utc_now
import build_media_r2 as previous
from build_media_r7 import header
import pycdlib

RUN=previous.RUN
WORK=RUN/'media-r8'
OUTPUT=WORKSPACE/'Windows-Vista-SP2-x86-486-ACPI-r8.iso'
REVISION='r8'
PARENT='r7'
FIX_REPORT='pit-r8-components.json'
FIX_STATUS='pit_r8_components_tested'
SCOPE='Eight-edge PIT period admission plus bounded two-tick phase decoding in HAL, Winload and embedded BOOTMGR. Kernel/ntdll unchanged. Compact boot WIM preserves both images and boot index 2.'


def main():
    parent=json.loads((RUN/f'media-{PARENT}-integration.json').read_text())
    fix=json.loads((RUN/FIX_REPORT).read_text())
    assert parent['status']==f'candidate_{PARENT}_integrated_and_verified'
    assert fix['status']==FIX_STATUS
    source=Path(parent['output_iso']);assert previous.digest(source)==parent['output_sha256']
    assert not OUTPUT.exists()
    WORK.mkdir(exist_ok=False);previous.WORK=WORK
    profile=json.loads((REPORTS/'etapa8-perfil-servicing.json').read_text())
    before={r['source_sha256']:r for r in parent['replacements']}
    after=dict(before);changed={}
    for new in fix['replacements']:
        assert previous.digest(new['destination'])==new['sha256']
        old=next(r for r in parent['replacements'] if r['sha256']==new['source_sha256'])
        key=old['source_sha256']
        after[key]={**old,'destination':new['destination'],'sha256':new['sha256']}
        changed[key]=new
    results=[]
    for baseline in parent['wims']:
        name=baseline['wim'];path=WORK/f'{name}.wim'
        assert previous.digest(baseline['path'])==baseline['sha256']
        shutil.copyfile(baseline['path'],path)
        old_header=header(path);images=[]
        for index in ([1,2] if name=='boot' else [1]):
            previous.check(path,index,profile,before)
            changes=[r for r in profile['operations'] if r['profile']==f'{name}:{index}' and r['desired_sha256'] in changed]
            assert changes
            script=''.join(f'add "{Path(changed[r["desired_sha256"]]["destination"]).as_posix()}" '
                           f'"/{r["image_path"].replace(chr(92),chr(47))}"\n' for r in changes)
            (WORK/f'{name}-{index}.commands.txt').write_text(script,encoding='utf-8')
            previous.command(['update',path,index,'--check','--no-acls','--threads=2'],f'{name}-{index}-update',script)
            images.append({**previous.check(path,index,profile,after),'changed_paths':len(changes)})
            print(json.dumps({'wim':name,'index':index,'changed_paths':len(changes),'checks':'pass'}),flush=True)
        extra=['--recompress','--compress=LZX:50','--threads=1'] if name=='boot' else []
        previous.command(['optimize',path,'--check',*extra],f'{name}-optimize')
        assert header(path)==old_header
        if name=='boot':assert old_header=={'image_count':2,'boot_index':2}
        for index in ([1,2] if name=='boot' else [1]):previous.check(path,index,profile,after)
        previous.command(['verify',path],f'{name}-verify')
        results.append({'wim':name,'path':str(path),'sha256':previous.digest(path),
            'bytes':path.stat().st_size,'images':images,'header':old_header,'integrity_verify':'pass'})
    report={'generated_utc':utc_now(),'source_iso':str(source),'source_iso_sha256':parent['output_sha256'],
        'wims':results,'replacements':list(after.values()),'pit_fix':fix,
        'scope':SCOPE,
        'runtime_boot_validated':False,'clean_install_validated':False}
    report_path=RUN/f'media-{REVISION}-integration.json'
    report_path.write_text(json.dumps(report,indent=2),encoding='utf-8')
    master_iso(report)


def master_iso(report):
    source=Path(report['source_iso'])
    assert not OUTPUT.exists()
    assert previous.digest(source)==report['source_iso_sha256']
    for row in report['wims']:
        assert row['integrity_verify']=='pass' and previous.digest(row['path'])==row['sha256']
    results=report['wims'];after={r['source_sha256']:r for r in report['replacements']}
    profile=json.loads((REPORTS/'etapa8-perfil-servicing.json').read_text())
    report_path=RUN/f'media-{REVISION}-integration.json'
    mastering=json.loads((REPORTS/'etapa10-iso-construida.json').read_text())
    updated={f'/sources/{r["wim"]}.wim':r for r in results}
    # A revision may change Winload alone; retain the current parent BOOTMGR.
    bootmgr=next(r for r in profile['operations'] if r['profile']=='iso:0' and r['image_path'].lower()=='bootmgr')
    updated['/bootmgr']=after[bootmgr['desired_sha256']]
    optical=pycdlib.PyCdlib();optical.open(str(source))
    for path,new in updated.items():
        original=next(r for r in mastering['verified_files'] if r['path'].lower()==path)
        optical.rm_file(iso_path=original['iso9660'])
        optical.add_file(new.get('path',new.get('destination')),iso_path=original['iso9660'],joliet_path=original['joliet'])
    optical.write(str(OUTPUT),blocksize=1024*1024);optical.close()
    output=pycdlib.PyCdlib();output.open(str(OUTPUT))
    for row in mastering['verified_files']:
        digest=updated.get(row['path'].lower(),row)['sha256']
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
    output.close();assert previous.digest(source)==report['source_iso_sha256']
    report.update({'status':f'candidate_{REVISION}_integrated_and_verified','output_iso':str(OUTPUT),
        'output_sha256':previous.digest(OUTPUT),'output_bytes':OUTPUT.stat().st_size,
        'verified_payloads_both_namespaces':len(mastering['verified_files']),
        'boot_catalog_check':'pass','source_iso_unchanged':True})
    report_path.write_text(json.dumps(report,indent=2),encoding='utf-8')
    OUTPUT.with_suffix('.iso.sha256').write_text(report['output_sha256']+'  '+OUTPUT.name+'\n',encoding='utf-8')
    print(json.dumps({k:report[k] for k in ['status','output_iso','output_sha256','output_bytes']}),flush=True)


if __name__=='__main__':main()
