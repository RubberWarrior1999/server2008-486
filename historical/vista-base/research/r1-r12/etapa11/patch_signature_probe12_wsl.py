"""Patch only the verified diagnostic clone, never the clean-trial original."""
import json,subprocess,os,hashlib,struct
from pathlib import Path
from datetime import datetime,timezone
BASE=Path('/mnt/c/Users/user/Downloads/vista-486-plan-20261026')
RUN=BASE/'ejecuciones/20261128-I486-advanced-first';PROBE=BASE/'ejecuciones/20261129-r12-signature-probe'
TOOLS=BASE.parent/'vista-overdrive-acpi/tools/root/usr'
ENV=dict(os.environ,LD_LIBRARY_PATH=str(TOOLS/'lib/x86_64-linux-gnu'))

def main():
    proof=json.loads((PROBE/'clone-preparation.json').read_text())
    fix=json.loads((RUN/'loader-signature-r12-components.json').read_text())
    assert proof['status']=='diagnostic_clone_verified' and fix['status']=='loader_r12_signature_filter_tested'
    row=fix['replacements'][0];source=RUN/'winload.signature-r12.exe'
    assert hashlib.sha256(source.read_bytes()).hexdigest()==row['sha256']
    disk=(PROBE/'disk.img').resolve(strict=True)
    assert disk.parent==PROBE.resolve() and disk.stat().st_size==proof['bytes']==21474754560
    assert not (PROBE/'process.json').exists(),'Probe must not have been launched'
    with disk.open('rb') as f:mbr=f.read(512)
    assert mbr[510:]==b'\x55\xaa'
    entry=mbr[446:462];lba,sectors=struct.unpack_from('<II',entry,8)
    assert entry[4]==7 and lba==2048 and sectors==41936896
    loop=subprocess.check_output(['/usr/sbin/losetup','--find','--show','--offset',str(lba*512),
        '--sizelimit',str(sectors*512),str(disk)],text=True).strip()
    report={'generated_utc':datetime.now(timezone.utc).isoformat(),'original_disk_written':False,
        'probe_disk':str(disk),'runtime_validated':False,'clean_install_validated':False}
    try:
        info=json.loads(subprocess.check_output(['/usr/sbin/losetup','--json','--list',loop]))['loopdevices']
        assert len(info)==1 and not info[0]['ro'] and info[0]['offset']==1048576
        assert info[0]['back-file'] in [str(disk),str(disk).removeprefix('/mnt/c')]
        def cat(path):return subprocess.check_output([str(TOOLS/'bin/ntfscat'),loop,path],env=ENV)
        before=cat('/Windows/System32/winload.exe');bcd=cat('/Boot/BCD')
        assert hashlib.sha256(before).hexdigest()==row['source_sha256']
        assert hashlib.sha256(bcd).hexdigest()=='e9efec63fda25cda027ad5bbcc958c934476bf07e098a1504159aef123d96b20'
        (PROBE/'winload.before.exe').write_bytes(before)
        subprocess.run([str(TOOLS/'sbin/ntfscp'),loop,str(source),'/Windows/System32/winload.exe'],env=ENV,check=True)
        after=cat('/Windows/System32/winload.exe');assert hashlib.sha256(after).hexdigest()==row['sha256']
        assert cat('/Boot/BCD')==bcd
        report.update({'status':'probe_winload_patched_and_readback_verified',
            'before_sha256':row['source_sha256'],'after_sha256':row['sha256'],
            'bcd_unchanged':True,'modified_guest_paths':['/Windows/System32/winload.exe']})
    finally:
        subprocess.run(['/usr/sbin/losetup','--detach',loop],check=True)
        report['own_loop_detached']=True
        (PROBE/'offline-patch.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps(report),flush=True)

if __name__=='__main__':main()
