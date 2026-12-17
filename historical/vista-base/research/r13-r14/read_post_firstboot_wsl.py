"""Read r11 boot files and logs through private read-only loops; never mount NTFS."""
import os,json,struct,subprocess,hashlib
from pathlib import Path
from datetime import datetime,timezone

RUN=Path('/mnt/c/Users/user/Downloads/vista-486-r13/retry')
disk=RUN/'disk.img';tools=Path('/mnt/c/Users/user/Downloads/vista-overdrive-acpi/tools/root/usr')
assert disk.stat().st_size==21474754560
with disk.open('rb') as f:mbr=f.read(512)
assert mbr[510:]==b'\x55\xaa'
out=RUN/'post-firstboot-rc3-11152';out.mkdir(exist_ok=True)
paths=['/Windows/System32/config/SYSTEM', '/Windows/System32/config/SOFTWARE', '/Windows/Panther/setupact.log', '/Windows/Panther/setuperr.log', '/Windows/System32/winevt/Logs/System.evtx', '/Windows/System32/winevt/Logs/Application.evtx', '/Boot/BCD', '/Windows/System32/ci.dll', '/Windows/winsxs/x86_microsoft-windows-codeintegrity_31bf3856ad364e35_6.0.6002.18005_none_a2636a4a01e1af92/ci.dll', '/Windows/Panther/UnattendGC/setupact.log']
report={'observed_utc':datetime.now(timezone.utc).isoformat(),'read_only':True,
    'guest_mounted':False,'snapshot_atomic':False,'source_disk':str(disk),'partitions':[]}
env=dict(os.environ,LD_LIBRARY_PATH=str(tools/'lib/x86_64-linux-gnu'))
for part in range(4):
    entry=mbr[446+16*part:462+16*part];lba,sectors=struct.unpack_from('<II',entry,8)
    if entry[4]!=7:continue
    offset=lba*512;size=sectors*512
    assert offset>=512 and size>32768 and offset+size<=disk.stat().st_size
    with disk.open('rb') as f:f.seek(offset);expected=f.read(32768)
    assert expected[3:11]==b'NTFS    '
    loop=subprocess.check_output(['/usr/sbin/losetup','--find','--show','--read-only',
        '--offset',str(offset),'--sizelimit',str(size),str(disk)],text=True).strip()
    assert loop.startswith('/dev/loop') and loop[9:].isdigit()
    row={'partition':part+1,'active':entry[0]==128,'offset':offset,'bytes':size,'loop':loop,'files':[]}
    report['partitions'].append(row)
    try:
        meta=json.loads(subprocess.check_output(['/usr/sbin/losetup','--json','--list',loop]))['loopdevices']
        assert len(meta)==1 and meta[0]['ro'] and meta[0]['offset']==offset
        assert meta[0]['back-file'] in [str(disk),str(disk).removeprefix('/mnt/c')]
        with open(loop,'rb') as f:assert f.read(32768)==expected
        for path in ['/Windows/Minidump','/Windows','/Windows/INF']:
            result=subprocess.run([str(tools/'bin/ntfsls'),'-l','-p',path,loop],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45)
            (out/('listing-'+path.rsplit('/',1)[-1]+'.txt')).write_bytes(result.stdout+result.stderr)
        for n,path in enumerate(paths):
            result=subprocess.run([str(tools/'bin/ntfscat'),loop,path],env=env,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45)
            item={'guest_path':path,'exit_code':result.returncode,'bytes':len(result.stdout),
                'stderr':result.stderr.decode(errors='replace')[:500]}
            if result.returncode==0:
                assert len(result.stdout)<=64*1024*1024
                name=f'p{part+1}-{n}-'+path.rsplit('/',1)[-1]
                (out/name).write_bytes(result.stdout)
                item.update({'saved':name,'sha256':hashlib.sha256(result.stdout).hexdigest()})
            row['files'].append(item)
            print(json.dumps(item),flush=True)
    finally:
        subprocess.run(['/usr/sbin/losetup','--detach',loop],check=True)
        row['own_loop_detached']=True
        (out/'read-report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
assert report['partitions']
