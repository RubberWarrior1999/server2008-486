"""WSL: read Panther logs from an owned read-only loop; never mount or repair NTFS."""
import os,json,struct,subprocess,hashlib
from pathlib import Path
from datetime import datetime,timezone

RUN=Path('/mnt/c/Users/user/Downloads/vista-486-plan-20261026/ejecuciones/20261128-I486-advanced-first')
disk=RUN/'disk.img';tools=Path('/mnt/c/Users/user/Downloads/vista-overdrive-acpi/tools/root/usr')
with disk.open('rb') as f:
    mbr=f.read(512);assert mbr[510:]==b'\x55\xaa'
    entry=mbr[446:462];lba,sectors=struct.unpack_from('<II',entry,8)
    assert entry[4]==7 and lba==2048 and sectors==41936896
    offset=lba*512;size=sectors*512;f.seek(offset);expected=f.read(32768)
    assert expected[3:11]==b'NTFS    '
out=RUN/'r10-overnight-panther';out.mkdir(exist_ok=True)
loop=subprocess.check_output(['/usr/sbin/losetup','--find','--show','--read-only','--offset',str(offset),'--sizelimit',str(size),str(disk)],text=True).strip()
assert loop.startswith('/dev/loop') and loop[9:].isdigit()
report={'observed_utc':datetime.now(timezone.utc).isoformat(),'read_only':True,'guest_mounted':False,'source_disk':str(disk),'loop':loop,'files':[]}
try:
    meta=json.loads(subprocess.check_output(['/usr/sbin/losetup','--json','--list',loop]))['loopdevices']
    assert len(meta)==1 and meta[0]['ro'] and meta[0]['offset']==offset
    assert meta[0]['back-file'] in [str(disk),str(disk).removeprefix('/mnt/c')]
    with open(loop,'rb') as f:assert f.read(32768)==expected
    env=dict(os.environ,LD_LIBRARY_PATH=str(tools/'lib/x86_64-linux-gnu'))
    paths=['/Windows/Panther/setuperr.log','/Windows/Panther/setupact.log',
        '/$WINDOWS.~BT/Sources/Panther/setuperr.log','/$WINDOWS.~BT/Sources/Panther/setupact.log',
        '/Windows/Panther/UnattendGC/setupact.log','/Windows/Logs/CBS/CBS.log']
    for n,path in enumerate(paths):
        result=subprocess.run([str(tools/'bin/ntfscat'),loop,path],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45)
        row={'guest_path':path,'exit_code':result.returncode,'bytes':len(result.stdout),'stderr':result.stderr.decode(errors='replace')[:1000]}
        if result.returncode==0:
            assert len(result.stdout)<=64*1024*1024,'Diagnostic log exceeded64MiB'
            name=str(n)+'-'+path.rsplit('/',1)[-1];(out/name).write_bytes(result.stdout)
            encoding='utf-16' if result.stdout[:2] in [b'\xff\xfe',b'\xfe\xff'] else 'utf-8-sig'
            lines=result.stdout.decode(encoding,errors='replace').splitlines()
            tail=[line for line in lines[-28:] if not any(s in line.lower() for s in ['productkey','product key','password'])]
            row.update({'saved':name,'sha256':hashlib.sha256(result.stdout).hexdigest(),'tail':tail})
        report['files'].append(row);print(json.dumps(row),flush=True)
finally:
    subprocess.run(['/usr/sbin/losetup','--detach',loop],check=True)
    report['own_loop_detached']=True
    (out/'logs-report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
