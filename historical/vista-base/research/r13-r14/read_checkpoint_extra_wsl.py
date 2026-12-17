"""Read r11 boot files and logs through private read-only loops; never mount NTFS."""
import os,json,struct,subprocess,hashlib
from pathlib import Path
from datetime import datetime,timezone

RUN=Path('/mnt/c/Users/user/Downloads/vista-486-r13/checkpoint')
disk=RUN/'disk.img';tools=Path('/mnt/c/Users/user/Downloads/vista-overdrive-acpi/tools/root/usr')
assert disk.stat().st_size==21474754560
with disk.open('rb') as f:mbr=f.read(512)
assert mbr[510:]==b'\x55\xaa'
out=RUN/'readback-extra';out.mkdir(exist_ok=True)
paths=['/Windows/Boot/DVD/PCAT/BCD', '/Windows/System32/DriverStore/FileRepository/netft.inf_9e529828/Netft.sys', '/Windows/System32/ci.dll', '/Windows/System32/config/BCD-Template', '/Windows/System32/drivers/dfsc.sys', '/Windows/System32/drivers/dxgkrnl.sys', '/Windows/System32/drivers/ecache.sys', '/Windows/System32/drivers/fltMgr.sys', '/Windows/System32/drivers/http.sys', '/Windows/System32/drivers/ipnat.sys', '/Windows/System32/drivers/ksecdd.sys', '/Windows/System32/drivers/mrxsmb20.sys', '/Windows/System32/drivers/netio.sys', '/Windows/System32/drivers/ntfs.sys', '/Windows/System32/drivers/pacer.sys', '/Windows/System32/drivers/srvnet.sys', '/Windows/System32/drivers/tcpip.sys', '/Windows/System32/drivers/wanarp.sys', '/Windows/System32/ntdll.dll', '/Windows/winsxs/x86_microsoft-windows-b..-bcdtemplate-client_31bf3856ad364e35_6.0.6001.18000_none_282474660318747d/BCD-Template', '/Windows/winsxs/x86_microsoft-windows-b..nvironment-dvd-pcat_31bf3856ad364e35_6.0.6001.18000_none_9a17d163307ea9c1/BCD', '/Windows/winsxs/x86_microsoft-windows-dfsclient_31bf3856ad364e35_6.0.6002.18005_none_8985a6e9e33db02a/dfsc.sys', '/Windows/winsxs/x86_microsoft-windows-e..memorydevicesdriver_31bf3856ad364e35_6.0.6002.18005_none_fd0def15b6a4c89f/ecache.sys', '/Windows/winsxs/x86_microsoft-windows-filtermanager-core_31bf3856ad364e35_6.0.6002.18005_none_12f4ebfe27eddcd1/fltMgr.sys', '/Windows/winsxs/x86_microsoft-windows-http_31bf3856ad364e35_6.0.6002.18005_none_aeac755515fcb864/http.sys', '/Windows/winsxs/x86_microsoft-windows-ipnat_31bf3856ad364e35_6.0.6001.18000_none_5b1817987b5bdc28/ipnat.sys', '/Windows/winsxs/x86_microsoft-windows-lddmcore_31bf3856ad364e35_6.0.6002.18005_none_adb411aae0ae90c8/dxgkrnl.sys', '/Windows/winsxs/x86_microsoft-windows-lsa_31bf3856ad364e35_6.0.6002.18005_none_a83603ce59ed0382/ksecdd.sys', '/Windows/winsxs/x86_microsoft-windows-netio-infrastructure_31bf3856ad364e35_6.0.6002.18005_none_5886e5e1b26f52ab/netio.sys', '/Windows/winsxs/x86_microsoft-windows-ntfs_31bf3856ad364e35_6.0.6002.18005_none_a85ca2c91a0d64df/ntfs.sys', '/Windows/winsxs/x86_microsoft-windows-qos_31bf3856ad364e35_6.0.6002.18005_none_b036e19c54c66d2f/pacer.sys', '/Windows/winsxs/x86_microsoft-windows-rasbase_31bf3856ad364e35_6.0.6002.18005_none_0fcbe0ed77911065/wanarp.sys', '/Windows/winsxs/x86_microsoft-windows-smb20-minirdr_31bf3856ad364e35_6.0.6002.18005_none_8cc66ea786e7ac42/mrxsmb20.sys', '/Windows/winsxs/x86_microsoft-windows-smbserver-common_31bf3856ad364e35_6.0.6002.18005_none_05c1a7400d48e203/srvnet.sys', '/Windows/winsxs/x86_microsoft-windows-tcpip-binaries_31bf3856ad364e35_6.0.6002.18005_none_b5098b5e63880c42/tcpip.sys', '/Windows/winsxs/x86_netft.inf_31bf3856ad364e35_6.0.6001.18000_none_bcc81b9337f201b4/Netft.sys']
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
