"""Clone the closed OOBE disk; preserve accounts and every previous checkpoint."""
from prepare_media import *
import shutil,ctypes as C,re
from ctypes import wintypes as W

proof=json.loads((ROOT/'trial-process.json').read_text());assert proof['pid']==21440
api=C.WinDLL('kernel32',use_last_error=True)
api.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];api.OpenProcess.restype=W.HANDLE
api.CloseHandle.argtypes=[W.HANDLE];api.GetExitCodeProcess.argtypes=[W.HANDLE,C.POINTER(W.DWORD)]
h=api.OpenProcess(0x1000,False,proof['pid'])
if h:
    status=W.DWORD()
    try:assert api.GetExitCodeProcess(h,C.byref(status)) and status.value!=259,'Prior trial must be stopped'
    finally:api.CloseHandle(h)
else:assert C.get_last_error()==87,'Cannot prove prior process stopped'
source=ROOT/'retry';target=ROOT/'trial-rc4'
if target.exists():assert {p.name for p in target.iterdir()}=={'disk.img'},'Only an incomplete private clone may be resumed'
else:target.mkdir()
disk=source/'disk.img';assert disk.stat().st_size==21474754560
print(json.dumps({'phase':'copying_closed_OOBE_disk','source_preserved':str(disk)}),flush=True)
if not (target/'disk.img').exists():shutil.copyfile(disk,target/'disk.img')
assert (target/'disk.img').stat().st_size==disk.stat().st_size
print(json.dumps({'phase':'hashing_source_and_copy'}),flush=True)
checksum=digest(disk);assert digest(target/'disk.img')==checksum
release=json.loads((REPORTS/'iso-rc4.json').read_text())
cfg=(source/'86box.cfg').read_text();cfg,count=re.subn(r'(?m)^cdrom_01_image_path = .*$',lambda _:'cdrom_01_image_path = '+release['path'].replace('\\','/'),cfg);assert count==1
(target/'86box.cfg').write_text(cfg)
for name in ['86box_global.cfg']:shutil.copyfile(source/name,target/name)
shutil.copytree(source/'nvr',target/'nvr')
plan=json.loads((ROOT/'wim-build-rc4.json').read_text());assert plan['status']=='pass'
ops=[r for r in plan['operations'] if r['wim']=='install' and r['index']==1]
writes=[{'guest_path':'/'+r['path'].replace('\\','/'),'source':r['source'],'sha256':r['sha256'],'expected_old_sha256':r['before_sha256'],'kind':r['kind']} for r in ops]
(ROOT/'rc4-trial-plan.json').write_text(json.dumps({'writes':writes},indent=2),encoding='utf-8')
report('rc4-trial-cloned.json',{'utc':now(),'prior_pid':proof['pid'],'prior_vm_stopped':True,
       'source':str(disk),'target':str(target/'disk.img'),'bytes':disk.stat().st_size,'sha256':checksum,
       'source_and_copy_identical':True,'source_disk_preserved':True,'accounts_and_passwords_modified':False,
       'writes_prepared':len(writes),'operator_stopped_after_WinSAT_failure':True,'not_a_spontaneous_reboot':True})
print(json.dumps({'phase':'ready_for_offline_file_corrections','writes':len(writes),'sha256':checksum}),flush=True)
