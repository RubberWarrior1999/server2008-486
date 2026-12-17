"""Clone the closed diagnostic disk and plan only CI plus normal-kernel writes."""
from prepare_media import *
import ctypes as C,shutil,os
from ctypes import wintypes as W

proof=json.loads((ROOT/'trial-process.json').read_text());assert proof['pid']==7712 and proof['ISO_revision']=='r13-rc4-apc-trace'
api=C.WinDLL('kernel32',use_last_error=True);api.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];api.OpenProcess.restype=W.HANDLE
api.GetExitCodeProcess.argtypes=[W.HANDLE,C.POINTER(W.DWORD)];api.CloseHandle.argtypes=[W.HANDLE]
h=api.OpenProcess(0x1000,False,proof['pid'])
if h:
    code=W.DWORD()
    try:assert api.GetExitCodeProcess(h,C.byref(code)) and code.value!=259
    finally:api.CloseHandle(h)
else:assert C.get_last_error()==87
source=Path(proof['trial_dir']);target=ROOT/'trial-rc5';resume='--resume-verified-clone' in sys.argv
if resume:assert target.is_dir() and not (ROOT/'reports/rc5-trial-cloned.json').exists()
else:assert not target.exists();target.mkdir()
disk=source/'disk.img';before=disk.stat();assert before.st_size==21474754560
checksum=hashlib.sha256();copied=0
if resume:
    checksum='4adaeb6c4c7c20573973726cc25dcb12c788f86074d4110e1143a281512f4db8';copied=(target/'disk.img').stat().st_size;assert copied==before.st_size
else:
    print(json.dumps({'phase':'copying_RC5_trial','source_preserved':str(disk)}),flush=True)
    with disk.open('rb') as src,(target/'disk.img').open('xb') as dst:
        while data:=src.read(8*1024*1024):dst.write(data);checksum.update(data);copied+=len(data)
        dst.flush();os.fsync(dst.fileno())
    assert copied==before.st_size and disk.stat().st_mtime_ns==before.st_mtime_ns
    checksum=checksum.hexdigest()
print(json.dumps({'phase':'verifying_RC5_clone','sha256':checksum}),flush=True)
assert digest(target/'disk.img')==checksum
for name in ['86box.cfg','86box_global.cfg']:shutil.copyfile(source/name,target/name)
shutil.copytree(source/'nvr',target/'nvr',dirs_exist_ok=resume)
ci=json.loads((REPORTS/'ci-catalog-init-component.json').read_text());tests=json.loads((REPORTS/'ci-catalog-init-tests.json').read_text())
assert tests['status']=='pass' and tests['candidate_sha256']==ci['sha256']==digest(ci['path'])
trace=json.loads((REPORTS/'apc-trace-kernel.json').read_text());kernel=ROOT/'bin/nt486krn.exe';assert digest(kernel)==trace['source_sha256']
writes=[{'guest_path':'/Windows/System32/nt486krn.exe','source':str(kernel),'sha256':trace['source_sha256'],'expected_old_sha256':trace['sha256'],'kind':'restore_normal_kernel'}]
old_plan=json.loads((ROOT/'retry-ci-phase2-plan.json').read_text())
for row in old_plan['writes']:
    if row['guest_path'].lower().endswith('/ci.dll'):
        writes.append({'guest_path':row['guest_path'],'source':ci['path'],'sha256':ci['sha256'],'expected_old_sha256':ci['source_sha256'],'kind':'CI_catalog_init'})
assert len(writes)==3
(ROOT/'rc5-trial-plan.json').write_text(json.dumps({'writes':writes},indent=2),encoding='utf-8')
report('rc5-trial-cloned.json',{'utc':now(),'prior_pid':proof['pid'],'prior_vm_stopped':True,'source':str(disk),'target':str(target/'disk.img'),
       'sha256':checksum,'bytes':copied,'source_and_copy_identical':True,'source_disk_preserved':True,'accounts_and_hives_modified':False})
text=(ROOT/'apply_rc4_trial_wsl.py').read_text(encoding='utf-8')
text=text.replace("ROOT/'trial-rc4/disk.img'","ROOT/'trial-rc5/disk.img'").replace('rc4-trial-applied.json','rc5-trial-applied.json').replace('rc4-trial-cloned.json','rc5-trial-cloned.json').replace('rc4-trial-plan.json','rc5-trial-plan.json')
text=text.replace("row['kind'] in ['driver_virtual_extent','WinSAT_MMX_guard'] and row['guest_path'].lower().endswith(('.sys','.exe'))", "row['kind'] in ['restore_normal_kernel','CI_catalog_init'] and row['guest_path'].lower().endswith(('/ci.dll','/nt486krn.exe'))")
(ROOT/'apply_rc5_trial_wsl.py').write_text(text,encoding='utf-8',newline='\n')
print(json.dumps({'phase':'ready_for_RC5','writes':len(writes),'clone_sha256':checksum}),flush=True)
