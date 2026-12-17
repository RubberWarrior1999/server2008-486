"""Create a verified private clone for the behavior-preserving APC trace kernel."""
from prepare_media import *
import ctypes as C,shutil,re,os
from ctypes import wintypes as W

proof=json.loads((ROOT/'trial-process.json').read_text());assert proof['pid']==3272 and proof['ISO_revision']=='r13-rc4'
api=C.WinDLL('kernel32',use_last_error=True);api.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];api.OpenProcess.restype=W.HANDLE
api.GetExitCodeProcess.argtypes=[W.HANDLE,C.POINTER(W.DWORD)];api.CloseHandle.argtypes=[W.HANDLE]
handle=api.OpenProcess(0x1000,False,proof['pid'])
if handle:
    status=W.DWORD()
    try:assert api.GetExitCodeProcess(handle,C.byref(status)) and status.value!=259
    finally:api.CloseHandle(handle)
else:assert C.get_last_error()==87
source=Path(proof['trial_dir']);target=ROOT/'trial-apc-trace';assert not target.exists();target.mkdir()
disk=source/'disk.img';before=disk.stat();assert before.st_size==21474754560
digest_source=hashlib.sha256();copied=0
print(json.dumps({'phase':'copying_and_hashing_source','bytes':before.st_size}),flush=True)
with disk.open('rb') as src,(target/'disk.img').open('xb') as dst:
    while block:=src.read(8*1024*1024):
        dst.write(block);digest_source.update(block);copied+=len(block)
    dst.flush();os.fsync(dst.fileno())
assert disk.stat().st_size==before.st_size and disk.stat().st_mtime_ns==before.st_mtime_ns and copied==before.st_size
checksum=digest_source.hexdigest()
print(json.dumps({'phase':'verifying_clone','sha256':checksum}),flush=True)
assert digest(target/'disk.img')==checksum
for name in ['86box.cfg','86box_global.cfg']:shutil.copyfile(source/name,target/name)
shutil.copytree(source/'nvr',target/'nvr')
candidate=json.loads((REPORTS/'apc-trace-kernel.json').read_text());tests=json.loads((REPORTS/'apc-trace-kernel-tests.json').read_text())
assert tests['status']=='pass' and tests['candidate_sha256']==candidate['sha256']==digest(candidate['path'])
writes=[{'guest_path':'/Windows/System32/nt486krn.exe','source':candidate['path'],'sha256':candidate['sha256'],'expected_old_sha256':candidate['source_sha256'],'kind':'diagnostic_kernel'}]
(ROOT/'apc-trace-trial-plan.json').write_text(json.dumps({'writes':writes},indent=2),encoding='utf-8')
report('apc-trace-trial-cloned.json',{'utc':now(),'prior_pid':proof['pid'],'prior_vm_stopped':True,'source':str(disk),
    'target':str(target/'disk.img'),'sha256':checksum,'bytes':copied,'source_and_copy_identical':True,'source_disk_preserved':True})
text=(ROOT/'apply_rc4_trial_wsl.py').read_text(encoding='utf-8')
text=text.replace("ROOT/'trial-rc4/disk.img'","ROOT/'trial-apc-trace/disk.img'").replace('rc4-trial-applied.json','apc-trace-trial-applied.json').replace('rc4-trial-cloned.json','apc-trace-trial-cloned.json').replace('rc4-trial-plan.json','apc-trace-trial-plan.json')
text=text.replace("row['kind'] in ['driver_virtual_extent','WinSAT_MMX_guard']", "row['kind']=='diagnostic_kernel' and row['guest_path']=='/Windows/System32/nt486krn.exe'")
(ROOT/'apply_apc_trace_trial_wsl.py').write_text(text,encoding='utf-8',newline='\n')
print(json.dumps({'phase':'ready','copy_sha256':checksum,'diagnostic_kernel_sha256':candidate['sha256']}),flush=True)
