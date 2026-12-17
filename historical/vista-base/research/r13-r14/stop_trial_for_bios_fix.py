"""Stop only the identity-verified disposable trial after diagnosing its disk map."""
from common import *
import ctypes as C
import argparse
from ctypes import wintypes as W

p=argparse.ArgumentParser();p.add_argument('--pid',type=int,default=8772);args=p.parse_args()
proof=json.loads((ROOT/'trial-process.json').read_text());arc=json.loads((REPORTS/'arc-names.json').read_text())
assert proof['pid']==arc['pid']==args.pid
assert any(r['name']=='multi(0)disk(0)rdisk(0)' and r['target']=='\\Device\\Harddisk0\\Partition0' for r in arc['links'])
k=C.WinDLL('kernel32',use_last_error=True)
k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE
k.GetProcessTimes.argtypes=[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)]
k.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)]
k.TerminateProcess.argtypes=[W.HANDLE,W.UINT];k.CloseHandle.argtypes=[W.HANDLE]
k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD]
h=k.OpenProcess(0x100001|0x1000,False,proof['pid']);assert h
try:
    name=C.create_unicode_buffer(4096);size=W.DWORD(4096)
    assert k.QueryFullProcessImageNameW(h,0,name,C.byref(size))
    assert Path(name.value).resolve()==Path(proof['executable']).resolve()
    ts=[W.FILETIME() for _ in range(4)];assert k.GetProcessTimes(h,*(C.byref(t) for t in ts))
    assert (ts[0].dwHighDateTime<<32)|ts[0].dwLowDateTime==proof['created_filetime']
    assert k.TerminateProcess(h,0)
    wait=k.WaitForSingleObject(h,1000)
finally:k.CloseHandle(h)
report('operator-stop-'+str(proof['pid'])+'.json',{'utc':now(),'pid':proof['pid'],'reason':'Exact Vista binary and ArcName/volume identity show auxiliary remains BIOS disk 0; return to known optical boot before repeating specialization','spontaneous_reset':False,'stop_was_operator_initiated':True,'original_checkpoint_modified':False,'wait_result':wait})
print(json.dumps({'stopped_only_verified_trial':proof['pid']}))
