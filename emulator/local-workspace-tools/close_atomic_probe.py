"""Close only a finished, identity-checked diskless regression process."""
from pathlib import Path
import sys,argparse
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from build_support import *
from ctypes import wintypes as W
def main():
    p=argparse.ArgumentParser();p.add_argument('--engine',choices=['interpreter','legacy-fixed','portable-legacy','new-fixed-umc','legacy-fixed-interpreter'],required=True);p.add_argument('--address-bits',type=int,choices=[16,32],default=32);p.add_argument('--suite',choices=['atomic','arithmetic','arithmetic-timing'],default='atomic');args=p.parse_args()
    trial=Path(__file__).resolve().parent/'atomic-regression/v2'
    if args.suite.startswith('arithmetic'):trial=Path(__file__).resolve().parent/'arithmetic-regression'/('v2' if args.suite=='arithmetic-timing' else 'v1')
    if args.address_bits==16:trial=trial/'a16'
    trial=trial/args.engine
    proof=json.loads((trial/'process.json').read_text());result=json.loads((trial/'result.json').read_text())
    assert proof['no_hard_disks'] and result['status']=='pass' and result['pid']==proof['pid']
    pinned_file(proof['executable'],proof['executable_sha256'])
    C=ctypes;api=C.WinDLL('kernel32',use_last_error=True)
    api.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];api.OpenProcess.restype=W.HANDLE
    api.GetProcessTimes.argtypes=[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)]
    api.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)]
    api.TerminateProcess.argtypes=[W.HANDLE,W.UINT];api.CloseHandle.argtypes=[W.HANDLE]
    h=api.OpenProcess(0x1001,False,proof['pid']);assert h
    try:
        path=C.create_unicode_buffer(4096);n=W.DWORD(4096);assert api.QueryFullProcessImageNameW(h,0,path,C.byref(n))
        assert Path(path.value).resolve()==Path(proof['executable']).resolve()
        times=[W.FILETIME() for _ in range(4)];assert api.GetProcessTimes(h,*(C.byref(x) for x in times))
        assert (times[0].dwHighDateTime<<32)|times[0].dwLowDateTime==proof['created_filetime']
        assert api.TerminateProcess(h,0)
    finally:api.CloseHandle(h)
    (trial/'control-closed.json').write_text(json.dumps({'pid':proof['pid'],'utc':datetime.now(timezone.utc).isoformat(),'finished_diskless_probe_only':True},indent=2)+'\n')
    print('Closed completed diskless probe',proof['pid'])
if __name__=='__main__':main()
