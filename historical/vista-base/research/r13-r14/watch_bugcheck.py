"""Watch only this VM's bugcheck field; capture its 256MiB RAM on failure."""
from prepare_media import *
import ctypes as C,time
from ctypes import wintypes as W

def main():
    proof=json.loads((ROOT/'trial-process.json').read_text());ram=json.loads((REPORTS/'rc2-ram-scan.json').read_text());assert ram['pid']==proof['pid']
    host=int(ram['guest_ram_candidates'][0]['host_ram_base'],16);size=256*1024*1024
    k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE
    k.ReadProcessMemory.argtypes=[W.HANDLE,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t)]
    k.GetProcessTimes.argtypes=[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)];k.GetExitCodeProcess.argtypes=[W.HANDLE,C.POINTER(W.DWORD)];k.CloseHandle.argtypes=[W.HANDLE]
    h=k.OpenProcess(0x410,False,proof['pid']);assert h
    ts=[W.FILETIME() for _ in range(4)];assert k.GetProcessTimes(h,*(C.byref(t) for t in ts));assert (ts[0].dwHighDateTime<<32)|ts[0].dwLowDateTime==proof['created_filetime']
    public=json.loads((REPORTS/'symbols-ntoskrnl.exe.json').read_text())['symbols'];bug=public['KiBugCheckData']['rva']
    expected=bytes.fromhex(json.loads((ROOT/'components.json').read_text())['components']['ntoskrnl.exe']['global_ud']['hook_detour'])
    start=time.monotonic();next_reload=0;next_status=0;valid=False;directory=base=None
    def read(at,n):
        assert 0<=at<=size-n and 0<n<=1024*1024
        b=C.create_string_buffer(n);count=C.c_size_t()
        if not k.ReadProcessMemory(h,host+at,b,n,C.byref(count)) or count.value!=n:raise ValueError('VM RAM not readable')
        return b.raw
    def pd(at):return struct.unpack('<I',read(at,4))[0]
    def physical(va):
        de=pd(directory+(va>>22)*4)
        if not de&1:raise ValueError('PDE absent')
        if de&128:return (de&0xffc00000)+(va&0x3fffff)
        te=pd((de&0xfffff000)+((va>>12)&1023)*4)
        if not te&1:raise ValueError('PTE absent')
        return (te&0xfffff000)+(va&4095)
    try:
        while time.monotonic()-start<7200:
            code=W.DWORD();assert k.GetExitCodeProcess(h,C.byref(code))
            if code.value!=259:break
            elapsed=time.monotonic()-start
            if elapsed>=next_reload:
                p=json.loads((ROOT/'r13-progress.json').read_text());assert p['pid']==proof['pid']
                directory=int(p['page_directory'],16);base=int(p['kernel_base'],16);next_reload=elapsed+1
            try:
                valid=read(physical(base+0x5957e),6)==expected
                values=list(struct.unpack('<5I',read(physical(base+bug),20))) if valid else None
                if values and values[0]:
                    folder=REPORTS/('bugcheck-'+str(int(time.time())));folder.mkdir(exist_ok=False)
                    info={'utc':now(),'pid':proof['pid'],'bugcheck':values,'kernel_base':hex(base),'page_directory':hex(directory),'guest_ram_bytes':size,'snapshot_atomic':False,'host_memory_outside_guest_RAM_saved':False}
                    (folder/'state.json').write_text(json.dumps(info,indent=2))
                    with (folder/'guest-ram.bin').open('xb') as f:
                        for at in range(0,size,1024*1024):f.write(read(at,1024*1024))
                    info['ram_sha256']=digest(folder/'guest-ram.bin');(folder/'state.json').write_text(json.dumps(info,indent=2))
                    report('bugcheck-captured.json',{'folder':str(folder),**info});print(json.dumps(info),flush=True);return
            except (ValueError,OSError):valid=False
            if elapsed>=next_status:
                report('bugcheck-watch.json',{'utc':now(),'pid':proof['pid'],'active':True,'seconds':round(elapsed),'current_kernel_verified':valid,'bugcheck':values if valid else None});next_status=elapsed+20
            time.sleep(.05)
    finally:k.CloseHandle(h)

if __name__=='__main__':main()
