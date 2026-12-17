"""Read CPU control/cache state from the exact owned 86Box process."""
from prepare_media import *
from stage2lib import symbols
R2=ROOT
record=report
import ctypes as C
import time
from ctypes import wintypes as W

def main():
    proof=json.loads((R2/'trial-process.json').read_text());api=C.WinDLL('kernel32',use_last_error=True)
    class Module(C.Structure):
        _fields_=[('size',W.DWORD),('module_id',W.DWORD),('pid',W.DWORD),('global_count',W.DWORD),
            ('process_count',W.DWORD),('base',C.c_void_p),('bytes',W.DWORD),('module',W.HMODULE),
            ('name',W.WCHAR*256),('path',W.WCHAR*260)]
    api.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];api.OpenProcess.restype=W.HANDLE
    api.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)]
    api.GetProcessTimes.argtypes=[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)]
    api.CreateToolhelp32Snapshot.argtypes=[W.DWORD,W.DWORD];api.CreateToolhelp32Snapshot.restype=W.HANDLE
    api.Module32FirstW.argtypes=[W.HANDLE,C.POINTER(Module)];api.Module32NextW.argtypes=[W.HANDLE,C.POINTER(Module)]
    api.ReadProcessMemory.argtypes=[W.HANDLE,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t)]
    api.CloseHandle.argtypes=[W.HANDLE]
    assert digest(proof['executable'])==proof['executable_sha256']
    h=api.OpenProcess(0x410,False,proof['pid']);assert h
    try:
        name=C.create_unicode_buffer(4096);n=W.DWORD(4096);assert api.QueryFullProcessImageNameW(h,0,name,C.byref(n))
        assert Path(name.value).resolve()==Path(proof['executable']).resolve()
        ts=[W.FILETIME() for _ in range(4)];assert api.GetProcessTimes(h,*(C.byref(t) for t in ts))
        assert ((ts[0].dwHighDateTime<<32)|ts[0].dwLowDateTime)==proof['created_filetime']
        snap=api.CreateToolhelp32Snapshot(0x18,proof['pid']);assert snap!=C.c_void_p(-1).value
        try:
            item=Module();item.size=C.sizeof(item);present=api.Module32FirstW(snap,C.byref(item));base=None
            while present:
                if Path(item.path).resolve()==Path(proof['executable']).resolve():base=item.base;break
                present=api.Module32NextW(snap,C.byref(item))
            assert base
        finally:api.CloseHandle(snap)
        address=base+0x45070c0
        if '--sample-user-context' in sys.argv:
            ram=json.loads((R2/'runtime-ram.json').read_text());assert ram['pid']==proof['pid']
            host=int(ram['guest_ram_candidates'][0]['host_ram_base'],16)
            state=json.loads((R2/'runtime-progress.json').read_text());assert state['pid']==proof['pid']
            directory=int(state['page_directory'],16);kernel=int(state['kernel_base'],16)
            public=symbols('ntoskrnl.exe');types=json.loads((REPORTS/'symbols-ntoskrnl.exe.json').read_text())['types']
            def read_at(at,length):
                buffer=C.create_string_buffer(length);done=C.c_size_t()
                assert api.ReadProcessMemory(h,at,buffer,length,C.byref(done)) and done.value==length
                return buffer.raw
            def physical(at):return struct.unpack('<I',read_at(host+at,4))[0]
            def virtual(at):
                pde=physical(directory+(at>>22)*4);assert pde&1
                if pde&128:pa=(pde&0xffc00000)+(at&0x3fffff)
                else:
                    pte=physical((pde&0xfffff000)+((at>>12)&1023)*4);assert pte&1
                    pa=(pte&0xfffff000)+(at&4095)
                return physical(pa)
            prcb=virtual(kernel+public['KiProcessorBlock']['rva'])
            current=prcb+types['_KPRCB']['members']['CurrentThread']['offset']
            teb_offset=types['_KTHREAD']['members']['Teb']['offset'];samples=[];mismatches=[]
            for attempt in range(2500):
                before=read_at(address,512);cs=struct.unpack_from('<H',before,262)[0]
                if cs&3!=3:time.sleep(.001);continue
                thread=virtual(current);teb=virtual(thread+teb_offset);again=read_at(address,512)
                if virtual(current)!=thread or before[348:352]!=again[348:352] or again[262:264]!=before[262:264]:continue
                fs=struct.unpack_from('<I',before,348)[0]
                row={'thread':hex(thread),'teb':hex(teb),'cpu_fs_base':hex(fs),'pc':hex(struct.unpack_from('<I',before,68)[0]),
                    'fs_selector':hex(struct.unpack_from('<H',before,358)[0]),'match':teb==fs}
                samples.append(row)
                if not row['match']:mismatches.append(row)
                time.sleep(.001)
            result={'utc':now(),'pid':proof['pid'],'read_only':True,'samples':len(samples),
                'mismatches':mismatches,'observations':samples[:40],'non_atomic_sampling':True}
            record('runtime-user-context-samples.json',result)
            print(json.dumps(result));return
        for attempt in range(200 if '--kernel' in sys.argv else 1):
            buffer=C.create_string_buffer(512);done=C.c_size_t()
            assert api.ReadProcessMemory(h,address,buffer,512,C.byref(done)) and done.value==512
            raw=buffer.raw;assert 240<=struct.unpack_from('<Q',raw,40)[0]-address<=488
            fs_base=struct.unpack_from('<I',raw,348)[0];selector=struct.unpack_from('<H',raw,262)[0]
            if selector&3==0 and 0x80000000<=fs_base<0x90000000:break
            if '--kernel' in sys.argv:time.sleep(0.01)
        cr0=struct.unpack_from('<I',raw,396)[0];cs_base=struct.unpack_from('<I',raw,252)[0]
        pc=struct.unpack_from('<I',raw,68)[0]
        result={'observed_utc':now(),'pid':proof['pid'],'read_only':True,'cr0':hex(cr0),
            'paging_enabled':bool(cr0&0x80000000),'cache_disable':bool(cr0&0x40000000),
            'not_write_through':bool(cr0&0x20000000),'pc':hex(pc),'cs_base':hex(cs_base),
            'cs_selector':hex(selector),'fs_base':hex(fs_base),
            'kernel_base_hint':hex(fs_base-symbols('ntoskrnl.exe')['KiInitialPCR']['rva']) if selector&3==0 and 0x80000000<=fs_base<0x90000000 else None,
            'linear_pc':hex((pc+cs_base)&0xffffffff),'flags':hex(struct.unpack_from('<I',raw,400)[0]),
            'registers':{name:hex(value) for name,value in zip(['eax','ecx','edx','ebx','esp','ebp','esi','edi'],struct.unpack_from('<8I',raw))},
            'layout_source':'https://raw.githubusercontent.com/86Box/86Box/v6.0/src/cpu/cpu.h'}
    finally:api.CloseHandle(h)
    record('runtime-cpu-control.json',result);print(json.dumps(result),flush=True)

if __name__=='__main__':main()
