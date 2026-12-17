"""Read-only early boot RAM search, without depending on initialized ACPI."""
from prepare_media import *
import ctypes as C
from ctypes import wintypes as W

def main():
    proof=json.loads((ROOT/'trial-process.json').read_text());k=C.WinDLL('kernel32',use_last_error=True)
    class MBI(C.Structure):
        _fields_=[('base',C.c_void_p),('allocation',C.c_void_p),('allocation_protect',W.DWORD),('partition',W.WORD),('size',C.c_size_t),('state',W.DWORD),('protect',W.DWORD),('kind',W.DWORD)]
    k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE
    k.VirtualQueryEx.argtypes=[W.HANDLE,C.c_void_p,C.POINTER(MBI),C.c_size_t];k.VirtualQueryEx.restype=C.c_size_t
    k.ReadProcessMemory.argtypes=[W.HANDLE,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t)];k.CloseHandle.argtypes=[W.HANDLE]
    h=k.OpenProcess(0x410,False,proof['pid']);assert h;address=0;found=[]
    try:
        while address<0x7fffffffffff:
            info=MBI()
            if not k.VirtualQueryEx(h,address,C.byref(info),C.sizeof(info)):break
            base=info.base or 0
            if info.state==0x1000 and info.protect&255 in (4,0x40) and 64*1024*1024<=info.size<=1024*1024*1024:
                print(json.dumps({'region':hex(base),'bytes':info.size}),flush=True)
                for offset in (0,16,4096,4112):
                    for pc in (0x7c00,0x8092):
                        tiny=C.create_string_buffer(16);done=C.c_size_t()
                        if k.ReadProcessMemory(h,base+offset+pc,tiny,16,C.byref(done)) and done.value==16:
                            found.append({'region':hex(base),'offset':offset,'pc':hex(pc),'code':tiny.raw.hex()})
            address=base+info.size
    finally:k.CloseHandle(h)
    report('early-boot-ram.json',{'pid':proof['pid'],'read_only':True,'candidates':found});print(json.dumps(found))

if __name__=='__main__':main()
