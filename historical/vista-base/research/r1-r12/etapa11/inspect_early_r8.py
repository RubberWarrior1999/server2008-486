"""Read-only CPU segments and early code identity for the owned r8 process."""
from pathlib import Path
import ctypes as C
from ctypes import wintypes as W
import json,struct,sys,time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import utc_now
from kernel_progress import RUN,snapshot
from capstone import Cs,CS_ARCH_X86,CS_MODE_16,CS_MODE_32
from collections import Counter

data,proof=snapshot('r8')
api=C.WinDLL('kernel32',use_last_error=True)
class Module(C.Structure):
    _fields_=[('size',W.DWORD),('id',W.DWORD),('pid',W.DWORD),('globalrefs',W.DWORD),('refs',W.DWORD),
              ('base',C.c_void_p),('length',W.DWORD),('handle',W.HMODULE),('name',W.WCHAR*256),('path',W.WCHAR*260)]
api.CreateToolhelp32Snapshot.argtypes=[W.DWORD,W.DWORD];api.CreateToolhelp32Snapshot.restype=W.HANDLE
api.Module32FirstW.argtypes=[W.HANDLE,C.POINTER(Module)]
api.Module32NextW.argtypes=[W.HANDLE,C.POINTER(Module)]
api.CloseHandle.argtypes=[W.HANDLE]
api.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];api.OpenProcess.restype=W.HANDLE
api.ReadProcessMemory.argtypes=[W.HANDLE,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t)]
modules=api.CreateToolhelp32Snapshot(0x18,proof['pid']);m=Module();m.size=C.sizeof(m);base=None
try:
    present=api.Module32FirstW(modules,C.byref(m))
    while present:
        if Path(m.path).resolve()==Path(proof['executable']).resolve():base=m.base;break
        present=api.Module32NextW(modules,C.byref(m))
finally:api.CloseHandle(modules)
assert base
h=api.OpenProcess(0x410,False,proof['pid']);assert h
samples=[]
try:
    for _ in range(30):
        b=C.create_string_buffer(512);n=C.c_size_t();address=base+0x45070c0
        assert api.ReadProcessMemory(h,address,b,512,C.byref(n)) and n.value==512
        raw=b.raw;delta=struct.unpack_from('<Q',raw,40)[0]-address
        # The retained interpreter build uses old_npxc rather than new dynarec
        # FP-control fields: cpu.h places seg_cs at 252, seg_ds at 276.
        assert delta in [252+24*k for k in range(6)],hex(delta)
        segments={}
        for k,name in enumerate(['cs','ds','es','ss','fs','gs']):
            off=252+24*k
            sb,limit=struct.unpack_from('<II',raw,off);access,ar,sel=struct.unpack_from('<BBH',raw,off+8)
            segments[name]={'base':hex(sb),'limit':hex(limit),'access':hex(access),'ar':hex(ar),'selector':hex(sel)}
        pc,oldpc,op32=struct.unpack_from('<III',raw,68)
        linear=int(segments['cs']['base'],16)+pc
        blob=data[linear:linear+64] if linear<len(data) else b''
        mode=CS_MODE_32 if int(segments['cs']['ar'],16)&0x40 else CS_MODE_16
        decoded=[{'address':hex(x.address),'asm':x.mnemonic+' '+x.op_str} for x in Cs(CS_ARCH_X86,mode).disasm(blob,linear)]
        samples.append({'pc':hex(pc),'linear_pc':hex(linear),'op32':hex(op32),'segments':segments,
            'registers':{k:hex(v) for k,v in zip(['eax','ecx','edx','ebx','esp','ebp','esi','edi'],struct.unpack_from('<8I',raw))},
            'cr0':hex(struct.unpack_from('<I',raw,396)[0]),'code':blob.hex(),'instructions':decoded})
        time.sleep(.01)
finally:api.CloseHandle(h)
report={'observed_utc':utc_now(),'read_only':True,'pid':proof['pid'],'samples':samples}
(RUN/'r8-early-code.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
print(json.dumps({'pcs':Counter(s['linear_pc'] for s in samples).most_common(8),'sample':samples[0]}))
