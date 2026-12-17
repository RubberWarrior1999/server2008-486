"""Exact local Vista PDB layouts for read-only thread/module diagnosis."""
import ctypes as C
from ctypes import wintypes as W
import json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN,sha256,utc_now
import vista_symbols as vs
import pefile
RUN=PLAN/'ejecuciones/20261128-I486-advanced-first'

def load():
    path=RUN/'vista-wait-types.json'
    if path.exists():return json.loads(path.read_text())
    evidence=json.loads((PLAN/'implementacion/informes/etapa3-simbolos-kernel.json').read_text())
    assert sha256(vs.KERNEL.read_bytes())==vs.KERNEL_SHA
    assert sha256((vs.SOURCES/'ntkrnlmp.pdb').read_bytes())==evidence['pdb_sha256']
    api=C.WinDLL('kernel32',use_last_error=True);dbg=C.WinDLL('C:\\Windows\\System32\\dbghelp.dll',use_last_error=True)
    api.GetCurrentProcess.restype=W.HANDLE;handle=api.GetCurrentProcess();api.LocalFree.argtypes=[C.c_void_p]
    dbg.SymInitializeW.argtypes=[W.HANDLE,W.LPCWSTR,W.BOOL];dbg.SymInitializeW.restype=W.BOOL
    dbg.SymLoadModuleExW.argtypes=[W.HANDLE,W.HANDLE,W.LPCWSTR,W.LPCWSTR,C.c_ulonglong,W.DWORD,C.c_void_p,W.DWORD];dbg.SymLoadModuleExW.restype=C.c_ulonglong
    dbg.SymGetTypeFromName.argtypes=[W.HANDLE,C.c_ulonglong,C.c_char_p,C.POINTER(vs.SYMBOL_INFO)];dbg.SymGetTypeFromName.restype=W.BOOL
    dbg.SymGetTypeInfo.argtypes=[W.HANDLE,C.c_ulonglong,W.ULONG,C.c_int,C.c_void_p];dbg.SymGetTypeInfo.restype=W.BOOL
    dbg.SymCleanup.argtypes=[W.HANDLE]
    assert dbg.SymInitializeW(handle,str(vs.SOURCES),False)
    report={'generated_utc':utc_now(),'pdb_sha256':evidence['pdb_sha256'],'types':{}}
    try:
        base=dbg.SymLoadModuleExW(handle,None,str(vs.KERNEL),'vista_kernel',0x10000000,pefile.PE(str(vs.KERNEL)).OPTIONAL_HEADER.SizeOfImage,None,0);assert base
        def query(tid,kind,ctype=W.ULONG):
            value=ctype();assert dbg.SymGetTypeInfo(handle,base,tid,kind,C.byref(value));return value.value
        for name in ['_ETHREAD','_KTHREAD','_PEB','_PEB_LDR_DATA','_LDR_DATA_TABLE_ENTRY','_KTRAP_FRAME']:
            storage=C.create_string_buffer(C.sizeof(vs.SYMBOL_INFO)+1024);symbol=C.cast(storage,C.POINTER(vs.SYMBOL_INFO))
            symbol.contents.SizeOfStruct=C.sizeof(vs.SYMBOL_INFO);symbol.contents.MaxNameLen=1024
            if not dbg.SymGetTypeFromName(handle,base,name.encode(),symbol):
                report['types'][name]={'error':C.get_last_error()};continue
            tid=symbol.contents.TypeIndex;count=query(tid,13);children=(W.ULONG*(count+2))();children[0]=count
            assert dbg.SymGetTypeInfo(handle,base,tid,7,children)
            members={}
            for child in list(children)[2:]:
                pointer=query(child,1,C.c_void_p);label=C.wstring_at(pointer);api.LocalFree(pointer)
                try:members[label]=query(child,10)
                except AssertionError:pass
            report['types'][name]={'bytes':query(tid,2,C.c_ulonglong),'members':members}
    finally:dbg.SymCleanup(handle)
    path.write_text(json.dumps(report,indent=2),encoding='utf-8');return report

if __name__=='__main__':print(json.dumps(load()))
