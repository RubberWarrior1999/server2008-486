"""Offline symbol enumeration, with optional exact Microsoft PDB recovery.

DbgHelp reads a PE/PDB in the current tool process; no debugger attachment.
"""
import ctypes as C,struct,uuid,urllib.request
from ctypes import wintypes as W
from common import *
import vista_symbols as vs
import build_stage4 as stage4
import hal_486_tlb_candidate as hal
import pefile

OUT=PLAN/'evidencias'/'etapa5-simbolos.json'


def enumerate_image(path):
    pe=pefile.PE(data=path.read_bytes())
    debug=next(d for d in pe.DIRECTORY_ENTRY_DEBUG if pe.get_data(d.struct.AddressOfRawData,4)==b'RSDS')
    rsds=pe.get_data(debug.struct.AddressOfRawData,debug.struct.SizeOfData)
    guid=uuid.UUID(bytes_le=rsds[4:20]);age=struct.unpack_from('<I',rsds,20)[0]
    name=rsds[24:].split(b'\0')[0].decode();pdb=vs.SOURCES/name
    url=f'https://msdl.microsoft.com/download/symbols/{name}/{guid.hex.upper()}{age:X}/{name}'
    if not pdb.exists():
        folder=PLAN/'fuentes-etapa5';folder.mkdir(exist_ok=True);pdb=folder/name
        if not pdb.exists():
            with urllib.request.urlopen(url,timeout=40) as stream:raw=stream.read(12*1024*1024+1)
            if len(raw)>12*1024*1024 or not raw.startswith(b'Microsoft C/C++ MSF 7.00'):raise ValueError('Invalid PDB')
            pdb.write_bytes(raw)
    dbg=C.WinDLL('C:\\Windows\\System32\\dbghelp.dll',use_last_error=True)
    api=C.WinDLL('kernel32',use_last_error=True);api.GetCurrentProcess.restype=W.HANDLE;handle=api.GetCurrentProcess()
    dbg.SymInitializeW.argtypes=[W.HANDLE,W.LPCWSTR,W.BOOL];dbg.SymInitializeW.restype=W.BOOL
    dbg.SymSetOptions.argtypes=[W.DWORD];dbg.SymSetOptions(0x2|0x400|0x80000)
    dbg.SymLoadModuleExW.argtypes=[W.HANDLE,W.HANDLE,W.LPCWSTR,W.LPCWSTR,C.c_ulonglong,W.DWORD,C.c_void_p,W.DWORD]
    dbg.SymLoadModuleExW.restype=C.c_ulonglong
    dbg.SymCleanup.argtypes=[W.HANDLE]
    if not dbg.SymInitializeW(handle,str(pdb.parent),False):raise C.WinError(C.get_last_error())
    try:
        base=dbg.SymLoadModuleExW(handle,None,str(path),'component',0x10000000,pe.OPTIONAL_HEADER.SizeOfImage,None,0)
        if not base:raise C.WinError(C.get_last_error())
        cbtype=C.WINFUNCTYPE(W.BOOL,C.POINTER(vs.SYMBOL_INFO),W.ULONG,C.c_void_p);symbols={}
        def collect(ptr,size,user):
            s=ptr.contents
            name=C.string_at(C.addressof(s)+vs.SYMBOL_INFO.Name.offset,s.NameLen).decode('utf-8','replace')
            if base<=s.Address<base+pe.OPTIONAL_HEADER.SizeOfImage:symbols[name]={'rva':s.Address-base,'size':s.Size}
            return True
        callback=cbtype(collect)
        dbg.SymEnumSymbols.argtypes=[W.HANDLE,C.c_ulonglong,C.c_char_p,cbtype,C.c_void_p];dbg.SymEnumSymbols.restype=W.BOOL
        if not dbg.SymEnumSymbols(handle,base,b'*',callback,None):raise C.WinError(C.get_last_error())
        return {'source_path':str(path),'source_sha256':sha256(path.read_bytes()),'pdb_sha256':sha256(pdb.read_bytes()),
            'pdb_url':url,'pdb_guid':str(guid),'pdb_age':age,'symbols':symbols}
    finally:dbg.SymCleanup(handle)


def main():
    result={}
    for name,path in [('kernel',vs.KERNEL),('hal',hal.SOURCE),('winload',stage4.WINLOAD)]:
        result[name]=enumerate_image(path)
        selected={n:hex(v['rva']) for n,v in result[name]['symbols'].items() if any(k in n.lower() for k in
            ['pae','frequency','mhz','feature','calibrat','beep','performancecounter','physicaladdress'])}
        print(json.dumps({'component':name,'symbols':len(result[name]['symbols']),'selected':selected}),flush=True)
    OUT.write_text(json.dumps({'generated_utc':utc_now(),'components':result,'debugger_attached':False},indent=2)+'\n',encoding='utf-8')


if __name__=='__main__':main()
