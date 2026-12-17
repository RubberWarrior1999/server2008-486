"""Read exact Microsoft public symbols; no debugger attachment or image execution."""
import ctypes as C
from ctypes import wintypes as W
import struct
import uuid
import urllib.request
from common import *
import pefile

SOURCES=PLAN/'fuentes-etapa3'
KERNEL=SOURCES/'ntoskrnl-6.0.6002.18005-x86.exe'
KERNEL_SHA='45c9cb0604b9da7ba15e8824ff4b446064ab40ffa8412679a49ec16eaf36f7fc'
KERNEL_URL='https://msdl.microsoft.com/download/symbols/ntoskrnl.exe/49E019963ab000/ntoskrnl.exe'


class SYMBOL_INFO(C.Structure):
    _fields_=[('SizeOfStruct',W.ULONG),('TypeIndex',W.ULONG),('Reserved',C.c_ulonglong*2),
        ('Index',W.ULONG),('Size',W.ULONG),('ModBase',C.c_ulonglong),('Flags',W.ULONG),
        ('Value',C.c_ulonglong),('Address',C.c_ulonglong),('Register',W.ULONG),
        ('Scope',W.ULONG),('Tag',W.ULONG),('NameLen',W.ULONG),('MaxNameLen',W.ULONG),('Name',C.c_char*1)]


def main():
    is_hal='--hal' in sys.argv
    if is_hal:
        import hal_486_tlb_candidate as hal
        image_file,expected_sha=hal.SOURCE,hal.SOURCE_SHA
    else:image_file,expected_sha=KERNEL,KERNEL_SHA
    raw=image_file.read_bytes()
    if sha256(raw)!=expected_sha:raise ValueError('Pinned Microsoft component required')
    pe=pefile.PE(data=raw)
    debug=next(d for d in pe.DIRECTORY_ENTRY_DEBUG if pe.get_data(d.struct.AddressOfRawData,4)==b'RSDS')
    rsds=pe.get_data(debug.struct.AddressOfRawData,debug.struct.SizeOfData)
    guid=uuid.UUID(bytes_le=rsds[4:20]);age=struct.unpack_from('<I',rsds,20)[0]
    name=rsds[24:].split(b'\0')[0].decode('ascii')
    if name!=('halacpi.pdb' if is_hal else 'ntkrnlmp.pdb'):raise ValueError('Unexpected PDB name')
    url=f'https://msdl.microsoft.com/download/symbols/{name}/{guid.hex.upper()}{age:X}/{name}'
    pdb=SOURCES/name
    if not pdb.exists():
        with urllib.request.urlopen(url,timeout=40) as response:data=response.read(12*1024*1024+1)
        if len(data)>12*1024*1024 or not data.startswith(b'Microsoft C/C++ MSF 7.00'):
            raise ValueError('Invalid/oversized PDB')
        pdb.write_bytes(data)
    dbg=C.WinDLL('C:\\Windows\\System32\\dbghelp.dll',use_last_error=True)
    api=C.WinDLL('kernel32',use_last_error=True)
    api.GetCurrentProcess.restype=W.HANDLE
    api.LocalFree.argtypes=[C.c_void_p];api.LocalFree.restype=C.c_void_p
    handle=api.GetCurrentProcess()
    dbg.SymInitializeW.argtypes=[W.HANDLE,W.LPCWSTR,W.BOOL];dbg.SymInitializeW.restype=W.BOOL
    dbg.SymSetOptions.argtypes=[W.DWORD];dbg.SymSetOptions.restype=W.DWORD
    dbg.SymLoadModuleExW.argtypes=[W.HANDLE,W.HANDLE,W.LPCWSTR,W.LPCWSTR,C.c_ulonglong,W.DWORD,C.c_void_p,W.DWORD]
    dbg.SymLoadModuleExW.restype=C.c_ulonglong
    dbg.SymFromName.argtypes=[W.HANDLE,C.c_char_p,C.POINTER(SYMBOL_INFO)];dbg.SymFromName.restype=W.BOOL
    dbg.SymGetTypeFromName.argtypes=[W.HANDLE,C.c_ulonglong,C.c_char_p,C.POINTER(SYMBOL_INFO)];dbg.SymGetTypeFromName.restype=W.BOOL
    dbg.SymGetTypeInfo.argtypes=[W.HANDLE,C.c_ulonglong,W.ULONG,C.c_int,C.c_void_p];dbg.SymGetTypeInfo.restype=W.BOOL
    dbg.SymCleanup.argtypes=[W.HANDLE]
    dbg.SymSetOptions(0x2|0x400|0x80000)
    if not dbg.SymInitializeW(handle,str(SOURCES),False):raise C.WinError(C.get_last_error())
    def buffer():
        storage=C.create_string_buffer(C.sizeof(SYMBOL_INFO)+1024)
        symbol=C.cast(storage,C.POINTER(SYMBOL_INFO));symbol.contents.SizeOfStruct=C.sizeof(SYMBOL_INFO);symbol.contents.MaxNameLen=1024
        return storage,symbol
    try:
        base=dbg.SymLoadModuleExW(handle,None,str(image_file),'vista_kernel',0x10000000,pe.OPTIONAL_HEADER.SizeOfImage,None,0)
        if not base:raise C.WinError(C.get_last_error())
        names=['KiTrap06','KiTrap0D','KiTrap0E','KiExceptionExit','KiServiceExit','KiSystemStartup',
            'KiInitializeKernel','KiInitializeMachineType','KeNumberProcessors','KeFeatureBits',
            'KiFlushEntireTb','KeFlushEntireTb','KiFlushSingleTb','RtlUnwind','_except_handler3',
            'ProbeForRead','IoAllocateMdl','MmProbeAndLockPages','MmMapLockedPagesSpecifyCache',
            'MmUnmapLockedPages','MmUnlockPages','IoFreeMdl','MmUserProbeAddress','NtContinue']
        if is_hal:
            names=['KeQueryPerformanceCounter','KeStallExecutionProcessor','HalpPmTimerTickCountStall',
                   'HalpWasteTime','HalpRead8254','HalpInitializeClock','HalpPerformanceCounter',
                   'HalpLast8254Time','HalpCurrentTimeIncrement']
        symbols={}
        for name_to_find in names:
            storage,symbol=buffer()
            if dbg.SymFromName(handle,('vista_kernel!'+name_to_find).encode(),symbol):
                symbols[name_to_find]={'rva':symbol.contents.Address-base,'size':symbol.contents.Size}
        def query(tid,kind,ctype=W.ULONG):
            value=ctype()
            if not dbg.SymGetTypeInfo(handle,base,tid,kind,C.byref(value)):raise C.WinError(C.get_last_error())
            return value.value
        types={}
        for typename in ([] if is_hal else ['_KTRAP_FRAME','_CONTEXT','_KPCR','_KPRCB','_KTHREAD','_EXCEPTION_RECORD','_MDL']):
            storage,symbol=buffer()
            if not dbg.SymGetTypeFromName(handle,base,typename.encode(),symbol):
                types[typename]={'missing':True};continue
            tid=symbol.contents.TypeIndex;count=query(tid,13)
            children=(W.ULONG*(count+2))();children[0]=count
            if not dbg.SymGetTypeInfo(handle,base,tid,7,children):raise C.WinError(C.get_last_error())
            members={}
            for child in list(children)[2:]:
                pointer=query(child,1,C.c_void_p);member=C.wstring_at(pointer);api.LocalFree(pointer)
                try:members[member]={'offset':query(child,10),'type_id':query(child,4)}
                except OSError:pass
            types[typename]={'bytes':query(tid,2,C.c_ulonglong),'members':members}
        all_symbols={}
        if is_hal:
            callback_type=C.WINFUNCTYPE(W.BOOL,C.POINTER(SYMBOL_INFO),W.ULONG,C.c_void_p)
            def collect(ptr,size,user):
                symbol=ptr.contents
                label=C.string_at(C.addressof(symbol)+SYMBOL_INFO.Name.offset,symbol.NameLen).decode('utf-8','replace')
                if base<=symbol.Address<base+pe.OPTIONAL_HEADER.SizeOfImage:
                    all_symbols[label]={'rva':symbol.Address-base,'size':symbol.Size}
                return True
            callback=callback_type(collect)
            dbg.SymEnumSymbols.argtypes=[W.HANDLE,C.c_ulonglong,C.c_char_p,callback_type,C.c_void_p]
            dbg.SymEnumSymbols.restype=W.BOOL
            if not dbg.SymEnumSymbols(handle,base,b'*',callback,None):raise C.WinError(C.get_last_error())
        result={'generated_utc':utc_now(),'kernel_source_url':None if is_hal else KERNEL_URL,'kernel_sha256':expected_sha,
            'kernel_bytes':len(raw),'pdb_source_url':url,'pdb_guid':str(guid),'pdb_age':age,
            'pdb_sha256':sha256(pdb.read_bytes()),'pdb_bytes':pdb.stat().st_size,
            'symbols':symbols,'types':types,'all_symbols':all_symbols,'debugger_attached':False,'image_executed':False}
        write_json('etapa3-simbolos-hal.json' if is_hal else 'etapa3-simbolos-kernel.json',result)
        print(json.dumps({'component':'hal' if is_hal else 'kernel','image_bytes':len(raw),'pdb_bytes':pdb.stat().st_size,
            'symbols':symbols,'enumerated_symbols':len(all_symbols)}))
    finally:dbg.SymCleanup(handle)


if __name__=='__main__':main()
