"""Exact Microsoft PDB identities; local DbgHelp only, no debugger attachment."""
from common import *
import ctypes as C
from ctypes import wintypes as W
import urllib.request, uuid
import pefile

class SYMBOL_INFO(C.Structure):
    _fields_=[('SizeOfStruct',W.ULONG),('TypeIndex',W.ULONG),('Reserved',C.c_ulonglong*2),
        ('Index',W.ULONG),('Size',W.ULONG),('ModBase',C.c_ulonglong),('Flags',W.ULONG),
        ('Value',C.c_ulonglong),('Address',C.c_ulonglong),('Register',W.ULONG),
        ('Scope',W.ULONG),('Tag',W.ULONG),('NameLen',W.ULONG),('MaxNameLen',W.ULONG),('Name',C.c_char*1)]

def pdb_metadata(data):
    assert data.startswith(b'Microsoft C/C++ MSF 7.00')
    page,_,_,directory_bytes,_,block_map=struct.unpack_from('<6I',data,32)
    count=(directory_bytes+page-1)//page
    blocks=struct.unpack_from('<'+'I'*count,data,block_map*page)
    directory=b''.join(data[b*page:(b+1)*page] for b in blocks)[:directory_bytes]
    streams=struct.unpack_from('<I',directory)[0]
    sizes=struct.unpack_from('<'+'I'*streams,directory,4)
    cursor=4+streams*4
    info=None;dbi=None
    for index,size in enumerate(sizes):
        n=0 if size==0xffffffff else (size+page-1)//page
        pages=struct.unpack_from('<'+'I'*n,directory,cursor);cursor+=n*4
        if index==1:
            info=b''.join(data[b*page:(b+1)*page] for b in pages)[:size]
        if index==3:
            dbi=b''.join(data[b*page:(b+1)*page] for b in pages)[:size]
            break
    assert info and dbi and dbi[:4]==b'\xff'*4
    # Microsoft's public PDB has Info age 5 and DBI age 2 for this kernel.
    # DBI records the image's link age; retain both in the evidence below.
    return {'guid':str(uuid.UUID(bytes_le=info[12:28])),
            'info_age':struct.unpack_from('<I',info,8)[0],
            'dbi_age':struct.unpack_from('<I',dbi,8)[0]}

def pdb_identity(data):
    metadata=pdb_metadata(data)
    assert metadata['info_age']>=metadata['dbi_age']
    return uuid.UUID(metadata['guid']),metadata['dbi_age']

def collect(name,source_path=None):
    source_file=Path(source_path).resolve() if source_path else SOURCES/name
    raw=source_file.read_bytes() if source_path else pinned(name);pe=pefile.PE(data=raw)
    d=next(d for d in pe.DIRECTORY_ENTRY_DEBUG if pe.get_data(d.struct.AddressOfRawData,4)==b'RSDS')
    cv=pe.get_data(d.struct.AddressOfRawData,d.struct.SizeOfData)
    guid=uuid.UUID(bytes_le=cv[4:20]);age=struct.unpack_from('<I',cv,20)[0]
    pdb_name=cv[24:].split(b'\0')[0].decode('ascii').replace('\\','/').split('/')[-1]
    assert pdb_name.endswith('.pdb') and '/' not in pdb_name
    folder=SOURCES/'symbols'/(guid.hex.upper()+f'{age:X}');folder.mkdir(parents=True,exist_ok=True)
    path=folder/pdb_name
    url=f'https://msdl.microsoft.com/download/symbols/{pdb_name}/{guid.hex.upper()}{age:X}/{pdb_name}'
    if not path.exists():
        existing=next((p for p in (WORKSPACE/'windows7-overdrive-acpi/tools/symbols').rglob(pdb_name)
                       if pdb_identity(p.read_bytes())==(guid,age)),None)
        if existing:
            path.write_bytes(existing.read_bytes())
        else:
            with urllib.request.urlopen(url,timeout=45) as response: data=response.read(50*1024*1024+1)
            assert len(data)<=50*1024*1024 and pdb_identity(data)==(guid,age)
            path.write_bytes(data)
    assert pdb_identity(path.read_bytes())==(guid,age)
    dbg=C.WinDLL('C:\\Windows\\System32\\dbghelp.dll',use_last_error=True)
    api=C.WinDLL('kernel32',use_last_error=True)
    api.GetCurrentProcess.restype=W.HANDLE
    api.LocalFree.argtypes=[C.c_void_p];api.LocalFree.restype=C.c_void_p
    h=api.GetCurrentProcess()
    dbg.SymInitializeW.argtypes=[W.HANDLE,W.LPCWSTR,W.BOOL];dbg.SymInitializeW.restype=W.BOOL
    dbg.SymSetOptions.argtypes=[W.DWORD];dbg.SymSetOptions.restype=W.DWORD
    dbg.SymLoadModuleExW.argtypes=[W.HANDLE,W.HANDLE,W.LPCWSTR,W.LPCWSTR,C.c_ulonglong,W.DWORD,C.c_void_p,W.DWORD]
    dbg.SymLoadModuleExW.restype=C.c_ulonglong
    dbg.SymGetTypeFromName.argtypes=[W.HANDLE,C.c_ulonglong,C.c_char_p,C.POINTER(SYMBOL_INFO)]
    dbg.SymGetTypeFromName.restype=W.BOOL
    dbg.SymGetTypeInfo.argtypes=[W.HANDLE,C.c_ulonglong,W.ULONG,C.c_int,C.c_void_p];dbg.SymGetTypeInfo.restype=W.BOOL
    dbg.SymCleanup.argtypes=[W.HANDLE]
    dbg.SymSetOptions(0x2|0x400|0x80000) # exact symbols, fail critical errors, undecorate
    assert dbg.SymInitializeW(h,str(folder),False)
    try:
        base=dbg.SymLoadModuleExW(h,None,str(source_file),'target',0x10000000,pe.OPTIONAL_HEADER.SizeOfImage,None,0)
        if not base: raise C.WinError(C.get_last_error())
        syms={}
        cbtype=C.WINFUNCTYPE(W.BOOL,C.POINTER(SYMBOL_INFO),W.ULONG,C.c_void_p)
        def save(ptr,size,user):
            s=ptr.contents
            if base<=s.Address<base+pe.OPTIONAL_HEADER.SizeOfImage:
                label=C.string_at(C.addressof(s)+SYMBOL_INFO.Name.offset,s.NameLen).decode('utf-8','replace')
                syms[label]={'rva':s.Address-base,'size':s.Size,'tag':s.Tag}
            return True
        cb=cbtype(save)
        dbg.SymEnumSymbols.argtypes=[W.HANDLE,C.c_ulonglong,C.c_char_p,cbtype,C.c_void_p];dbg.SymEnumSymbols.restype=W.BOOL
        assert dbg.SymEnumSymbols(h,base,b'*',cb,None)
        def query(tid,kind,ctype=W.ULONG):
            v=ctype()
            if not dbg.SymGetTypeInfo(h,base,tid,kind,C.byref(v)): raise C.WinError(C.get_last_error())
            return v.value
        types={}
        for typename in (['_KTRAP_FRAME','_MDL','_KPCR','_KPRCB','_CONTEXT','_EXCEPTION_RECORD','_EPROCESS','_KPROCESS','_ETHREAD','_KTHREAD','_CLIENT_ID','_PEB','_PEB_LDR_DATA','_LDR_DATA_TABLE_ENTRY','_MMPTE_TRANSITION','_MMPTE_SOFTWARE','_LOADER_PARAMETER_BLOCK','_DEVICE_OBJECT','_DRIVER_OBJECT','_IRP','_IO_STACK_LOCATION','_KDPC_DATA','_OBJECT_DIRECTORY','_OBJECT_DIRECTORY_ENTRY','_OBJECT_HEADER','_OBJECT_HEADER_NAME_INFO','_ALPC_PORT','_ALPC_COMMUNICATION_INFO','_KALPC_MESSAGE','_TOKEN','_SID_AND_ATTRIBUTES','_RTL_USER_PROCESS_PARAMETERS'] if name=='ntoskrnl.exe' else ['_NDIS_MINIPORT_BLOCK','_NDIS_TIMER','_ULONG_REFERENCE','_REFERENCE','_WORK_QUEUE_ITEM','_KTIMER','_KDPC','_DISPATCHER_HEADER'] if name=='ndis.sys' else []):
            storage=C.create_string_buffer(C.sizeof(SYMBOL_INFO)+1024)
            s=C.cast(storage,C.POINTER(SYMBOL_INFO));s.contents.SizeOfStruct=C.sizeof(SYMBOL_INFO);s.contents.MaxNameLen=1024
            if not dbg.SymGetTypeFromName(h,base,typename.encode(),s): raise C.WinError(C.get_last_error())
            tid=s.contents.TypeIndex;count=query(tid,13)
            children=(W.ULONG*(count+2))();children[0]=count
            assert dbg.SymGetTypeInfo(h,base,tid,7,children)
            members={}
            for child in list(children)[2:]:
                ptr=query(child,1,C.c_void_p);label=C.wstring_at(ptr);api.LocalFree(ptr)
                try: members[label]={'offset':query(child,10)}
                except OSError: pass
                if label in members and typename=='_NDIS_MINIPORT_BLOCK' and label in ['Ref','ShortRef','WakeUpDpcTimer','MediaDisconnectTimer','RestoreStackTimer','MiniportDpcWorkItem']:
                    try:
                        member_type=query(child,4);ptr=query(member_type,1,C.c_void_p)
                        members[label]['type_name']=C.wstring_at(ptr);api.LocalFree(ptr)
                        members[label]['type_bytes']=query(member_type,2,C.c_ulonglong)
                    except OSError:pass
                if label in members and typename.startswith('_MMPTE_'):
                    try:members[label]['bit_position']=query(child,14)
                    except OSError:pass
            types[typename]={'bytes':query(tid,2,C.c_ulonglong),'members':members}
        result={'generated_utc':now(),'source_sha256':sha(raw),'pdb_url':url,'pdb_guid':str(guid),
            'pdb_age':age,'pdb_sha256':sha(path.read_bytes()),'pdb_identity_verified':True,
            'pdb_stream_identity':pdb_metadata(path.read_bytes()),
            'pdb_matching_rule_source':'https://github.com/microsoft/microsoft-pdb/blob/master/PDB/dbi/pdb.cpp#L783-L817',
            'symbols':syms,'types':types,'debugger_attached':False}
        report('symbols-'+name+'.json',result)
        print(json.dumps({'component':name,'symbols':len(syms),'types':len(types),'pdb_identity_verified':True}),flush=True)
    finally: dbg.SymCleanup(h)

if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--private-image':
        source=Path(sys.argv[3]).resolve();assert source.is_relative_to(ROOT.resolve())
        collect(sys.argv[2],source)
    else:
        for name in sys.argv[1:] or ['ntoskrnl.exe','halacpi.dll','winload.exe','ntdll.dll','ci.dll']: collect(name)
