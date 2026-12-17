"""Read-only Vista process/module progress, using its exact local PDB types."""
import argparse
import ctypes as C
from ctypes import wintypes as W
from datetime import datetime,timezone
import json
from pathlib import Path
import struct
import sys
from collections import Counter
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN,sha256,utc_now
import vista_symbols as vs
import pefile

RUN=PLAN/'ejecuciones/20261128-I486-advanced-first'


def types():
    dest=RUN/'vista-process-types.json'
    if dest.exists():
        retained=json.loads(dest.read_text())
        if '_KPROCESS' in retained['types']:return retained
    evidence=json.loads((PLAN/'implementacion/informes/etapa3-simbolos-kernel.json').read_text())
    assert sha256(vs.KERNEL.read_bytes())==vs.KERNEL_SHA
    assert sha256((vs.SOURCES/'ntkrnlmp.pdb').read_bytes())==evidence['pdb_sha256']
    api=C.WinDLL('kernel32',use_last_error=True);dbg=C.WinDLL('C:\\Windows\\System32\\dbghelp.dll',use_last_error=True)
    api.GetCurrentProcess.restype=W.HANDLE;handle=api.GetCurrentProcess()
    api.LocalFree.argtypes=[C.c_void_p]
    dbg.SymInitializeW.argtypes=[W.HANDLE,W.LPCWSTR,W.BOOL];dbg.SymInitializeW.restype=W.BOOL
    dbg.SymLoadModuleExW.argtypes=[W.HANDLE,W.HANDLE,W.LPCWSTR,W.LPCWSTR,C.c_ulonglong,W.DWORD,C.c_void_p,W.DWORD];dbg.SymLoadModuleExW.restype=C.c_ulonglong
    dbg.SymGetTypeFromName.argtypes=[W.HANDLE,C.c_ulonglong,C.c_char_p,C.POINTER(vs.SYMBOL_INFO)];dbg.SymGetTypeFromName.restype=W.BOOL
    dbg.SymGetTypeInfo.argtypes=[W.HANDLE,C.c_ulonglong,W.ULONG,C.c_int,C.c_void_p];dbg.SymGetTypeInfo.restype=W.BOOL
    dbg.SymCleanup.argtypes=[W.HANDLE]
    assert dbg.SymInitializeW(handle,str(vs.SOURCES),False)
    result={'pdb_sha256':evidence['pdb_sha256'],'types':{}}
    try:
        base=dbg.SymLoadModuleExW(handle,None,str(vs.KERNEL),'vista_kernel',0x10000000,pefile.PE(str(vs.KERNEL)).OPTIONAL_HEADER.SizeOfImage,None,0)
        assert base
        def query(tid,kind,ctype=W.ULONG):
            value=ctype();assert dbg.SymGetTypeInfo(handle,base,tid,kind,C.byref(value));return value.value
        for name in ['_EPROCESS','_KPROCESS']:
            storage=C.create_string_buffer(C.sizeof(vs.SYMBOL_INFO)+1024)
            symbol=C.cast(storage,C.POINTER(vs.SYMBOL_INFO));symbol.contents.SizeOfStruct=C.sizeof(vs.SYMBOL_INFO);symbol.contents.MaxNameLen=1024
            assert dbg.SymGetTypeFromName(handle,base,name.encode(),symbol)
            tid=symbol.contents.TypeIndex;count=query(tid,13)
            children=(W.ULONG*(count+2))();children[0]=count
            assert dbg.SymGetTypeInfo(handle,base,tid,7,children)
            members={}
            for child in list(children)[2:]:
                pointer=query(child,1,C.c_void_p);label=C.wstring_at(pointer);api.LocalFree(pointer)
                try:members[label]=query(child,10)
                except AssertionError:pass
            result['types'][name]={'bytes':query(tid,2,C.c_ulonglong),'members':members}
    finally:dbg.SymCleanup(handle)
    dest.write_text(json.dumps(result,indent=2),encoding='utf-8')
    return result


def snapshot(revision):
    proof=json.loads((RUN/f'{revision}-process-identity.json').read_text(encoding='utf-8-sig'))
    metadata=json.loads((RUN/f'{revision}-loaded-images.json').read_text())
    assert len(metadata['guest_ram_candidates'])==1
    address=int(metadata['guest_ram_candidates'][0]['host_ram_base'],16)
    api=C.WinDLL('kernel32',use_last_error=True)
    api.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];api.OpenProcess.restype=W.HANDLE
    api.ReadProcessMemory.argtypes=[W.HANDLE,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t)]
    api.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)]
    api.GetProcessTimes.argtypes=[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)]
    api.CloseHandle.argtypes=[W.HANDLE]
    handle=api.OpenProcess(0x410,False,proof['pid']);assert handle
    try:
        name,size=C.create_unicode_buffer(4096),W.DWORD(4096)
        assert api.QueryFullProcessImageNameW(handle,0,name,C.byref(size))
        assert Path(name.value).resolve()==Path(proof['executable']).resolve()
        times=[W.FILETIME() for _ in range(4)];assert api.GetProcessTimes(handle,*(C.byref(t) for t in times))
        created=((times[0].dwHighDateTime<<32)|times[0].dwLowDateTime)/1e7-11644473600
        assert abs(created-datetime.fromisoformat(proof['created_utc'].replace('Z','+00:00')).timestamp())<0.01
        memory=C.create_string_buffer(256*1024*1024);count=C.c_size_t()
        assert api.ReadProcessMemory(handle,address,memory,len(memory),C.byref(count)) and count.value==len(memory)
        data=memory.raw;assert data[0x90000:0x90004]==b'FACS'
        return data,proof
    finally:api.CloseHandle(handle)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--revision',choices=['r6','r7','r8','r9','r10','r11'],default='r6');args=parser.parse_args()
    layout=types()['types']
    offsets=layout['_EPROCESS']['members']
    pcb=layout['_KPROCESS']['members']
    data,proof=snapshot(args.revision)
    def pd(offset):
        assert 0<=offset<=len(data)-4
        return struct.unpack_from('<I',data,offset)[0]
    def translate(directory,address):
        entry=pd(directory+(address>>22)*4)
        if not entry&1:return None
        if entry&0x80:return (entry&0xffc00000)+(address&0x3fffff)
        table=entry&0xfffff000
        if table>=len(data):return None
        entry=pd(table+((address>>12)&1023)*4)
        if not entry&1:return None
        result=(entry&0xfffff000)+(address&4095)
        return result if result<len(data) else None
    symbols=json.loads((PLAN/'evidencias/etapa5-simbolos.json').read_text())['components']['kernel']['symbols']
    hal=json.loads((RUN/f'{args.revision}-hal-state.json').read_text())['values']
    base=hal['import_KeQueryInterruptTime']-symbols['KeQueryInterruptTime']['rva']
    kernel=pefile.PE(str(RUN/'nt486krn.direct-cx8-r6.exe'))
    roots=[]
    for directory in range(4096,len(data),4096):
        entry=pd(directory+768*4)
        if entry&1 and entry&0xfffff000==directory:
            location=translate(directory,base+0x5957e)
            if location is not None and data[location:location+6]==kernel.get_data(0x5957e,6):roots.append(directory)
    assert roots
    directory=roots[0]
    def vr(address,length):
        assert 0<=length<=4096
        result=bytearray()
        for at in range(address,address+length):
            physical=translate(directory,at)
            if physical is None:raise ValueError('Unmapped guest address '+hex(at))
            result.append(data[physical])
        return bytes(result)
    def vd(address):return struct.unpack('<I',vr(address,4))[0]
    def walk(head,maximum):
        entry=vd(head);seen=set()
        while entry!=head and entry not in seen and len(seen)<maximum:
            seen.add(entry);yield entry;entry=vd(entry)
    modules=[]
    for entry in walk(base+symbols['PsLoadedModuleList']['rva'],128):
        length=struct.unpack('<H',vr(entry+0x2c,2))[0];pointer=vd(entry+0x30)
        modules.append({'base':vd(entry+0x18),'bytes':vd(entry+0x20),
            'name':vr(pointer,min(length,512)).decode('utf-16-le',errors='replace')})
    processes=[]
    for entry in walk(base+symbols['PsActiveProcessHead']['rva'],128):
        process=entry-offsets['ActiveProcessLinks']
        name=vr(process+offsets['ImageFileName'],16).split(b'\0')[0].decode('ascii',errors='replace')
        row={'address':hex(process),'pid':vd(process+offsets['UniqueProcessId']),
            'name':name,'active_threads':vd(process+offsets['ActiveThreads'])}
        for field in ['KernelTime','UserTime']:
            if field in pcb:row[field]=vd(process+offsets['Pcb']+pcb[field])
        if 'VirtualSize' in offsets:row['virtual_bytes']=vd(process+offsets['VirtualSize'])
        processes.append(row)
    cpu_file=RUN/f'{args.revision}-cpu-sample-4.json'
    execution=Counter()
    if cpu_file.exists():
        for sample in json.loads(cpu_file.read_text())['samples']:
            pc=int(sample['pc'],16)
            module=next((m for m in modules if m['base']<=pc<m['base']+m['bytes']),None)
            execution[module['name'] if module else 'unresolved']+=1
    report={'observed_utc':utc_now(),'pid':proof['pid'],'read_only':True,'raw_memory_saved':False,
        'snapshot_not_atomic':True,'page_directory':hex(directory),'kernel_base':hex(base),
        'process_layout_pdb_sha256':types()['pdb_sha256'],'processes':processes,'modules':modules,
        'prior_cpu_sample_modules':execution,'bugcheck_data':hal.get('kernel_bugcheck_data')}
    latest=RUN/f'{args.revision}-progress.json'
    if latest.exists():
        prior=json.loads(latest.read_text())
        earlier={p['pid']:p for p in prior['processes']}
        deltas=[]
        for process in processes:
            old=earlier.get(process['pid'])
            if old and 'KernelTime' in old and 'UserTime' in old:
                deltas.append({'pid':process['pid'],'name':process['name'],
                    'kernel_ticks_delta':(process['KernelTime']-old['KernelTime'])&0xffffffff,
                    'user_ticks_delta':(process['UserTime']-old['UserTime'])&0xffffffff})
        report['process_cpu_deltas']=deltas
    (RUN/f'{args.revision}-progress.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    with (RUN/f'{args.revision}-progress-history.jsonl').open('a',encoding='utf-8') as stream:stream.write(json.dumps(report)+'\n')
    print(json.dumps({k:report[k] for k in ['observed_utc','pid','processes','bugcheck_data','process_cpu_deltas'] if k in report}))


if __name__=='__main__':main()
