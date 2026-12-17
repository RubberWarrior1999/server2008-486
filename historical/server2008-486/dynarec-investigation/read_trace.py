"""Read the diagnostic ring and preserve the held LSASS address space."""
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from build_support import *
from ctypes import wintypes as W
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
C=ctypes;HERE=Path(os.environ.get('S08_TRACE_DIR',Path(__file__).resolve().parent)).resolve()

def main():
    trial=ROOT/'r1/boot-tests'/os.environ.get('S08_BOOT_TRIAL','p24t-dynarec-trace')
    proof=json.loads((trial/'process.json').read_text());state=json.loads((trial/'runtime-state.json').read_text())
    meta=json.loads((HERE/'trace-kernel.json').read_text());assert state['pid']==proof['pid']
    if state['kernel_status']!='loaded':print(json.dumps({'status':'kernel_not_ready'}));return
    api=C.WinDLL('kernel32',use_last_error=True)
    api.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];api.OpenProcess.restype=W.HANDLE
    api.ReadProcessMemory.argtypes=[W.HANDLE,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t)]
    api.GetProcessTimes.argtypes=[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)]
    api.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)]
    api.CloseHandle.argtypes=[W.HANDLE]
    handle=api.OpenProcess(0x410,False,proof['pid']);assert handle
    try:
        name=C.create_unicode_buffer(4096);n=W.DWORD(4096)
        assert api.QueryFullProcessImageNameW(handle,0,name,C.byref(n)) and Path(name.value).resolve()==Path(proof['executable']).resolve()
        times=[W.FILETIME() for _ in range(4)];assert api.GetProcessTimes(handle,*(C.byref(t) for t in times))
        assert ((times[0].dwHighDateTime<<32)|times[0].dwLowDateTime)==proof['created_filetime']
        buffer=C.create_string_buffer(256*1024*1024);done=C.c_size_t()
        assert api.ReadProcessMemory(handle,int(state['host_RAM_base'],16),buffer,len(buffer),C.byref(done)) and done.value==len(buffer)
        ram=buffer.raw
    finally:api.CloseHandle(handle)
    directory=int(state['page_directory'],16);base=int(state['kernel_base'],16)
    def pd(at):
        if not 0<=at<=len(ram)-4:raise ValueError('Outside guest RAM')
        return struct.unpack_from('<I',ram,at)[0]
    def physical(va,dtb=directory):
        pde=pd(dtb+(va>>22)*4)
        if not pde&1:raise ValueError('Guest PDE not resident')
        if pde&128:return (pde&0xffc00000)+(va&0x3fffff)
        pte=pd((pde&0xfffff000)+((va>>12)&1023)*4)
        if not pte&1:raise ValueError('Guest PTE not resident')
        return (pte&0xfffff000)+(va&4095)
    def read(va,length,dtb=directory):
        out=bytearray()
        while length:
            size=min(length,4096-(va&4095));at=physical(va,dtb)
            if at+size>len(ram):raise ValueError('Outside guest RAM')
            out.extend(ram[at:at+size]);va+=size;length-=size
        return bytes(out)
    candidate=pefile.PE(str(pinned_file(meta['path'],meta['sha256'])))
    for hook in meta['hooks']:
        assert read(base+hook['rva'],hook['length'])==candidate.get_data(hook['rva'],hook['length']), 'Diagnostic hook is not loaded: '+hook['name']
    if meta.get('image_size_unchanged'):
        assert read(base+meta['cave_rva'],meta['cave_bytes'])==candidate.get_data(meta['cave_rva'],meta['cave_bytes']), 'Diagnostic trampoline differs in memory'
    raw_records=[]
    if meta.get('image_size_unchanged'):
        held=int(state['cpu']['pc'],16)==base+meta['hold_rva']
        header=(0x58383053,int(held),int(held),256,64,0,0,0)
        if held:
            regs=state['cpu']['registers'];entry=int(regs['EBP'],16);thread=int(regs['EAX'],16);process=int(regs['EDX'],16)
            types=json.loads((VISTA/'vista-process-types.json').read_text())['types'];ep=types['_EPROCESS']['members'];kp=types['_KPROCESS']['members']
            wt=json.loads((VISTA/'vista-wait-types.json').read_text())['types'];et=wt['_ETHREAD']['members'];kt=wt['_KTHREAD']['members']
            event=meta['hooks'][0]['event']
            if event==1:
                record,exception_frame,trap,mode,first_chance=struct.unpack('<5I',read(entry+4,20))
                if meta.get('rpc_instruction_filter'):
                    code,flags,chain,address=struct.unpack('<4I',read(record,16));assert code==0xc0000005 and read(address,2)==b'\xf3\xa6'
                else:assert mode==1 and read(process+ep['ImageFileName'],5)==b'lsass'
                exception_bytes=read(record,28)
            else:
                process_handle,status=struct.unpack('<2I',read(entry+4,8));mode=1;first_chance=None
                trap=struct.unpack('<I',read(thread+kt['TrapFrame'],4))[0]
                if not trap:trap=struct.unpack('<I',read(thread+kt['InitialStack'],4))[0]-140
                exception_bytes=struct.pack('<7I',status,0,0,struct.unpack('<I',read(entry,4))[0],0,0,0)
            raw=bytearray(256);struct.pack_into('<8I',raw,0,1,event,mode,struct.unpack('<I',read(entry,4))[0],thread,process,
                struct.unpack('<I',read(process+ep['UniqueProcessId'],4))[0],struct.unpack('<I',read(thread+et['Cid']+4,4))[0])
            raw[32:48]=read(process+ep['ImageFileName'],16);raw[48:76]=exception_bytes;raw[76:216]=read(trap,140)
            struct.pack_into('<I',raw,232,struct.unpack('<I',read(thread+kt['Teb'],4))[0])
            struct.pack_into('<I',raw,244,struct.unpack('<I',read(process+ep['Pcb']+kp['DirectoryTableBase'],4))[0])
            raw_records.append(bytes(raw))
    else:
        header=struct.unpack('<8I',read(base+meta['state_rva'],32))
        assert header[0]==0x58383053 and header[3:5]==(256,64)
        raw_records=[read(base+meta['state_rva']+32+i*256,256) for i in range(min(header[1],64))]
    records=[];traps=json.loads((VISTA/'reports/symbols-ntoskrnl.exe.json').read_text())['types']['_KTRAP_FRAME']['members']
    for raw in raw_records:
        words=struct.unpack('<64I',raw)
        if not words[0]:continue
        trap={name:hex(struct.unpack_from('<I',raw,76+item['offset'])[0])
              for name,item in traps.items() if item['offset']<=120}
        record={'sequence':words[0],'event':words[1],'argument':words[2],'return_address':hex(words[3]),
                'thread':hex(words[4]),'process':hex(words[5]),'pid':words[6],'tid':words[7],
                'name':raw[32:48].split(b'\0')[0].decode('ascii'),
                'exception_code':hex(words[12]),'exception_address':hex(words[15]),
                'number_parameters':words[16],'memory_operation':words[17],'fault_address':hex(words[18]),
                'trap':trap,'TEB':hex(words[58]),'ticks':words[59],'CR3':hex(words[61])}
        if words[1]==1:
            try:
                code=read(words[15],32,words[61]&0xfffff000)
                record['fault_code_bytes']=code.hex()
                record['fault_instructions']=[{'address':hex(a),'asm':m+' '+op} for a,size,m,op in Cs(CS_ARCH_X86,CS_MODE_32).disasm_lite(code,words[15])]
            except ValueError as error:record['code_unavailable']=str(error)
        records.append(record)
    result={'utc':datetime.now(timezone.utc).isoformat(),'pid':proof['pid'],'read_only':True,
            'count':header[1],'hold_reason':header[2],'records':records,'snapshot_atomic':False}
    result['all_loaded_diagnostic_hooks_verified']=True
    if meta.get('image_size_unchanged'):
        result['capture_source']='Frozen '+meta['hooks'][0]['name']+' entry arguments; no guest logging buffer'
        result['original_kernel_layout_preserved']=True
        if held:result['first_chance']=first_chance
        if held and event==2:result['termination_handle']=hex(process_handle)
    if header[2] or records:
        dump=HERE/'lsass-held.ram'
        if not dump.exists():dump.write_bytes(ram)
        elif dump.read_bytes()!=ram:
            dump=HERE/('lsass-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'.ram');dump.write_bytes(ram)
        result['RAM_sample']={'path':str(dump),'bytes':len(ram),'sha256':digest(dump)}
        types=json.loads((VISTA/'vista-process-types.json').read_text())['types'];ep=types['_EPROCESS']['members'];kp=types['_KPROCESS']['members']
        if records:
            last=records[-1];body=int(last['process'],16);dtb=int(last['CR3'],16)&0xfffff000
            modules=[]
            try:
                peb=struct.unpack('<I',read(body+ep['Peb'],4))[0]
                ldr=struct.unpack('<I',read(peb+12,4,dtb))[0];head=ldr+0x14
                link=struct.unpack('<I',read(head,4,dtb))[0];seen=set()
                while link!=head and link not in seen and len(seen)<256:
                    seen.add(link);entry=link-8;data=read(entry,0x34,dtb)
                    module_base=struct.unpack_from('<I',data,0x18)[0];size=struct.unpack_from('<I',data,0x20)[0]
                    length,maximum,ptr=struct.unpack_from('<HHI',data,0x24);assert length<=maximum<=4096
                    path=read(ptr,length,dtb).decode('utf-16le',errors='replace')
                    modules.append({'base':hex(module_base),'bytes':size,'path':path})
                    link=struct.unpack_from('<I',data,8)[0]
                result['LSASS_user_modules']=modules
                for row in records:
                    address=int(row['exception_address'],16)
                    module=next((m for m in modules if int(m['base'],16)<=address<int(m['base'],16)+m['bytes']),None)
                    if module:row['fault_module']={**module,'rva':hex(address-int(module['base'],16))}
            except (ValueError,AssertionError) as error:result['module_read_error']=str(error)
    (HERE/'trace-observation.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result),flush=True)

if __name__=='__main__':main()
