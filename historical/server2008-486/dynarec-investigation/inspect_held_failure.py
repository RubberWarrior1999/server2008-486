"""Inspect preserved termination memory; candidate records are not asserted to be active."""
from pathlib import Path
import sys,bisect,argparse
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from build_support import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
HERE=Path(__file__).resolve().parent
def main():
    parser=argparse.ArgumentParser();parser.add_argument('--revision',default='minimal-terminate');args=parser.parse_args()
    folder=HERE/args.revision;capture=json.loads((folder/'trace-observation.json').read_text())
    assert capture['hold_reason'] and capture['records']
    ram=pinned_file(capture['RAM_sample']['path'],capture['RAM_sample']['sha256']).read_bytes()
    record=capture['records'][-1];dtb=int(record['CR3'],16)&0xfffff000;modules=capture.get('LSASS_user_modules',[])
    def pd(at):
        if not 0<=at<=len(ram)-4:raise ValueError('Outside guest RAM')
        return struct.unpack_from('<I',ram,at)[0]
    def physical(va):
        pde=pd(dtb+(va>>22)*4)
        if not pde&1:raise ValueError('PDE absent')
        if pde&128:return (pde&0xffc00000)+(va&0x3fffff)
        pte=pd((pde&0xfffff000)+((va>>12)&1023)*4)
        if not pte&1:raise ValueError('PTE absent')
        return (pte&0xfffff000)+(va&4095)
    def read(va,size):
        out=bytearray()
        while size:
            n=min(size,4096-(va&4095));at=physical(va)
            if at+n>len(ram):raise ValueError('Outside guest RAM')
            out.extend(ram[at:at+n]);va+=n;size-=n
        return bytes(out)
    symbols={}
    for name in ('ntdll','lsasrv','rpcrt4'):
        path=HERE/('symbols-server-'+name+'.json')
        if path.exists():
            meta=json.loads(path.read_text());source=ROOT/'inputs/boot-2/Windows/System32'/('RPCRT4.dll' if name=='rpcrt4' else name+'.dll')
            assert digest(source)==meta['source_sha256']
            symbols[name+'.dll']=sorted((v['rva'],k) for k,v in meta['symbols'].items())
    def describe(address):
        m=next((m for m in modules if int(m['base'],16)<=address<int(m['base'],16)+m['bytes']),None)
        if not m:return None
        rva=address-int(m['base'],16);out={'address':hex(address),'module':m['path'],'rva':hex(rva)}
        table=symbols.get(Path(m['path']).name.lower(),[]);at=bisect.bisect_right(table,(rva,chr(0x10ffff)))-1
        if at>=0:out.update(nearest_symbol=table[at][1],displacement=hex(rva-table[at][0]))
        return out
    decoder=Cs(CS_ARCH_X86,CS_MODE_32)
    candidates=[]
    for code in (0xc0000005,0xc0000374):
        needle=struct.pack('<I',code);offset=0
        while (offset:=ram.find(needle,offset))>=0:
            at=offset;offset+=4
            if at&3 or at+80>len(ram):continue
            words=struct.unpack_from('<20I',ram,at)
            if words[1]>0x1f or words[4]>15 or not describe(words[3]):continue
            if code==0xc0000005 and (words[4]!=2 or words[5] not in (0,1,8)):continue
            row={'physical_offset':hex(at),'code':hex(code),'flags':hex(words[1]),'address':describe(words[3]),'parameter_count':words[4],
                 'parameters':[hex(v) for v in words[5:5+words[4]]],'proven_active_exception':False}
            try:
                instructions=read(words[3],48)
                row['instruction_bytes']=instructions.hex()
                row['instructions']=[{'address':hex(a),'asm':m+' '+op} for a,size,m,op in decoder.disasm_lite(instructions,words[3])]
            except ValueError as error:row['instruction_error']=str(error)
            candidates.append(row)
    contexts=[]
    for candidate in candidates:
        eip=int(candidate['address']['address'],16);needle=struct.pack('<I',eip);offset=0
        while (offset:=ram.find(needle,offset))>=0:
            pos=offset;offset+=4;start=pos-184
            if start<0 or start&3 or start+204>len(ram):continue
            words=struct.unpack_from('<51I',ram,start)
            if words[0]&0x10000==0 or words[47]!=0x1b or words[50]!=0x23 or not words[48]&2:continue
            names={'ContextFlags':0,'SegGs':140,'SegFs':144,'SegEs':148,'SegDs':152,'Edi':156,'Esi':160,'Ebx':164,'Edx':168,'Ecx':172,'Eax':176,'Ebp':180,'Eip':184,'SegCs':188,'EFlags':192,'Esp':196,'SegSs':200}
            values={n:struct.unpack_from('<I',ram,start+at)[0] for n,at in names.items()}
            row={'physical_offset':hex(start),'registers':{n:hex(v) for n,v in values.items()},'location':describe(eip),'proven_active_context':False}
            for n in ('Eax','Ebx','Esi','Edi','Esp','Ebp'):
                try:row[n+'_memory_64']=read(values[n],64).hex()
                except ValueError as error:row[n+'_read_error']=str(error)
            pointer=values['Ebp'];chain=[];visited=set()
            while 0<pointer<0x7fffffff-8 and pointer not in visited and len(chain)<32:
                visited.add(pointer)
                try:
                    next_pointer,ret=struct.unpack('<II',read(pointer,8))
                    chain.append({'frame':hex(pointer),'return':hex(ret),'location':describe(ret)})
                    if not pointer<next_pointer<pointer+0x100000:break
                    pointer=next_pointer
                except ValueError:break
            row['frame_pointer_walk']=chain
            contexts.append(row)
    trap=record['trap'];frames=[];frame=int(trap['Ebp'],16);seen=set()
    while 0<frame<0x7fffffff-8 and frame not in seen and len(frames)<40:
        seen.add(frame)
        try:
            next_frame,ret=struct.unpack('<II',read(frame,8));frames.append({'frame':hex(frame),'return':hex(ret),'location':describe(ret)})
            if not frame<next_frame<frame+0x100000:break
            frame=next_frame
        except ValueError:break
    globals=[]
    nt=next((m for m in modules if Path(m['path']).name.lower()=='ntdll.dll'),None)
    if nt:
        meta=json.loads((HERE/'symbols-server-ntdll.json').read_text())
        for name in ('RtlpHeapFailureInfo',):
            if name in meta['symbols']:
                address=int(nt['base'],16)+meta['symbols'][name]['rva']
                try:globals.append({'name':name,'address':hex(address),'dwords':[hex(v) for v in struct.unpack('<64I',read(address,256))]})
                except ValueError as error:globals.append({'name':name,'unavailable':str(error)})
    result={'status':'inspected','capture_sha256':capture['RAM_sample']['sha256'],'process':record['name'],
            'termination_status':record['exception_code'],'trap_location':describe(int(trap['Eip'],16)),
            'frame_pointer_walk':frames,'plausible_exception_records_not_proven_active':candidates,'matching_x86_context_candidates':contexts,'globals':globals}
    (folder/'held-failure-inspection.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result,indent=2))
if __name__=='__main__':main()
