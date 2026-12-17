"""Read saved guest process stacks; scans are explicitly only candidate pointers."""
from pathlib import Path
import sys,argparse,bisect
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from build_support import *
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--trial',required=True);args=ap.parse_args()
    trial=ROOT/'r1/boot-tests'/args.trial;state=json.loads((trial/'runtime-state.json').read_text())
    assert state['kernel_status']=='loaded'
    sample=state['RAM_sample'];ram=pinned_file(sample['path'],sample['sha256']).read_bytes()
    directory=int(state['page_directory'],16)
    layouts={**json.loads((VISTA/'vista-process-types.json').read_text())['types'],**json.loads((VISTA/'vista-wait-types.json').read_text())['types']}
    trap_layout=json.loads((VISTA/'reports/symbols-ntoskrnl.exe.json').read_text())['types']['_KTRAP_FRAME']['members']
    def off(t,f):
        item=layouts[t]['members'][f];return item['offset'] if isinstance(item,dict) else item
    def pd(at):
        if not 0<=at<=len(ram)-4:raise ValueError('Outside RAM')
        return struct.unpack_from('<I',ram,at)[0]
    def physical(va,dtb):
        pde=pd(dtb+(va>>22)*4)
        if not pde&1:raise ValueError('PDE absent')
        if pde&128:return (pde&0xffc00000)+(va&0x3fffff)
        pte=pd((pde&0xfffff000)+((va>>12)&1023)*4)
        if not pte&1:raise ValueError('PTE absent')
        return (pte&0xfffff000)+(va&4095)
    def read(va,size,dtb=directory):
        out=bytearray()
        while size:
            n=min(size,4096-(va&4095));at=physical(va,dtb)
            if at+n>len(ram):raise ValueError('Outside RAM')
            out.extend(ram[at:at+n]);va+=n;size-=n
        return bytes(out)
    def d(va,dtb=directory):return struct.unpack('<I',read(va,4,dtb))[0]
    symbols={}
    for path in (VISTA/'reports').glob('symbols-*.json'):
        try:
            meta=json.loads(path.read_text());name=Path(meta.get('source',meta.get('binary',''))).name.lower()
            if not name:name=path.stem.removeprefix('symbols-').removeprefix('v13-').lower()
            symbols[name]=sorted((s['rva'],n) for n,s in meta.get('symbols',{}).items())
        except (KeyError,ValueError):pass
    results=[]
    for process in state['processes']:
        if process['name'] not in ('setup.exe','lsass.exe'):continue
        ep=int(process['address'],16);dtb=d(ep+off('_EPROCESS','Pcb')+off('_KPROCESS','DirectoryTableBase'))&0xfffff000
        row={'pid':process['pid'],'name':process['name'],'threads':[]};modules=[]
        try:
            peb=d(ep+off('_EPROCESS','Peb'));ldr=d(peb+12,dtb);head=ldr+0x14;link=d(head,dtb);seen=set()
            while link!=head and link not in seen and len(seen)<256:
                seen.add(link);entry=link-8;data=read(entry,0x34,dtb)
                mb=struct.unpack_from('<I',data,0x18)[0];ms=struct.unpack_from('<I',data,0x20)[0]
                length,maximum,ptr=struct.unpack_from('<HHI',data,0x24);assert length<=maximum<=4096
                name=read(ptr,length,dtb).decode('utf-16le',errors='replace')
                modules.append({'name':name,'base':mb,'size':ms});link=struct.unpack_from('<I',data,8)[0]
        except (ValueError,AssertionError):pass
        row['user_modules']=modules
        def locate(address):
            if address and not any(m['base']<=address<m['base']+m['size'] for m in modules):
                for mb in range(address&~0xffff,max(0,(address&~0xffff)-0x400000),-0x10000):
                    try:
                        data=read(mb,4096,dtb)
                        if data[:2]!=b'MZ':continue
                        image=pefile.PE(data=data,fast_load=True);size=image.OPTIONAL_HEADER.SizeOfImage
                        if not mb<=address<mb+size:continue
                        found={'name':'<resident PE header>','base':mb,'size':size}
                        debug=image.OPTIONAL_HEADER.DATA_DIRECTORY[6]
                        for at in range(0,debug.Size,28):
                            entry=struct.unpack('<IIHHIIII',read(mb+debug.VirtualAddress+at,28,dtb))
                            if entry[4]==2 and 24<entry[5]<1024:
                                cv=read(mb+entry[6],entry[5],dtb)
                                if cv[:4]==b'RSDS':found['pdb']=cv[24:].split(b'\0')[0].decode('ascii',errors='replace');found['name']='<PE '+found['pdb']+'>'
                        modules.append(found);break
                    except (ValueError,pefile.PEFormatError):pass
            for module in modules:
                if module['base']<=address<module['base']+module['size']:
                    rva=address-module['base'];out={'module':module['name'],'rva':hex(rva)}
                    table=symbols.get(Path(module['name']).name.lower(),[]);i=bisect.bisect_right(table,(rva,chr(0x10ffff)))-1
                    if i>=0:out.update(nearest_symbol=table[i][1],symbol_displacement=hex(rva-table[i][0]))
                    return out
            return None
        head=ep+off('_EPROCESS','ThreadListHead');link=d(head);seen=set()
        while link!=head and link not in seen and len(seen)<128:
            seen.add(link);thread=link-off('_ETHREAD','ThreadListEntry')
            t={'thread':hex(thread),'tid':d(thread+off('_ETHREAD','Cid')+4)}
            for field in ('State','WaitReason'):
                t[field]=read(thread+off('_KTHREAD',field),1)[0]
            for field in ('UserTime','KernelTime','ContextSwitches','TrapFrame','KernelStack','InitialStack'):
                t[field]=d(thread+off('_KTHREAD',field))
            try:
                frames=[t['TrapFrame']] if t['TrapFrame'] else []
                frames.extend(t['InitialStack']-n for n in (140,0x29c,0x28c))
                frame=None
                for candidate in frames:
                    try:
                        possible=read(candidate,140,dtb)
                        cs=struct.unpack_from('<I',possible,trap_layout['SegCs']['offset'])[0]
                        ss=struct.unpack_from('<I',possible,trap_layout['HardwareSegSs']['offset'])[0]
                        if cs==0x1b and ss==0x23:frame=possible;t['trap_address']=hex(candidate);break
                    except ValueError:pass
                if frame is None:raise ValueError('No resident user trap frame identified')
                registers={n:struct.unpack_from('<I',frame,v['offset'])[0] for n,v in trap_layout.items() if v['offset']<=120}
                t['trap']={n:hex(v) for n,v in registers.items()};t['location']=locate(registers['Eip'])
                stack=registers['HardwareEsp'];fp=registers['Ebp'];walk=[]
                for i in range(24):
                    if not stack<=fp<stack+0x10000:break
                    next_fp,ret=struct.unpack('<II',read(fp,8,dtb));walk.append({'frame':hex(fp),'return':hex(ret),'location':locate(ret)})
                    if next_fp<=fp:break
                    fp=next_fp
                t['frame_pointer_walk']=walk
                data=read(stack,512,dtb);candidates=[]
                for i in range(0,len(data),4):
                    pointer=struct.unpack_from('<I',data,i)[0];location=locate(pointer)
                    if location:candidates.append({'stack_offset':hex(i),'pointer':hex(pointer),'location':location})
                t['stack_candidate_pointers_not_proven_frames']=candidates
            except (ValueError,AssertionError) as error:t['trap_error']=str(error)
            row['threads'].append(t);link=d(link)
        results.append(row)
    output={'read_only':True,'RAM_sample':sample,'processes':results}
    (trial/'saved-thread-inspection.json').write_text(json.dumps(output,indent=2)+'\n',encoding='utf-8')
    print(json.dumps([{'name':r['name'],'pid':r['pid'],'threads':[{k:t[k] for k in ('tid','State','WaitReason','UserTime','KernelTime','location','trap_error') if k in t} for t in r['threads']]} for r in results],indent=2))
if __name__=='__main__':main()
