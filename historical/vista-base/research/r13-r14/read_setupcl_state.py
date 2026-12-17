"""Read-only Setup module, thread and sampled execution diagnosis (Vista x86)."""
import argparse,json,struct,sys
from pathlib import Path
from collections import Counter
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import *
from kernel_progress import RUN,snapshot,types
def load():return json.loads((ROOT/'vista-wait-types.json').read_text())
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

p=argparse.ArgumentParser();p.add_argument('--label',required=True);p.add_argument('--process',default='setupcl.exe');args=p.parse_args()
assert args.label.replace('-','').isalnum()
ram,proof=snapshot('r13');layouts=types()['types'];extra=load()['types']
progress=json.loads((ROOT/'r13-progress.json').read_text())
process=next((r for r in progress['processes'] if r['name']==args.process),None)
if process is None:print(json.dumps({'process':args.process,'state':'not running'}));sys.exit(0)
ep=int(process['address'],16)
kernel_dtb=int(progress['page_directory'],16)
def off(t,f):return (layouts if t in layouts else extra)[t]['members'][f]
def phys(va,dtb):
    def word(p):
        if not 0<=p<len(ram)-4:raise ValueError('Outside RAM')
        return struct.unpack_from('<I',ram,p)[0]
    pde=word(dtb+(va>>22)*4)
    if not pde&1:raise ValueError('PDE absent')
    if pde&0x80:return (pde&0xffc00000)+(va&0x3fffff)
    pte=word((pde&0xfffff000)+((va>>12)&1023)*4)
    if not pte&1:raise ValueError('PTE absent')
    result=(pte&0xfffff000)+(va&4095)
    if result>=len(ram):raise ValueError('Outside RAM')
    return result
def read(va,n,dtb=None):
    table=kernel_dtb if dtb is None else dtb;result=bytearray()
    while n:
        count=min(n,4096-(va&4095));a=phys(va,table)
        result.extend(ram[a:a+count]);va+=count;n-=count
    return bytes(result)
def u32(va,dtb=None):return struct.unpack('<I',read(va,4,dtb))[0]
assert u32(ep+off('_EPROCESS','UniqueProcessId'))==process['pid']
dtb=u32(ep+off('_EPROCESS','Pcb')+off('_KPROCESS','DirectoryTableBase'))&0xfffff000
peb=u32(ep+off('_EPROCESS','Peb'));ldr=u32(peb+off('_PEB','Ldr'),dtb)
head=ldr+off('_PEB_LDR_DATA','InLoadOrderModuleList');item=u32(head,dtb);seen=set();modules=[]
while item!=head and item not in seen and len(seen)<256:
    seen.add(item);obj=item-off('_LDR_DATA_TABLE_ENTRY','InLoadOrderLinks')
    base=u32(obj+off('_LDR_DATA_TABLE_ENTRY','DllBase'),dtb);size=u32(obj+off('_LDR_DATA_TABLE_ENTRY','SizeOfImage'),dtb)
    name_at=obj+off('_LDR_DATA_TABLE_ENTRY','BaseDllName');length,maximum,pointer=struct.unpack('<HHI',read(name_at,8,dtb))
    assert 0<=length<=maximum<=1024
    name=read(pointer,length,dtb).decode('utf-16-le') if length else ''
    try:assert read(base,2,dtb)==b'MZ'
    except ValueError:pass # Headers of an otherwise listed module can be paged out.
    modules.append({'name':name,'base':base,'size':size})
    item=u32(item,dtb)
def describe(address):
    m=next((r for r in modules if r['base']<=address<r['base']+r['size']),None)
    if m:return m['name']+'+'+hex(address-m['base'])
    m=next((r for r in progress['modules'] if r['base']<=address<r['base']+r['bytes']),None)
    return m['name']+'+'+hex(address-m['base']) if m else hex(address)
private_publics={}
for module,filename in [('setup.exe','symbols-v13-Vista-setup.exe.json'),('windeploy.exe','symbols-v13-Vista-windeploy.exe.json'),('spbcd.dll','symbols-v13-Vista-spbcd.dll.json'),('sppnp.dll','symbols-v13-Vista-sppnp.dll.json')]:
    path=REPORTS/filename
    if path.exists():private_publics[module]=sorted((v['rva'],k) for k,v in json.loads(path.read_text())['symbols'].items())
def symbolize(address):
    import bisect
    module=next((r for r in modules if r['base']<=address<r['base']+r['size']),None)
    if module and module['name'].lower() in private_publics:
        syms=private_publics[module['name'].lower()];rva=address-module['base'];at=bisect.bisect_right(syms,(rva,chr(0x10ffff)))-1
        if at>=0:return module['name']+'!'+syms[at][1]+'+'+hex(rva-syms[at][0])
    return describe(address)
threads=[];head=ep+off('_EPROCESS','ThreadListHead');item=u32(head);seen=set()
while item!=head and item not in seen and len(seen)<128:
    seen.add(item);eth=item-off('_ETHREAD','ThreadListEntry');tcb=eth+off('_ETHREAD','Tcb')
    owner,tid=struct.unpack('<II',read(eth+off('_ETHREAD','Cid'),8));assert owner==process['pid']
    row={'ethread':hex(eth),'tid':tid}
    for f in ['State','WaitReason','WaitMode','WaitIrql']:row[f]=read(tcb+off('_KTHREAD',f),1)[0]
    for f in ['ContextSwitches','KernelTime','UserTime','KernelStack','InitialStack','StackLimit','StackBase','TrapFrame','SystemCallNumber','SListFaultCount']:
        row[f]=u32(tcb+off('_KTHREAD',f))
    row['CycleTime']=struct.unpack('<Q',read(tcb+off('_KTHREAD','CycleTime'),8))[0]
    for f in ['StartAddress','Win32StartAddress']:
        row[f]=hex(u32(eth+off('_ETHREAD',f)));row[f+'_module']=describe(int(row[f],16))
    trap=row['TrapFrame']
    try:
        row['trap']={f:hex(u32(trap+off('_KTRAP_FRAME',f),dtb)) for f in ['Eip','SegCs','HardwareEsp','Ebp']}
        row['trap_function']=describe(int(row['trap']['Eip'],16))
        if args.process.lower() in ('setup.exe','windeploy.exe','explorer.exe'):
            row['frame_chain']=[];frame=int(row['trap']['Ebp'],16);visited=set()
            while 0x10000<=frame<0x80000000 and frame not in visited and len(visited)<32:
                visited.add(frame)
                try:nxt,ret=struct.unpack('<II',read(frame,8,dtb))
                except ValueError:break
                row['frame_chain'].append({'frame':hex(frame),'return':hex(ret),'symbol':symbolize(ret)})
                if not frame<nxt<frame+1024*1024:break
                frame=nxt
            stack_start=int(row['trap']['HardwareEsp'],16)
            row['user_stack_code_candidates']=[]
            if 0x10000<=stack_start<0x80000000:
                try:
                    stack=read(stack_start,min(4096,4096-(stack_start&4095)),dtb)
                    for i in range(0,len(stack)-3,4):
                        value=struct.unpack_from('<I',stack,i)[0]
                        if any(m['base']<=value<m['base']+m['size'] for m in modules):
                            row['user_stack_code_candidates'].append({'stack':hex(stack_start+i),'value':hex(value),'symbol':symbolize(value)})
                            if len(row['user_stack_code_candidates'])>=64:break
                except ValueError:pass
    except ValueError as err:row['trap_error']=str(err)
    try:
        start=row['KernelStack'];limit=row['InitialStack']
        if not start<=limit<=start+32768:raise ValueError('Unexpected stack bounds')
        stack=read(start,min(4096,limit-start),dtb)
        row['stack_code_candidates']=[{'stack':hex(start+i),'value':hex(value),'module':describe(value)}
            for i in range(0,len(stack)-3,4) if (value:=struct.unpack_from('<I',stack,i)[0])>=0x80000000 and describe(value)!=hex(value)][:35]
    except ValueError as err:row['stack_error']=str(err)
    if args.process=='services.exe':
        import bisect
        publics=json.loads((REPORTS/'symbols-ntoskrnl.exe.json').read_text())['symbols']
        syms=sorted((v['rva'],k) for k,v in publics.items());kb=int(progress['kernel_base'],16)
        frames=[]
        for candidate in row.get('stack_code_candidates',[]):
            val=int(candidate['value'],16)-kb
            if not 0<=val<0x3cc000:continue
            entry=syms[bisect.bisect_right(syms,(val,chr(0x10ffff)))-1];name=entry[1]
            if name in ('CmpCopySyncTree2','CmpCopyKeyPartial','CmpCopyValue','CmpCopyCell','HvAllocateCell','HvpDoAllocateCell'):
                at=int(candidate['stack'],16)
                frames.append({'function':name,'return_stack':hex(at),'possible_arguments':[hex(v) for v in struct.unpack('<6I',read(at+4,24))]})
        row['registry_copy_frames']=frames
    shell_types=REPORTS/'symbols-v13-shell-types.json'
    if args.process.lower()=='explorer.exe' and shell_types.exists():
        exact=json.loads(shell_types.read_text())['types']
        def shelloff(t,f):
            value=exact[t]['members'][f];return value['offset'] if isinstance(value,dict) else value
        try:
            teb=u32(tcb+shelloff('_KTHREAD','Teb'))
            row['TEB']=hex(teb)
            row['LastErrorValue']=u32(teb+shelloff('_TEB','LastErrorValue'),dtb)
            row['LastStatusValue']=hex(u32(teb+shelloff('_TEB','LastStatusValue'),dtb))
        except (KeyError,ValueError) as error:row['TEB_read_deferred']=str(error)
    threads.append(row);item=u32(item)
cpu=json.loads((REPORTS/'setupcl-cpu-sample.json').read_text())
if cpu.get('pid')!=proof['pid']:cpu['samples']=[]
hist=Counter(describe(int(s['pc'],16)) for s in cpu['samples'])
module_hist=Counter(x.split('+')[0] for x in hist.elements())
snippets=[]
for loc,count in hist.most_common(5):
    sample=next(s for s in cpu['samples'] if describe(int(s['pc'],16))==loc);pc=int(sample['pc'],16)
    try:
        code=read(pc,64,dtb);snippets.append({'location':loc,'count':count,'registers':sample['registers'],
            'code':code.hex(),'instructions':[{'at':hex(i.address),'asm':i.mnemonic+' '+i.op_str} for i in Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,pc)]})
    except ValueError:pass
report={'observed_utc':utc_now(),'read_only':True,'pid':proof['pid'],'guest_process':process['pid'],
    'eprocess':hex(ep),'page_directory':hex(dtb),'modules':modules,'threads':threads,
    'cpu_module_histogram':module_hist,'cpu_locations':hist,'snippets':snippets}

(REPORTS/(args.process+'-thread-state.json')).write_text(json.dumps(report,indent=2),encoding='utf-8')
with (REPORTS/(args.process+'-thread-history.jsonl')).open('a',encoding='utf-8') as f:f.write(json.dumps(report)+'\n')
print(json.dumps({'threads':[{k:t[k] for k in ('tid','State','ContextSwitches','KernelTime','UserTime','CycleTime','SListFaultCount','trap_function','registry_copy_frames') if k in t} for t in threads]}))
