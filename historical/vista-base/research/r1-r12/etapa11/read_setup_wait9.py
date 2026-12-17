"""Read-only Setup module, thread and sampled execution diagnosis (Vista x86)."""
import argparse,json,struct,sys
from pathlib import Path
from collections import Counter
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN,utc_now
from kernel_progress import RUN,snapshot,types
from vista_wait_types import load
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

p=argparse.ArgumentParser();p.add_argument('--label',required=True);args=p.parse_args()
assert args.label.replace('-','').isalnum()
ram,proof=snapshot('r9');layouts=types()['types'];extra=load()['types']
progress=json.loads((RUN/'r9-progress.json').read_text())
process=next(r for r in progress['processes'] if r['name']=='setup.exe');ep=int(process['address'],16)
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
    assert read(base,2,dtb)==b'MZ'
    modules.append({'name':name,'base':base,'size':size})
    item=u32(item,dtb)
def describe(address):
    m=next((r for r in modules if r['base']<=address<r['base']+r['size']),None)
    if m:return m['name']+'+'+hex(address-m['base'])
    m=next((r for r in progress['modules'] if r['base']<=address<r['base']+r['bytes']),None)
    return m['name']+'+'+hex(address-m['base']) if m else hex(address)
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
    except ValueError as err:row['trap_error']=str(err)
    try:
        start=row['KernelStack'];limit=row['InitialStack']
        if not start<=limit<=start+32768:raise ValueError('Unexpected stack bounds')
        stack=read(start,min(4096,limit-start),dtb)
        row['stack_code_candidates']=[{'stack':hex(start+i),'value':hex(value),'module':describe(value)}
            for i in range(0,len(stack)-3,4) if (value:=struct.unpack_from('<I',stack,i)[0])>=0x80000000 and describe(value)!=hex(value)][:35]
    except ValueError as err:row['stack_error']=str(err)
    threads.append(row);item=u32(item)
cpu=json.loads((RUN/f'r9-cpu-key-wait-{args.label}.json').read_text())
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
target=next((s for s in cpu['samples'] if describe(int(s['pc'],16)).startswith('WinSetup.dll+0xd5c')),None)
if target:
    bp=int(target['registers']['ebp'],16);frames=[];visited=set()
    while bp not in visited and len(frames)<20:
        visited.add(bp)
        try:
            prior,ret=struct.unpack('<II',read(bp,8,dtb))
            frames.append({'frame':hex(bp),'return':hex(ret),'module':describe(ret),
                           'arguments':[hex(x) for x in struct.unpack('<4I',read(bp+8,16,dtb))]})
            if not bp<prior<bp+1024*1024:break
            bp=prior
        except ValueError:break
    report['sampled_frame_chain']=frames
    if frames:
        headptr=int(frames[0]['arguments'][0],16);node=u32(headptr,dtb);visited=set();first=[];last=[];cycle=None
        try:
            while node and node not in visited and len(visited)<200000:
                visited.add(node);nxt=u32(node,dtb);key=struct.unpack('<Q',read(node+16,8,dtb))[0]
                entry={'node':hex(node),'next':hex(nxt),'key':hex(key)}
                if len(first)<4:first.append(entry)
                last=(last+[entry])[-4:];node=nxt
            cycle=hex(node) if node in visited else None
            report['insertion_list']={'head_argument':hex(headptr),'nodes':len(visited),'null_terminated':node==0,
                'cycle':cycle,'limit_reached':len(visited)>=200000,'first':first,'last':last}
        except ValueError as err:report['insertion_list']={'nodes_read':len(visited),'error':str(err)}
path=RUN/f'r9-setup-wait-{args.label}.json';path.write_text(json.dumps(report,indent=2),encoding='utf-8')
print(json.dumps({'report':str(path),'cpu_modules':module_hist,'cpu_locations':hist.most_common(8),
    'threads':[{k:v for k,v in r.items() if k not in ['stack_code_candidates']} for r in threads],
    'frame_chain':report.get('sampled_frame_chain'),'list':report.get('insertion_list'),'snippets':snippets[:1]}))
