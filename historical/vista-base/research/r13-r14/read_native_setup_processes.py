"""Read only selected guest Setup processes, their command lines and thread work."""
from common import *
from native_kernel_progress import snapshot
import argparse

parser=argparse.ArgumentParser();parser.add_argument('--name',action='append');args=parser.parse_args()
wanted={n.lower() for n in args.name or ['rundll32.exe']}
progress=json.loads((ROOT/'native/rc2/control-p24t/r13-progress.json').read_text());ram,proof=snapshot('r13');assert progress['pid']==proof['pid']
layout={**json.loads((ROOT/'vista-process-types.json').read_text())['types'],**json.loads((ROOT/'vista-wait-types.json').read_text())['types'],**json.loads((REPORTS/'symbols-v13-object-types.json').read_text())['types']}
kernel_dtb=int(progress['page_directory'],16)
def off(t,f):
    value=layout[t]['members'][f];return value['offset'] if isinstance(value,dict) else value
def pd(a):
    assert 0<=a<=len(ram)-4
    return struct.unpack_from('<I',ram,a)[0]
def phys(a,dtb):
    de=pd(dtb+(a>>22)*4)
    if not de&1:raise ValueError('PDE absent')
    if de&128:return (de&0xffc00000)+(a&0x3fffff)
    te=pd((de&0xfffff000)+((a>>12)&1023)*4)
    if not te&1:raise ValueError('PTE absent')
    return (te&0xfffff000)+(a&4095)
def read(a,n,dtb=kernel_dtb):
    assert 0<=n<=8192
    result=bytearray()
    while n:
        count=min(n,4096-(a&4095));at=phys(a,dtb);assert at+count<=len(ram)
        result.extend(ram[at:at+count]);a+=count;n-=count
    return bytes(result)
def word(a,dtb=kernel_dtb):return struct.unpack('<I',read(a,4,dtb))[0]
oldpath=REPORTS/'native-p24t-rc2-process-work.json';old=json.loads(oldpath.read_text()) if oldpath.exists() else {}
prior={(p['guest_pid'],p['eprocess']):p for p in old.get('processes',[])} if old.get('pid')==proof['pid'] else {}
rows=[]
for process in progress['processes']:
    if process['name'].lower() not in wanted:continue
    ep=int(process['address'],16);row={'name':process['name'],'guest_pid':process['pid'],'eprocess':hex(ep)}
    try:
        assert word(ep+off('_EPROCESS','UniqueProcessId'))==process['pid']
        dtb=word(ep+off('_EPROCESS','Pcb')+off('_KPROCESS','DirectoryTableBase'))&0xfffff000
        try:
            peb=word(ep+off('_EPROCESS','Peb'));params=word(peb+off('_PEB','ProcessParameters'),dtb)
            at=params+off('_RTL_USER_PROCESS_PARAMETERS','CommandLine');length,maximum,ptr=struct.unpack('<HHI',read(at,8,dtb));assert length<=maximum<=4096
            row['command_line']=read(ptr,length,dtb).decode('utf-16le')[:500]
        except (ValueError,AssertionError) as e:row['command_line_deferred']=str(e)
        head=ep+off('_EPROCESS','ThreadListHead');item=word(head);seen=set();threads=[]
        while item!=head and item not in seen and len(seen)<128:
            seen.add(item);eth=item-off('_ETHREAD','ThreadListEntry');tcb=eth+off('_ETHREAD','Tcb')
            owner,tid=struct.unpack('<II',read(eth+off('_ETHREAD','Cid'),8));assert owner==process['pid']
            threads.append({'tid':tid,'state':read(tcb+off('_KTHREAD','State'),1)[0],'switches':word(tcb+off('_KTHREAD','ContextSwitches')),'kernel_time':word(tcb+off('_KTHREAD','KernelTime')),'user_time':word(tcb+off('_KTHREAD','UserTime')),'cycles':struct.unpack('<Q',read(tcb+off('_KTHREAD','CycleTime'),8))[0],
                'kernel_APC_disable':struct.unpack('<h',read(tcb+off('_KTHREAD','KernelApcDisable'),2))[0],
                'special_APC_disable':struct.unpack('<h',read(tcb+off('_KTHREAD','SpecialApcDisable'),2))[0]})
            item=word(item)
        row['threads']=threads;row['total_cycles']=sum(t['cycles'] for t in threads)
        previous=prior.get((row['guest_pid'],row['eprocess']))
        if previous and 'total_cycles' in previous:row['cycles_since_previous_snapshot']=row['total_cycles']-previous['total_cycles']
    except (ValueError,AssertionError) as e:row['transient_read_error']=str(e)
    rows.append(row)
current={}
control=json.loads((REPORTS/'native-p24t-rc2-cpu-control.json').read_text())
if control['pid']==proof['pid'] and control.get('kernel_base_hint'):
    try:
        pcr=int(control['fs_base'],16);prcb=word(pcr+off('_KPCR','Prcb'));thread=word(prcb+off('_KPRCB','CurrentThread'))
        owner,tid=struct.unpack('<II',read(thread+off('_ETHREAD','Cid'),8))
        current={'thread':hex(thread),'guest_pid':owner,'tid':tid,'name':next((p['name'] for p in progress['processes'] if p['pid']==owner),'Idle or unlisted process'),'CPU_pc_sample':control['pc'],'CPU_sample_utc':control['observed_utc']}
    except (ValueError,AssertionError):pass
result={'utc':now(),'pid':proof['pid'],'read_only':True,'snapshot_atomic':False,'processes':rows,'current_thread':current}
report('native-p24t-rc2-process-work.json',result)
with (REPORTS/'native-p24t-rc2-process-work-history.jsonl').open('a',encoding='utf-8') as f:f.write(json.dumps(result)+'\n')
print(json.dumps(result))
