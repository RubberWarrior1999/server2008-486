"""Read the diagnostic APC ring; never modify guest RAM."""
from common import *
from kernel_progress import snapshot
from collections import Counter,defaultdict
import argparse

parser=argparse.ArgumentParser();parser.add_argument('--capture',type=Path);args=parser.parse_args()
if args.capture:
    folder=args.capture.resolve();assert folder.is_relative_to(REPORTS.resolve())
    capture=json.loads((folder/'state.json').read_text());proof={'pid':capture['pid']}
    ram=(folder/'guest-ram.bin').read_bytes();assert sha(ram)==capture['ram_sha256']
    progress=json.loads((folder/'progress.json').read_text());assert progress['pid']==proof['pid']
    meta=json.loads((folder/'apc-trace-kernel.json').read_text())
else:
    progress=json.loads((ROOT/'r13-progress.json').read_text());ram,proof=snapshot('r13');assert progress['pid']==proof['pid']
    meta=json.loads((REPORTS/'apc-trace-kernel.json').read_text())
base=int(progress['kernel_base'],16);dtb=int(progress['page_directory'],16)
def pd(a):return struct.unpack_from('<I',ram,a)[0]
def physical(a):
    de=pd(dtb+(a>>22)*4)
    if not de&1:raise ValueError('PDE absent')
    if de&128:return (de&0xffc00000)+(a&0x3fffff)
    te=pd((de&0xfffff000)+((a>>12)&1023)*4)
    if not te&1:raise ValueError('PTE absent')
    return (te&0xfffff000)+(a&4095)
def read(a,n):
    out=bytearray()
    while n:
        size=min(n,4096-(a&4095));at=physical(a);out.extend(ram[at:at+size]);a+=size;n-=size
    return bytes(out)
def word(a):return struct.unpack('<I',read(a,4))[0]
layout={**json.loads((ROOT/'vista-process-types.json').read_text())['types'],**json.loads((ROOT/'vista-wait-types.json').read_text())['types']}
def off(t,f):
    v=layout[t]['members'][f];return v['offset'] if isinstance(v,dict) else v
def module(address):
    m=next((m for m in progress['modules'] if m['base']<=address<m['base']+m['bytes']),None)
    return m['name']+'+'+hex(address-m['base']) if m else hex(address)
threads={}
for process in progress['processes']:
    ep=int(process['address'],16)
    try:
        head=ep+off('_EPROCESS','ThreadListHead');item=word(head);seen=set()
        while item!=head and item not in seen and len(seen)<128:
            seen.add(item);eth=item-off('_ETHREAD','ThreadListEntry')
            owner,tid=struct.unpack('<II',read(eth+off('_ETHREAD','Cid'),8))
            assert owner==process['pid']
            threads[eth]={'process':process['name'],'pid':owner,'tid':tid,'current_APC':struct.unpack('<hh',read(eth+off('_KTHREAD','KernelApcDisable'),4))}
            item=word(item)
    except (ValueError,AssertionError):pass
for hook in meta['hooks']:
    assert read(base+hook['site_rva'],1)==b'\xe9'
state=base+meta['state_rva'];count=word(state);assert count<100000000
ring=read(state+32,meta['record_capacity']*meta['record_bytes']);rows=[]
for sequence in range(max(0,count-meta['record_capacity']),count):
    values=struct.unpack_from('<8I',ring,(sequence%meta['record_capacity'])*32)
    eth,caller,apc,event,ebp,esp,ticks,flags=values
    if event not in [1,2] or not eth&0x80000000:continue
    kernel,special=struct.unpack('<hh',struct.pack('<I',apc))
    rows.append({'sequence':sequence,'thread':hex(eth),'thread_identity':threads.get(eth),
        'caller':hex(caller),'caller_module':module(caller),'event':'enter' if event==1 else 'leave',
        'KernelApcDisable_before':kernel,'SpecialApcDisable_before':special,'ebp':hex(ebp),'esp':hex(esp),'ticks':ticks,'flags':hex(flags)})
selected=[r for r in rows if r['caller_module'].startswith('spsys.sys') or (r['thread_identity'] or {}).get('process')=='SLsvc.exe']
summary=[]
for eth in sorted({r['thread'] for r in selected}):
    events=[r for r in selected if r['thread']==eth]
    summary.append({'thread':eth,'identity':events[-1]['thread_identity'],'events':len(events),'API_counts':dict(Counter(r['event'] for r in events)),
        'first_before':events[0]['KernelApcDisable_before'],'last_before':events[-1]['KernelApcDisable_before'],
        'callers':dict(Counter(r['caller_module'] for r in events))})
result={'utc':now(),'VM_pid':proof['pid'],'total_calls':count,'snapshot_atomic':False,'read_only':True,'threads':summary,'selected_events':selected,'all_recent_events':rows}
report('apc-trace-latest.json',result)
with (REPORTS/'apc-trace-history.jsonl').open('a',encoding='utf-8') as f:f.write(json.dumps({'utc':result['utc'],'VM_pid':proof['pid'],'total_calls':count,'threads':summary,'selected_events':selected})+'\n')
print(json.dumps({'total_API_calls':count,'interesting_threads':summary,'last_selected_events':selected[-6:]}))
