"""Decode the RC4 APC_INDEX_MISMATCH from its preserved guest-only RAM."""
from common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import bisect

capture=json.loads((REPORTS/'bugcheck-captured.json').read_text());assert capture['bugcheck'][0]==1
folder=Path(capture['folder']);assert folder.is_relative_to(REPORTS)
ram=(folder/'guest-ram.bin').read_bytes();assert sha(ram)==capture['ram_sha256']
progress=json.loads((folder/'progress.json').read_text());assert progress['pid']==capture['pid']
cpu=json.loads((REPORTS/'runtime-cpu-control.json').read_text());assert cpu['pid']==capture['pid']
dtb=int(capture['page_directory'],16);base=int(capture['kernel_base'],16)
public=json.loads((REPORTS/'symbols-ntoskrnl.exe.json').read_text())['symbols'];ordered=sorted((v['rva'],k) for k,v in public.items())
types=json.loads((ROOT/'vista-wait-types.json').read_text())['types']
def u32p(at):return struct.unpack_from('<I',ram,at)[0]
def physical(at):
    de=u32p(dtb+(at>>22)*4)
    if not de&1:raise ValueError('PDE absent')
    if de&128:return (de&0xffc00000)+(at&0x3fffff)
    te=u32p((de&0xfffff000)+((at>>12)&1023)*4)
    if not te&1:raise ValueError('PTE absent')
    return (te&0xfffff000)+(at&4095)
def read(at,n):
    out=bytearray()
    while n:
        size=min(n,4096-(at&4095));off=physical(at)
        out.extend(ram[off:off+size]);at+=size;n-=size
    return bytes(out)
def symbol(address):
    module=next((m for m in progress['modules'] if m['base']<=address<m['base']+m['bytes']),None)
    if not module:return None
    rva=address-module['base'];name=module['name']+'+'+hex(rva)
    if module['name']=='ntoskrnl.exe':
        at=bisect.bisect_right(ordered,(rva,chr(0x10ffff)))-1
        if at>=0:name='nt!'+ordered[at][1]+'+'+hex(rva-ordered[at][0])
    return name
state=json.loads((folder/'SLsvc.exe-thread-state.json').read_text())
thread=next(t for t in state['threads'] if t['tid']==1080);eth=int(thread['ethread'],16)
apc={name:struct.unpack('<h',read(eth+types['_KTHREAD']['members'][name],2))[0] for name in ['KernelApcDisable','SpecialApcDisable']}
start=int(cpu['registers']['esp'],16);end=thread['InitialStack']
assert thread['StackLimit']<=start<end<=start+32768
stack=read(start,end-start);candidates=[]
for off in range(0,len(stack)-3,4):
    value=struct.unpack_from('<I',stack,off)[0];name=symbol(value)
    if name:candidates.append({'stack':hex(start+off),'value':hex(value),'symbol':name})
chain=[];frame=int(cpu['registers']['ebp'],16);visited=set()
while start<=frame<end-8 and frame not in visited and len(visited)<32:
    visited.add(frame);nxt,ret=struct.unpack('<II',read(frame,8));chain.append({'frame':hex(frame),'return':hex(ret),'symbol':symbol(ret)})
    if not frame<nxt<end-8:break
    frame=nxt
result={'utc':now(),'VM_pid':capture['pid'],'capture':str(folder),'RAM_sha256':capture['ram_sha256'],
    'bugcheck':[hex(v) for v in capture['bugcheck']],'system_service':symbol(capture['bugcheck'][1]),
    'guest_process':'SLsvc.exe','guest_tid':1080,'ethread':hex(eth),'APC_disable_fields':apc,
    'frame_chain':chain,'current_kernel_stack_candidates':candidates,
    'root_cause_confirmed':False,'no_APC_counter_or_bugcheck_suppression_applied':True}
report('rc4-apc-analysis.json',result);(folder/'apc-analysis.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
print(json.dumps(result,indent=2))
