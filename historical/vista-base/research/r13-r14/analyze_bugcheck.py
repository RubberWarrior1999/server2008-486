"""Decode the saved Vista x86 0x7E context without touching the running VM."""
from common import *
import capstone,shutil,argparse

parser=argparse.ArgumentParser();parser.add_argument('--capture',type=Path);args=parser.parse_args()
if args.capture:
    folder=args.capture.resolve();assert folder.is_relative_to(REPORTS.resolve())
    cap=json.loads((folder/'state.json').read_text());cap['folder']=str(folder)
else:cap=json.loads((REPORTS/'bugcheck-captured.json').read_text());folder=Path(cap['folder'])
assert folder.is_relative_to(REPORTS) and cap['bugcheck'][0]==0x7e
ram=(folder/'guest-ram.bin').read_bytes();assert sha(ram)==cap['ram_sha256'] and len(ram)==268435456
progress_path=folder/'progress.json'
if not progress_path.exists():
    current=json.loads((ROOT/'r13-progress.json').read_text());assert current['pid']==cap['pid']
    shutil.copyfile(ROOT/'r13-progress.json',progress_path)
progress=json.loads(progress_path.read_text());assert progress['pid']==cap['pid']
dtb=int(cap['page_directory'],16)
def pd(at):
    assert 0<=at<=len(ram)-4
    return struct.unpack_from('<I',ram,at)[0]
def physical(a):
    de=pd(dtb+(a>>22)*4);assert de&1,('PDE absent',hex(a))
    if de&128:return (de&0xffc00000)+(a&0x3fffff)
    te=pd((de&0xfffff000)+((a>>12)&1023)*4);assert te&1,('PTE absent',hex(a))
    return (te&0xfffff000)+(a&4095)
def read(a,n):
    assert 0<=n<=16384
    result=bytearray()
    while n:
        size=min(n,4096-(a&4095));at=physical(a);assert at+size<=len(ram)
        result.extend(ram[at:at+size]);n-=size;a+=size
    return bytes(result)
def u32(a):return struct.unpack('<I',read(a,4))[0]
def module(a):
    m=next((m for m in progress['modules'] if m['base']<=a<m['base']+m['bytes']),None)
    return {'name':m['name'],'base':hex(m['base']),'rva':hex(a-m['base'])} if m else None
exception_address=cap['bugcheck'][3];context_address=cap['bugcheck'][4]
exception={'code':hex(u32(exception_address)),'flags':hex(u32(exception_address+4)),'address':hex(u32(exception_address+12)),'parameters':[hex(u32(exception_address+20+4*n)) for n in range(min(u32(exception_address+16),15))]}
offsets={'ContextFlags':0,'Edi':156,'Esi':160,'Ebx':164,'Edx':168,'Ecx':172,'Eax':176,'Ebp':180,'Eip':184,'SegCs':188,'EFlags':192,'Esp':196,'SegSs':200}
exact_types=json.loads((REPORTS/'symbols-v13-object-types.json').read_text())
assert exact_types['source_sha256']==json.loads((ROOT/'inputs.json').read_text())['components']['ntoskrnl.exe']['sha256']
for name,offset in offsets.items():assert exact_types['types']['_CONTEXT']['members'][name]['offset']==offset
context={k:hex(u32(context_address+v)) for k,v in offsets.items()}
eip=int(context['Eip'],16);esp=int(context['Esp'],16)
code=read(eip,96);decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
instructions=[{'address':hex(i.address),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str} for i in decoder.disasm(code,eip)]
stack=read(esp,min(2048,4096-(esp&4095)))
candidates=[{'stack':hex(esp+n),'value':hex(v),'module':module(v)} for n in range(0,len(stack)-3,4) if (v:=struct.unpack_from('<I',stack,n)[0])>=0x80000000 and module(v)]
result={'utc':now(),'capture':str(folder),'bugcheck':[hex(v) for v in cap['bugcheck']],'exception':exception,'context':context,'fault_module':module(eip),'code':code.hex(),'instructions':instructions,'stack_code_candidates':candidates,'offline_saved_guest_RAM_only':True}
(folder/'analysis.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
report('bugcheck-analysis.json',result);print(json.dumps(result,indent=2))
