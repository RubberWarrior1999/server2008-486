"""Decode the recorded WinSAT codec fault from guest RAM, offline only."""
from common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import argparse

parser=argparse.ArgumentParser();parser.add_argument('--capture',type=Path);args=parser.parse_args()
if args.capture:folder=args.capture.resolve()
elif (REPORTS/'winsat-fault-analysis.json').exists():folder=Path(json.loads((REPORTS/'winsat-fault-analysis.json').read_text())['offline_guest_capture'])
else:folder=Path(json.loads((REPORTS/'oobe-winsat-capture.json').read_text())['folder'])
assert folder.is_relative_to(REPORTS)
cap=json.loads((folder/'state.json').read_text())
ram=(folder/'guest-ram.bin').read_bytes();assert sha(ram)==cap['sha256']
state=json.loads((folder/'WinSAT.exe-thread-state.json').read_text())
assert state['pid']==cap['VM_pid']
dtb=int(state['page_directory'],16)
def u32p(at):
    assert 0<=at<=len(ram)-4
    return struct.unpack_from('<I',ram,at)[0]
def physical(at):
    de=u32p(dtb+(at>>22)*4)
    if not de&1:raise ValueError('PDE absent')
    if de&128:return (de&0xffc00000)+(at&0x3fffff)
    te=u32p((de&0xfffff000)+((at>>12)&1023)*4)
    if not te&1:raise ValueError('PTE absent')
    return (te&0xfffff000)+(at&4095)
def read(at,n):
    result=bytearray()
    while n:
        size=min(n,4096-(at&4095));off=physical(at)
        result.extend(ram[off:off+size]);at+=size;n-=size
    return bytes(result)
module=next(m for m in state['modules'] if m['name'].lower()=='wmvencod.dll')
rva=0xba458;eip=module['base']+rva
code=read(eip,80)
result={'utc':now(),'offline_guest_capture':str(folder),'event':'Application Error 1000',
        'process':'WinSAT.exe','guest_PID':state['guest_process'],'module':'wmvencod.dll',
        'module_base':hex(module['base']),'exception':'0xc000001d','fault_RVA':hex(rva),
        'fault_VA':hex(eip),'code':code.hex(),
        'instructions':[{'address':hex(i.address),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str} for i in Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,eip)]}
report('winsat-fault-analysis.json',result)
(folder/'analysis.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
print(json.dumps(result,indent=2))
