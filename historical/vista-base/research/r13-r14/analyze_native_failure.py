"""Offline P24T phase-0 analysis using exact Vista symbols; no guest writes."""
from common import *
import bisect,pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

folder=REPORTS/'native-p24t-0x78';ram=(folder/'guest-ram.bin').read_bytes()
capture=json.loads((folder/'capture.json').read_text());assert sha(ram)==capture['sha256']
cpu=json.loads((folder/'cpu.json').read_text());base=int(cpu['kernel_base_hint'],16)
symbols=json.loads((PLAN/'evidencias/etapa5-simbolos.json').read_text())['components']['kernel']['symbols']
def pd(at):return struct.unpack_from('<I',ram,at)[0]
def physical(va,directory):
    de=pd(directory+(va>>22)*4)
    if not de&1:raise ValueError('PDE absent')
    if de&128:return (de&0xffc00000)+(va&0x3fffff)
    te=pd((de&0xfffff000)+((va>>12)&1023)*4)
    if not te&1:raise ValueError('PTE absent')
    return (te&0xfffff000)+(va&4095)
directories=[]
for directory in range(4096,len(ram),4096):
    de=pd(directory+768*4)
    if de&1 and de&0xfffff000==directory:
        try:
            at=physical(base,directory)
            if ram[at:at+2]==b'MZ':directories.append(directory)
        except (ValueError,struct.error):pass
assert len(directories)==1,directories
directory=directories[0]
def read(va,n):
    data=bytearray()
    while n:
        count=min(n,4096-(va&4095));at=physical(va,directory)
        assert at+count<=len(ram);data.extend(ram[at:at+count]);va+=count;n-=count
    return bytes(data)
def u32(va):return struct.unpack('<I',read(va,4))[0]
ordered=sorted((r['rva'],n) for n,r in symbols.items())
hal_symbols=json.loads((PLAN/'implementacion/informes/etapa3-simbolos-hal.json').read_text())['all_symbols']
halbase=0x88fb5000;halorder=sorted((r['rva'],n) for n,r in hal_symbols.items())
def describe(va):
    if base<=va<base+0x3ab000:b,s=base,ordered
    elif halbase<=va<halbase+0x29000:b,s=halbase,halorder
    else:return hex(va)
    at=bisect.bisect_right(s,(va-b,chr(0x10ffff)))-1
    return ('nt!' if b==base else 'hal!')+s[at][1]+'+'+hex(va-b-s[at][0]) if at>=0 else hex(va)
bugcheck=list(struct.unpack('<5I',read(base+symbols['KiBugCheckData']['rva'],20)))
assert bugcheck[0]==0x78
ptr=bugcheck[2];words=list(struct.unpack('<32I',read(ptr,128)))
result={'utc':now(),'capture_sha256':sha(ram),'page_directory':hex(directory),'kernel_base':hex(base),
        'bugcheck':[hex(v) for v in bugcheck],'parameter2_words':[hex(v) for v in words],
        'CPU_pc':describe(int(cpu['pc'],16))}
exception,context=words[:2]
for name,at,n in [('exception_record',exception,80),('context',context,716)]:
    try:result[name]={'address':hex(at),'words':[hex(v) for v in struct.unpack('<'+'I'*(n//4),read(at,n))]}
    except (ValueError,AssertionError,struct.error) as error:result[name]={'address':hex(at),'deferred':str(error)}
if 'words' in result['exception_record']:
    exc=[int(v,16) for v in result['exception_record']['words']]
    result['exception_summary']={'code':hex(exc[0]),'address':hex(exc[3]),'function':describe(exc[3]),'parameters':[hex(v) for v in exc[5:5+min(exc[4],15)]]}
    result['fault_code']=[f'{i.address:x}: {i.mnemonic} {i.op_str}' for i in Cs(CS_ARCH_X86,CS_MODE_32).disasm(read(exc[3],64),exc[3])]
if 'words' in result['context']:
    ctx=[int(v,16) for v in result['context']['words']]
    regs={name:ctx[off//4] for name,off in [('edi',0x9c),('esi',0xa0),('ebx',0xa4),('edx',0xa8),('ecx',0xac),('eax',0xb0),('ebp',0xb4),('eip',0xb8),('esp',0xc4)]}
    result['fault_registers']={n:hex(v) for n,v in regs.items()}
    frames=[];frame=regs['ebp'];seen=set()
    while frame not in seen and len(frames)<24:
        seen.add(frame)
        try:nxt,ret=struct.unpack('<II',read(frame,8))
        except (ValueError,struct.error,AssertionError):break
        frames.append({'frame':hex(frame),'return':hex(ret),'function':describe(ret)})
        if not frame<nxt<frame+32768:break
        frame=nxt
    result['frame_chain']=frames
report('native-p24t-0x78-analysis.json',result);print(json.dumps(result))
