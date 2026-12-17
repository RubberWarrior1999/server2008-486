"""Integer counter machine code and original Vista PM-stall consumer in isolation.

PIT I/O is scripted. The elapsed bound is supplied by the fixture, not solved
for physical hardware. No production clock is claimed without that provider.
"""
import struct
import random
from fractions import Fraction
from functools import lru_cache
from common import *
import pit_counter_486 as counter
import pit_reader
import hal_486_tlb_candidate as hal
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_INSN
from unicorn.x86_const import *

CODE,STATE,STACK,STOP=0x100000,0x200000,0x300000,0x100f00
BODY,LABELS=counter.build()


def updater():
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    for a in [CODE,STATE,STACK]:u.mem_map(a,4096)
    u.mem_write(CODE,BODY)
    return u


def update(u,state,raw,bound,reload,flags=0x202):
    u.mem_write(STATE,struct.pack('<IIIII',*state))
    u.mem_write(STACK+0x800,struct.pack('<IIIII',STOP,STATE,raw&0xffffffff,bound&0xffffffff,reload&0xffffffff))
    preserve={UC_X86_REG_EBX:0xaabbccdd,UC_X86_REG_ECX:0x11223344,UC_X86_REG_ESI:0x22334455,
              UC_X86_REG_EDI:0x33445566,UC_X86_REG_EBP:0x44556677}
    for reg,value in preserve.items():u.reg_write(reg,value)
    u.reg_write(UC_X86_REG_ESP,STACK+0x800);u.reg_write(UC_X86_REG_EFLAGS,flags)
    u.emu_start(CODE,STOP,count=300)
    assert u.reg_read(UC_X86_REG_ESP)==STACK+0x814 and u.reg_read(UC_X86_REG_EFLAGS)==flags
    for reg,value in preserve.items():assert u.reg_read(reg)==value
    return (u.reg_read(UC_X86_REG_EAX),u.reg_read(UC_X86_REG_EDX),
            list(struct.unpack('<IIIII',u.mem_read(STATE,20))))


@lru_cache(maxsize=2)
def hal_image(base):
    p=pefile.PE(data=hal.SOURCE.read_bytes());p.relocate_image(base)
    return p.get_memory_mapped_image()


def stall_case(base,start_pm,start_raw,step,target):
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    image=hal_image(base);u.mem_map(base,(len(image)+4095)&~4095);u.mem_write(base,image)
    for a in [STATE,STACK,CODE]:u.mem_map(a,4096)
    # Test-only replacement for the exact port-reader callee used by this path.
    # Use absolute addresses only in this private fixture; no emitted PE relocation claim.
    shim=bytearray(bytes.fromhex('9c fa e8')+struct.pack('<i',0x200-7)+bytes.fromhex('6800000100 68ffff0000 50 6800002000 e8'))
    call_offset=len(shim);shim.extend(bytes(4))
    struct.pack_into('<i',shim,call_offset,0x400-(call_offset+4))
    shim.extend(bytes.fromhex('85d2 7504 9d c20400 0f0b'))
    u.mem_write(CODE,bytes(shim));u.mem_write(CODE+0x200,pit_reader.build());u.mem_write(CODE+0x400,BODY)
    u.mem_write(base+0x1186c,b'\xe9'+struct.pack('<I',(CODE-(base+0x1186c+5))&0xffffffff))
    u.mem_write(base+0x14a18,bytes(8));u.mem_write(base+0x14a3c,struct.pack('<I',0xe08))
    u.mem_write(STATE,struct.pack('<IIIII',1,start_raw,start_pm,0,65536))
    u.mem_write(STACK+0x800,struct.pack('<II',STOP,target));u.reg_write(UC_X86_REG_ESP,STACK+0x800)
    u.reg_write(UC_X86_REG_EFLAGS,0x202)
    ticks=0;latched=None;byte_index=0;reads=0
    def out_port(machine,port,size,value,_):
        nonlocal ticks,latched,byte_index,reads
        assert (port,size,value)==(0x43,1,0)
        ticks+=step;latched=(start_raw-ticks)%65536;byte_index=0;reads+=1
    def in_port(machine,port,size,_):
        nonlocal byte_index
        assert (port,size)==(0x40,1)
        value=(latched>>(8*byte_index))&255;byte_index+=1;return value
    u.hook_add(UC_HOOK_INSN,out_port,None,1,0,UC_X86_INS_OUT)
    u.hook_add(UC_HOOK_INSN,in_port,None,1,0,UC_X86_INS_IN)
    u.emu_start(base+0xac12,STOP,count=2000000)
    assert u.reg_read(UC_X86_REG_EIP)==STOP and reads>=2
    elapsed=int(Fraction(ticks-step)*Fraction(3579545,1193182))
    quantum=int(Fraction(step)*Fraction(3579545,1193182))+2
    assert target<=elapsed<=target+quantum,(start_pm,start_raw,step,target,elapsed,reads)
    return {'base':hex(base),'start_pm':start_pm,'start_raw':start_raw,'step_ticks':step,
            'target_pm_ticks':target,'elapsed_pm_ticks':elapsed,'reads':reads}


def main():
    rng=random.Random(0x4868254);u=updater();cases=0
    for reload in [17,1000,65536]:
        raw=reload if reload<65536 else 0
        value,status,state=update(u,[0,0,0,0,0],raw,0,reload)
        assert value==status==0 and state==[1,0,0,0,reload]
        total=0
        for _ in range(1200):
            delta=rng.randrange(reload);phase=(state[1]-delta)%reload
            raw=phase if phase else reload if reload<65536 else 0
            bound=rng.randrange(delta,reload)
            value,status,state=update(u,state,raw,bound,reload,flags=0x646)
            total+=delta
            quotient,remainder=divmod(total*3579545,1193182)
            assert status==0 and value==quotient&0xffffff
            assert state==[1,phase,quotient&0xffffff,remainder,reload]
            cases+=1
    negatives=0
    valid=[1,100,0xfffff0,0,65536]
    for raw,bound,reload in [(1,65536,65536),(1,-1,65536),(1,1,1),(1,1,65537),
                            (65536,1,65536),(99,0,65536),(1,1,1000)]:
        _,status,state=update(u,valid,raw,bound,reload)
        assert status==0xc000000d and state==valid;negatives+=1
    CANDIDATES.mkdir(exist_ok=True)
    (CANDIDATES/'pit-pm24-bounded-update.experimental.bin').write_bytes(BODY)
    stall=[]
    for base in [0x80010000,0x90010000]:
        for start_pm in [0,0xfffff0]:
            for start_raw in [0,1,65535]:
                for step in [1,17,1024]:
                    for target in [1,10,1000]:stall.append(stall_case(base,start_pm,start_raw,step,target))
    write_json('etapa3-pruebas-contador-pit.json',{'generated_utc':utc_now(),'status':'pass',
        'bounded_counter_cases':cases,'invalid_argument_no_state_change_cases':negatives,
        'original_hal_stall_cases':len(stall),'stall_results':stall,'code_bytes':len(BODY),'code_sha256':sha256(BODY),
        'native_stall_rva':'0xac12','hardware_ports_accessed':False,'complete_hal_implemented':False,
        'limitations':['Elapsed bound and stable PIT mode/reload are provided by the test fixture.',
            'No physical/86Box bound provider, clock IRQ integration or reprogramming tracking is implemented.',
            'The test-only PM reader shim is not a deployable replacement and assumes subperiod sampling.',
            'Time is compared to controlled virtual ticks, not host wall time.']})
    print(json.dumps({'status':'pass','counter_cases':cases,'negative_cases':negatives,'native_stall_cases':len(stall),'code_bytes':len(BODY)}))


if __name__=='__main__':main()
