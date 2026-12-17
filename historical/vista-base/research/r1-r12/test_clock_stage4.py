"""Execute packaged HAL PIT2 backend against explicit device models."""
import struct,itertools,random
from functools import lru_cache
from common import *
import pefile
import pit_hal_backend4 as backend
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_INSN,UC_HOOK_CODE,UcError
from unicorn.x86_const import *

STACK,STOP,FREQ=0x30000000,0x30001000,0x30002000
META=json.loads((REPORTS/'etapa4-candidatos.json').read_text())['components']['hal']
RAW=Path(META['path']).read_bytes();STATE=int(META['clock_state_rva'],16)
ALLREGS=[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,
    UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]


class Pit:
    def __init__(self,step=17,null_reads=0,phase=12345):
        self.step=step;self.null_reads=null_reads;self.ticks=0;self.origin=phase
        self.latch=None;self.index=0;self.status=False;self.program=[];self.speaker=0xae
        self.latches=0;self.initialized=False;self.pending_load=[];self.before_read=None
    def output(self,u,port,size,value,_):
        assert size==1 and not u.reg_read(UC_X86_REG_EFLAGS)&0x200
        assert port in [0x61,0x43,0x42],hex(port)
        if port==0x61:self.speaker=value
        elif port==0x43:
            if value==0xb4:self.program.append(value);self.pending_load=[]
            elif value==0xe8:self.status=True
            elif value==0x80:
                assert self.initialized
                self.ticks+=self.step;self.latch=(self.origin-self.ticks)&65535
                self.index=0;self.latches+=1
            else:raise AssertionError(hex(value))
        else:
            self.pending_load.append(value)
            if len(self.pending_load)==2:
                assert self.pending_load==[0,0];self.initialized=True
    def input(self,u,port,size,_):
        assert size==1 and not u.reg_read(UC_X86_REG_EFLAGS)&0x200
        if port==0x61:return self.speaker
        assert port==0x42,hex(port)
        if self.status:
            self.status=False
            if self.null_reads:self.null_reads-=1;return 0x74
            return 0x34
        assert self.latch is not None and self.index<2
        value=self.latch>>(8*self.index)&255;self.index+=1
        if self.before_read:self.before_read(self)
        return value


@lru_cache(maxsize=2)
def image(base):
    p=pefile.PE(data=RAW);p.relocate_image(base);return p.get_memory_mapped_image()


def machine(base,step=17,**kwargs):
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    data=image(base);u.mem_map(base,(len(data)+4095)&~4095);u.mem_write(base,data)
    u.mem_map(STACK,0x4000);pit=Pit(step,**kwargs)
    u.hook_add(UC_HOOK_INSN,pit.output,None,1,0,UC_X86_INS_OUT)
    u.hook_add(UC_HOOK_INSN,pit.input,None,1,0,UC_X86_INS_IN)
    return u,pit


def call(u,base,rva,arg,flags=0x202,budget=16000000):
    initial={r:0x11110000+i*0x111 for i,r in enumerate(ALLREGS) if r!=UC_X86_REG_ESP}
    for r,v in initial.items():u.reg_write(r,v)
    u.mem_write(STACK+0x800,struct.pack('<II',STOP,arg));u.reg_write(UC_X86_REG_ESP,STACK+0x800)
    u.reg_write(UC_X86_REG_EFLAGS,flags);u.emu_start(base+rva,STOP,count=budget)
    assert u.reg_read(UC_X86_REG_EIP)==STOP
    assert u.reg_read(UC_X86_REG_ESP)==STACK+0x808
    for r in [UC_X86_REG_EBX,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]:assert u.reg_read(r)==initial[r]
    return (u.reg_read(UC_X86_REG_EDX)<<32)|u.reg_read(UC_X86_REG_EAX),initial


def main():
    qpc_cases=0;carry_cases=0;irq_cases=0;stall_cases=[];rng=random.Random(0x486444)
    for base,flags,null_reads in itertools.product([0x80010000,0x90010000],[2,0x202,0x646],[0,3]):
        u,pit=machine(base,17,null_reads=null_reads)
        result,_=call(u,base,0xb516,FREQ,flags)
        assert result==0 and struct.unpack('<Q',u.mem_read(FREQ,8))[0]==backend.HZ
        assert pit.speaker==0xad and pit.program==[0xb4]
        start=pit.ticks
        for k in range(160):
            pit.step=rng.randrange(1,65536)
            result,_=call(u,base,0xb516,FREQ if k%2 else 0,flags)
            assert result==pit.ticks-start;qpc_cases+=1
        # Check low DWORD carry without waiting for billions of physical ticks.
        u.mem_write(base+STATE+8,struct.pack('<Q',0xfffffff0));pit.step=100
        result,_=call(u,base,0xb516,0,flags);assert result==0x100000054;carry_cases+=1
        # Enter the actual IRQ0 detour and stop after its original five PUSHes.
        before={r:u.reg_read(r) for r in ALLREGS};u.reg_write(UC_X86_REG_EFLAGS,flags)
        sp=before[UC_X86_REG_ESP];u.emu_start(base+0x124ec,base+0x124f1,count=1000)
        assert u.reg_read(UC_X86_REG_ESP)==sp-20 and u.reg_read(UC_X86_REG_EFLAGS)==flags
        for r in ALLREGS:
            if r!=UC_X86_REG_ESP:assert u.reg_read(r)==before[r]
        assert struct.unpack('<IIIII',u.mem_read(sp-20,20))==(before[UC_X86_REG_EDI],before[UC_X86_REG_ESI],
            before[UC_X86_REG_EBX],before[UC_X86_REG_EBP],sp)
        irq_cases+=1
    for base,flags,duration in itertools.product([0x80010000,0x90010000],[2,0x202],[0,1,31,1000,50000,1000001,0xffffffff]):
        steps=[65535] if duration>50000 else [1,17,1024,65535,65536+13]
        for step in steps:
            u,pit=machine(base,step);elapsed_start=pit.ticks
            _,initial=call(u,base,0xb58a,duration,flags)
            assert u.reg_read(UC_X86_REG_EFLAGS)==flags
            for r,value in initial.items():assert u.reg_read(r)==value
            assert pit.ticks*1000000>=duration*backend.HZ
            if duration==0:assert pit.latches==0 and not pit.program
            stall_cases.append({'base':hex(base),'flags':hex(flags),'microseconds':duration,
                'ticks_per_read':step,'elapsed_ticks':pit.ticks,'latches':pit.latches,'not_early':True})
    # Indistinguishable hardware traces: a missed whole period cannot be recovered.
    aliases=[]
    for step in [13,65536+13,2*65536+13]:
        u,pit=machine(0x80010000,step);call(u,0x80010000,0xb516,0)
        value,_=call(u,0x80010000,0xb516,0);assert value==13
        aliases.append({'actual_delta_ticks':step,'reported_delta_ticks':value,'expected_ambiguity':step!=13})
    loader_cases=0
    loader_meta=json.loads((REPORTS/'etapa4-candidatos.json').read_text())['components']['winload']
    loader_raw=Path(loader_meta['path']).read_bytes()
    for base,flags in itertools.product([0x400000,0x804d7000],[2,0x202,0x646]):
        u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
        pe=pefile.PE(data=loader_raw);pe.relocate_image(base);data=pe.get_memory_mapped_image()
        u.mem_map(base,(len(data)+4095)&~4095);u.mem_write(base,data);u.mem_map(STACK,0x4000)
        pit=Pit(17);u.hook_add(UC_HOOK_INSN,pit.output,None,1,0,UC_X86_INS_OUT)
        u.hook_add(UC_HOOK_INSN,pit.input,None,1,0,UC_X86_INS_IN)
        for index,expected in enumerate([0,17,34]):
            u.mem_write(STACK+0x800,struct.pack('<I',STOP));u.reg_write(UC_X86_REG_ESP,STACK+0x800)
            for reg in [UC_X86_REG_EBX,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]:u.reg_write(reg,0x12345678)
            u.reg_write(UC_X86_REG_EFLAGS,flags);u.emu_start(base+0x7a9f,STOP,count=3000)
            assert (u.reg_read(UC_X86_REG_EDX)<<32)|u.reg_read(UC_X86_REG_EAX)==expected
            assert u.reg_read(UC_X86_REG_ESP)==STACK+0x804
            for reg in [UC_X86_REG_EBX,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]:assert u.reg_read(reg)==0x12345678
            loader_cases+=1
    report={'generated_utc':utc_now(),'status':'pass','candidate_sha256':sha256(RAW),
        'qpc_exact_under_subperiod_contract_cases':qpc_cases,'qword_carry_cases':carry_cases,
        'original_irq_prolog_checkpoint_cases':irq_cases,'stall_cases':len(stall_cases),'stall_results':stall_cases,
        'loader_counter_whole_function_cases':loader_cases,
        'multiwrap_ambiguity_demonstrated':aliases,'hardware_ports_modeled':True,
        'full_hal_or_hardware_validated':False,'long_gap_exact_qpc_solved':False,
        'limitations':['Counter epoch is exact only when consecutive samples are <65536 PIT ticks apart.',
            'PIT2 must remain exclusive; actual IRQ0 cadence/latency and NMI/SMI/DMA were not validated.',
            'Busy waits conservatively lose missed wraps and may over-wait; they do not reconstruct exact long-gap time.',
            'Device initialization/read latch and interrupt privilege delivery are explicit models.']}
    write_json('etapa4-pruebas-reloj.json',report)
    print(json.dumps({k:v for k,v in report.items() if k in ['status','qpc_exact_under_subperiod_contract_cases',
        'qword_carry_cases','original_irq_prolog_checkpoint_cases','stall_cases','long_gap_exact_qpc_solved']}))


if __name__=='__main__':main()
