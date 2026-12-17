"""PIT2 regression plus cached-QPC reentry and synthetic-cycle arithmetic."""
import struct,random,itertools
from common import *
import test_clock_stage4 as old
import fixture_stage5 as f
import cycle_scale5 as scale
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UcError,UC_ERR_INSN_INVALID,UC_HOOK_INSN
from unicorn.x86_const import *

META=f.META;BASE=0x80010000


def configure():
    old.META=META['hal'];old.RAW=Path(META['hal']['path']).read_bytes()
    old.STATE=int(META['hal']['state_rva'],16);old.image.cache_clear()


def scale_cases():
    code=scale.build();u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(0x100000,4096);u.mem_write(0x100000,code);u.mem_map(0x200000,4096)
    rng=random.Random(0x486500);inputs=[0,1,1193182,1193182*60,0xffffffff,0x100000000,0xffffffffffffffff]
    inputs += [rng.getrandbits(64) for _ in range(3000)]
    for value in inputs:
        preserved={reg:0x12345678 for reg in [UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]}
        for reg,v in preserved.items():u.reg_write(reg,v)
        u.reg_write(UC_X86_REG_EAX,value&0xffffffff);u.reg_write(UC_X86_REG_EDX,value>>32)
        u.mem_write(0x200800,struct.pack('<I',0x100f00));u.reg_write(UC_X86_REG_ESP,0x200800)
        u.emu_start(0x100000,0x100f00,count=100)
        result=(u.reg_read(UC_X86_REG_EDX)<<32)|u.reg_read(UC_X86_REG_EAX)
        assert result==(value*scale.CYCLE_HZ//scale.PIT_HZ)&0xffffffffffffffff
        for reg,v in preserved.items():assert u.reg_read(reg)==v
    return len(inputs)


def seeded(base):
    u,pit=old.machine(base,17);old.call(u,base,0xb516,0)
    state=base+old.STATE;u.mem_write(state+8,struct.pack('<Q',0xfffffff0))
    u.mem_write(state+24,struct.pack('<QQ',0xfffffff0,0xfffffff0))
    return u,pit


def outer(u,base):
    u.mem_write(old.STACK+0x800,struct.pack('<II',old.STOP,old.FREQ));u.reg_write(UC_X86_REG_ESP,old.STACK+0x800)
    u.reg_write(UC_X86_REG_EFLAGS,0x202)


def reentry(base):
    u,pit=seeded(base);points=[];state=base+old.STATE
    def collect(m,address,size,_):
        if struct.unpack('<I',m.mem_read(state+16,4))[0]:points.append(address)
    u.hook_add(UC_HOOK_CODE,collect);outer(u,base);u.emu_start(base+0xb516,old.STOP,count=2000)
    tested=0
    for index in range(len(points)):
        u,pit=seeded(base);seen=0;stopped=False
        def stop_at(m,address,size,_):
            nonlocal seen,stopped
            if not stopped and struct.unpack('<I',m.mem_read(base+old.STATE+16,4))[0]:
                if seen==index:stopped=True;m.emu_stop()
                seen+=1
        u.hook_add(UC_HOOK_CODE,stop_at);outer(u,base);u.emu_start(base+0xb516,old.STOP,count=2000)
        assert stopped
        context=u.context_save();snapshot=bytes(u.mem_read(base+old.STATE,40));before=pit.latches
        active=struct.unpack_from('<I',snapshot,20)[0];expected=struct.unpack_from('<Q',snapshot,24+active)[0]
        u.mem_write(old.STACK+0x500,struct.pack('<II',old.STOP,old.FREQ));u.reg_write(UC_X86_REG_ESP,old.STACK+0x500)
        u.emu_start(base+0xb516,old.STOP,count=1000)
        actual=(u.reg_read(UC_X86_REG_EDX)<<32)|u.reg_read(UC_X86_REG_EAX)
        assert actual==expected and actual in [0xfffffff0,0x100000001]
        assert pit.latches==before and bytes(u.mem_read(base+old.STATE,40))==snapshot
        u.context_restore(context);u.emu_start(u.reg_read(UC_X86_REG_EIP),old.STOP,count=2000)
        assert ((u.reg_read(UC_X86_REG_EDX)<<32)|u.reg_read(UC_X86_REG_EAX))==0x100000001
        tested+=1
    return tested


def main():
    configure();arithmetic=scale_cases();qpc=carry=irq=stalls=beeps=0;rng=random.Random(0x5500)
    for base,flags in itertools.product([BASE,0x90010000],[2,0x202,0x646]):
        u,pit=old.machine(base,17,null_reads=3);value,_=old.call(u,base,0xb516,old.FREQ,flags)
        assert value==0 and struct.unpack('<Q',u.mem_read(old.FREQ,8))[0]==scale.PIT_HZ
        start=pit.ticks
        for _ in range(320):
            pit.step=rng.randrange(1,65536);value,_=old.call(u,base,0xb516,0,flags)
            assert value==pit.ticks-start;qpc+=1
        u.mem_write(base+old.STATE+8,struct.pack('<Q',0xfffffff0));pit.step=100
        value,_=old.call(u,base,0xb516,0,flags);assert value==0x100000054;carry+=1
        before={reg:u.reg_read(reg) for reg in old.ALLREGS};sp=before[UC_X86_REG_ESP]
        u.reg_write(UC_X86_REG_EFLAGS,flags);u.emu_start(base+0x124ec,base+0x124f1,count=1000)
        assert u.reg_read(UC_X86_REG_ESP)==sp-20 and u.reg_read(UC_X86_REG_EFLAGS)==flags
        for reg in old.ALLREGS:
            if reg!=UC_X86_REG_ESP:assert u.reg_read(reg)==before[reg]
        irq+=1
    for base,flags,duration in itertools.product([BASE,0x90010000],[2,0x202],[0,1,31,1000,50000,1000001,0xffffffff]):
        for step in ([65535] if duration>50000 else [1,17,1024,65535,65536+13]):
            u,pit=old.machine(base,step);_,initial=old.call(u,base,0xb58a,duration,flags)
            assert pit.ticks*1000000>=duration*scale.PIT_HZ
            assert u.reg_read(UC_X86_REG_EFLAGS)==flags
            for reg,value in initial.items():assert u.reg_read(reg)==value
            stalls+=1
    for base,hz in itertools.product([BASE,0x90010000],[0,440,1000,0xffffffff]):
        u,pit=old.machine(base,17);value,_=old.call(u,base,0x11e48,hz)
        assert value&0xffffffff==0 and not pit.program and pit.speaker==0xae;beeps+=1
    nested=sum(reentry(base) for base in [BASE,0x90010000])
    guard=0
    for base in [BASE,0x90010000]:
        u,pit=seeded(base);u.mem_write(base+old.STATE+16,struct.pack('<I',1))
        try:old.call(u,base,0xb58a,1)
        except UcError as error:assert error.errno==UC_ERR_INSN_INVALID;guard+=1
        else:raise AssertionError('Reentrant stall was not rejected')
    # A whole missed period is still unobservable; explicitly retain this limitation.
    aliases=[]
    for step in [13,65536+13,2*65536+13]:
        u,pit=old.machine(BASE,step);old.call(u,BASE,0xb516,0);value,_=old.call(u,BASE,0xb516,0)
        assert value==13;aliases.append({'actual_ticks':step,'reported_ticks':value})
    report={'generated_utc':utc_now(),'status':'pass','scale_arithmetic_cases':arithmetic,
        'bounded_qpc_cases':qpc,'qword_carry_cases':carry,'irq_checkpoint_cases':irq,'stall_cases':stalls,
        'beep_ownership_cases':beeps,'qpc_reentry_boundaries':nested,'reentrant_stall_rejection_cases':guard,
        'multiwrap_counterexample':aliases,'hardware_io_and_nmi_transition_modeled':True,
        'exact_multiwrap_recovery':False,'full_hardware_validation':False}
    write_json('etapa5-pruebas-reloj-unidades.json',report)
    print(json.dumps({k:v for k,v in report.items() if k.endswith('_cases') or k in ['status','qpc_reentry_boundaries']}))


if __name__=='__main__':main()
