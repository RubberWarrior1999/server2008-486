"""Packaged paired-PIT profiles, native HAL ownership handoff and IRQ0 body."""
import struct,itertools
from common import *
import fixture_stage5 as f
import pit_dual7 as dual
from test_dual7 import DualPit
import pefile
from unicorn import UC_HOOK_INSN,UC_HOOK_CODE
from unicorn.x86_const import *

f.META=json.loads((REPORTS/'etapa7-candidatos.json').read_text())['components'];f.image.cache_clear()
KBASE=0x804d7000

def machine(name,base):
    u=f.machine(name,base);p=DualPit();u.hook_add(UC_HOOK_INSN,p.input,None,1,0,UC_X86_INS_IN)
    u.hook_add(UC_HOOK_INSN,p.output,None,1,0,UC_X86_INS_OUT)
    if name=='hal':
        raw=f.image('kernel',KBASE);u.mem_map(KBASE,(len(raw)+4095)&~4095);u.mem_write(KBASE,raw)
        kernel=pefile.PE(data=Path(f.META['kernel']['path']).read_bytes())
        entry=next(s.address for s in kernel.DIRECTORY_ENTRY_EXPORT.symbols if s.name==b'KeSetTimeIncrement')
        hal=pefile.PE(data=Path(f.META['hal']['path']).read_bytes())
        imp=next(i.address-hal.OPTIONAL_HEADER.ImageBase for d in hal.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name==b'KeSetTimeIncrement')
        u.mem_write(base+imp,struct.pack('<I',KBASE+entry));u.mem_write(f.DATA+0x8000+0x18,b'\x04')
    return u,p

def call(u,base,rva,args=(),flags=0x202,budget=50000):
    before={r:u.reg_read(r) for r in [UC_X86_REG_EBX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]}
    f.prepare(u,list(args));u.reg_write(UC_X86_REG_EFLAGS,flags);u.emu_start(base+rva,f.STOP,count=budget)
    assert u.reg_read(UC_X86_REG_EIP)==f.STOP and u.reg_read(UC_X86_REG_ESP)==f.STACK+0x8004+len(args)*4
    for r,v in before.items():assert u.reg_read(r)==v
    return u.reg_read(UC_X86_REG_EAX)|(u.reg_read(UC_X86_REG_EDX)<<32)

def qpc(u,base,name):
    entry=0xb516 if name=='hal' else int(f.META[name]['labels']['qpc'],16)
    value=call(u,base,entry,[f.DATA]);assert struct.unpack('<Q',u.mem_read(f.DATA,8))[0]==dual.HZ
    return value

def sequence(name,base,flags):
    u,p=machine(name,base);state=base+int(f.META[name]['state_rva'],16)
    assert qpc(u,base,name)==0;epoch=p.ticks
    if name=='hal':
        call(u,base,0xb36a,flags=flags);call(u,base,0xb3a6,flags=flags)
        assert p.mode==2 and p.reload0==dual.HAL_RELOAD
        assert struct.unpack('<I',u.mem_read(state+56,4))[0]==1
        assert struct.unpack('<III',u.mem_read(KBASE+0x12c880,12))==(100144,100144,100144)
        for request in [0,1,10000,50000,100144,0xffffffff]:
            latches=p.latches;result=call(u,base,0xb3f2,[request],flags)
            assert result&0xffffffff==100144 and p.latches==latches
            assert u.reg_read(UC_X86_REG_EFLAGS)==flags
    period=p.reload0*dual.P2
    for gap in [13,65536,65549,131085,dual.HZ,dual.HZ*60,period-1]:
        p.step=gap;assert qpc(u,base,name)==p.ticks-epoch
    p.step=dual.HZ
    cycles=call(u,base,int(f.META[name]['labels']['virtual_cycles'],16),[0],flags)
    assert cycles==((p.ticks-epoch)*100000000//dual.HZ)&0xffffffffffffffff
    if name=='hal':
        p.step=17;call(u,base,0xb3d6,flags=flags)
        assert qpc(u,base,name)==p.ticks-epoch
        # Original IRQ0 body executes against the new counter and fixed period.
        u.mem_write(f.PCR+0x1c,struct.pack('<I',f.DATA+0x8000));u.mem_write(f.PCR+0x124,struct.pack('<I',f.DATA+0x4000))
        u.mem_write(f.PCR,struct.pack('<I',0xffffffff));u.mem_write(base+0x1254,struct.pack('<I',f.STUB))
        values=[]
        def boundary(m,addr,size,_):
            if addr==f.STUB:values.append(m.reg_read(UC_X86_REG_EAX));m.emu_stop()
        u.hook_add(UC_HOOK_CODE,boundary)
        for _ in range(3):
            u.mem_write(f.PCR+0x24,bytes(4));u.mem_write(f.DATA+0x8000+0x131,b'\0')
            u.mem_write(f.STACK+0x8000,struct.pack('<III',f.STOP,8,0x202))
            u.reg_write(UC_X86_REG_ESP,f.STACK+0x8000);u.reg_write(UC_X86_REG_EFLAGS,2)
            u.emu_start(base+0x124ec,f.STOP,count=30000)
            assert u.reg_read(UC_X86_REG_EIP)==f.STUB
        assert values==[100144]*3
    return {'component':name,'base':hex(base),'flags':hex(flags),'long_gap_cases':7,
        'joint_period_seconds':period/dual.HZ,'native_irq0_body':name=='hal',
        'real_kernel_ke_set_time_increment':name=='hal','irq0_resolution_ms':10.0144 if name=='hal' else None}

def stall(base,flags,duration):
    u,p=machine('hal',base);p.step=17
    call(u,base,0xb3a6,flags=flags);start=p.ticks
    for r in [UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]:u.reg_write(r,0x12345678)
    before={r:u.reg_read(r) for r in [UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]}
    call(u,base,0xb58a,[duration],flags,budget=2000000)
    assert all(u.reg_read(r)==v for r,v in before.items()) and u.reg_read(UC_X86_REG_EFLAGS)==flags
    assert (p.ticks-start)*1000000>=duration*dual.HZ
    return {'base':hex(base),'flags':hex(flags),'duration_us':duration,'elapsed_ticks':p.ticks-start}

def nmi_handoff(base):
    u,p=machine('hal',base);state=base+int(f.META['hal']['state_rva'],16);paused=False;transition_insns=0
    def stop(m,addr,size,_):
        nonlocal paused,transition_insns
        if struct.unpack('<I',m.mem_read(state+16,4))[0] and struct.unpack('<I',m.mem_read(state+60,4))[0]:transition_insns+=1
        if not paused and addr==base+0x17684:paused=True;m.emu_stop()
    handle=u.hook_add(UC_HOOK_CODE,stop);f.prepare(u,[]);u.emu_start(base+0xb3a6,f.STOP,count=30000)
    assert paused and struct.unpack('<I',u.mem_read(state+16,4))[0]==1
    context=u.context_save();snapshot=bytes(u.mem_read(state,64));latches=p.latches
    u.mem_write(f.STACK+0x1000,struct.pack('<II',f.STOP,0));u.reg_write(UC_X86_REG_ESP,f.STACK+0x1000)
    u.emu_start(base+0xb516,f.STOP,count=2000)
    assert u.reg_read(UC_X86_REG_EIP)==f.STOP and p.latches==latches
    assert bytes(u.mem_read(state,64))==snapshot
    u.context_restore(context);u.emu_start(u.reg_read(UC_X86_REG_EIP),f.STOP,count=30000)
    assert u.reg_read(UC_X86_REG_EIP)==f.STOP and struct.unpack('<I',u.mem_read(state+56,4))[0]==1
    assert transition_insns<400,transition_insns
    return {'base':hex(base),'cached_qpc_during_owned_transition':True,'transition_native_instruction_count':transition_insns,
        'hardware_smi_latency_measured':False}

def main():
    rows=[]
    for name,bases in [('hal',[0x80010000,0x90010000]),('winload',[0x400000,0x804d7000]),('bootmgr',[0x400000])]:
        rows += [sequence(name,*v) for v in itertools.product(bases,[2,0x202,0x646])]
    reentry=[nmi_handoff(base) for base in [0x80010000,0x90010000]]
    stalls=[stall(*v) for v in itertools.product([0x80010000,0x90010000],[2,0x202],[0,1,1000,50000])]
    write_json('etapa7-pruebas-integracion-reloj.json',{'generated_utc':utc_now(),'status':'pass',
        'packaged_clock_sequences':len(rows),'long_gap_cases':len(rows)*7,'handoff_reentry_cases':len(reentry),
        'results':rows,'handoffs':reentry,'fixed_irq0_increment_100ns':100144,
        'packaged_stall_cases':len(stalls),'stall_results':stalls,
        'dynamic_hal_time_increment_supported':False,'actual_interrupt_delivery_validated':False,
        'limitations':['Stable-state gaps must remain below the paired period; bounded handoff still uses the PIT2 residue.',
            'The handoff executes native HAL programming and real kernel KeSetTimeIncrement with IF=0; physical latency/SMI is unmeasured.',
            'PIT/PIC devices are models; the native IRQ0 body stops at KeUpdateSystemTime.',
            'This improves QPC wrap recovery; it does not restore lost/coalesced system IRQ ticks or add S3/S4 support.']})
    print(json.dumps({'status':'pass','packaged_sequences':len(rows),'handoffs':len(reentry)}))

if __name__=='__main__':main()
