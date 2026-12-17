"""Native HAL timer initialization/callbacks, with explicit PIT I/O fixtures."""
import struct,itertools
from common import *
import fixture_stage5 as f
import pefile
from test_clock_stage4 import Pit
from unicorn import UC_HOOK_INSN,UC_HOOK_CODE
from unicorn.x86_const import *

OLD=json.loads((REPORTS/'etapa5-candidatos.json').read_text())['components']['hal']
NEW=json.loads((REPORTS/'etapa6-candidatos.json').read_text())['components']['hal']
REGS=[UC_X86_REG_EBX,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]

def machine(base,candidate=True):
    f.META['hal']=NEW if candidate else OLD;f.image.cache_clear()
    u=f.machine('hal',base);pit=Pit(17);io=[];kernel_calls=[]
    def output(m,port,size,value,_):
        io.append(('out',port,size,value))
        if port==0x40 or port==0x43 and value==0x34:
            assert size==1
            return
        if port in [0x20,0x21,0xa0,0xa1]:assert size==1;return
        pit.output(m,port,size,value,_)
    def input(m,port,size,_):
        io.append(('in',port,size))
        if not candidate and port==0 and size==4:
            m.emu_stop();return 0
        if port in [0x20,0x21,0xa0,0xa1]:assert size==1;return 0xff
        return pit.input(m,port,size,_)
    u.hook_add(UC_HOOK_INSN,output,None,1,0,UC_X86_INS_OUT)
    u.hook_add(UC_HOOK_INSN,input,None,1,0,UC_X86_INS_IN)
    p=pefile.PE(data=Path((NEW if candidate else OLD)['path']).read_bytes())
    imports={i.name.decode():i.address-p.OPTIONAL_HEADER.ImageBase for d in p.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name}
    u.mem_write(base+imports['KeSetTimeIncrement'],struct.pack('<I',f.STUB))
    def api(m,address,size,_):
        if address==f.STUB:
            sp=m.reg_read(UC_X86_REG_ESP);kernel_calls.append(struct.unpack('<II',m.mem_read(sp+4,8)))
            f.finish_api(m,0,8)
    u.hook_add(UC_HOOK_CODE,api)
    return u,pit,io,kernel_calls

def call(u,base,rva,args=(),flags=0x202):
    f.prepare(u,list(args));u.reg_write(UC_X86_REG_EFLAGS,flags)
    before={r:u.reg_read(r) for r in REGS}
    u.emu_start(base+rva,f.STOP,count=10000)
    assert u.reg_read(UC_X86_REG_EIP)==f.STOP
    assert u.reg_read(UC_X86_REG_ESP)==f.STACK+0x8004+len(args)*4
    for r,v in before.items():assert u.reg_read(r)==v
    return u.reg_read(UC_X86_REG_EAX),u.reg_read(UC_X86_REG_EDX)

def phase_selector(base,candidate,hpet):
    u,pit,io,_=machine(base,candidate);u.mem_write(base+0x13d14,bytes([hpet]))
    u.reg_write(UC_X86_REG_EDI,1);f.prepare(u,[])
    u.emu_start(base+0x229fd,base+0x22a3b,count=100)
    assert u.reg_read(UC_X86_REG_EIP)==base+0x22a3b
    values=[struct.unpack('<I',u.mem_read(base+r,4))[0] for r in [0x14164,0x14168,0x1415c,0x14144]]
    expected=[1,0,0,base+0x3508] if candidate else ([3,4,4,base+0x2d40] if hpet else [1,2,2,base+0x3508])
    assert values==expected,(values,expected)
    assert not io
    return {'base':hex(base),'candidate':candidate,'hpet_flag':hpet,'profile_stall_qpc_pointer':values}

def missing_pm_reference(base,entry):
    u,pit,io,_=machine(base,False)
    f.prepare(u,[]);u.emu_start(base+entry,f.STOP,count=10000)
    assert u.reg_read(UC_X86_REG_EIP)!=f.STOP and io[-1]==('in',0,4),io
    return {'base':hex(base),'entry':hex(entry),'native_stage5_io_port':0,'width':4,'reproduced':True}

def sequence(base,flags,hpet,legacy_source):
    u,pit,io,kernel_calls=machine(base)
    for r in [0x1415c,0x14168,0x13ec4]:u.mem_write(base+r,struct.pack('<I',legacy_source))
    u.mem_write(base+0x13d14,bytes([hpet]));u.mem_write(base+0x13e78,b'\x01')
    u.mem_write(f.DATA+0x8000+0x18,b'\x04')
    assert call(u,base,0xb36a,flags=flags)[0]==0
    assert struct.unpack('<I',u.mem_read(base+0x1416c,4))[0]==base+0x124ec
    assert struct.unpack('<I',u.mem_read(base+0x13ec4,4))[0]==2
    assert bytes(u.mem_read(base+0x13d14,1))==b'\0' and bytes(u.mem_read(base+0x13e78,1))==b'\0'
    for r in [0x1415c,0x14168]:assert struct.unpack('<I',u.mem_read(base+r,4))[0]==0
    # QPC initializes PIT2; native clock initialization then programs PIT0 only.
    call(u,base,0xb516,[f.DATA],flags);assert struct.unpack('<Q',u.mem_read(f.DATA,8))[0]==1193182
    call(u,base,0xb3a6,flags=flags)
    assert len(kernel_calls)==1 and kernel_calls[0][0]>=kernel_calls[0][1]>0
    assert pit.program==[0xb4] and pit.initialized
    for request in [0,9990,10000,100000,0xffffffff]:
        maximum=struct.unpack('<I',u.mem_read(base+0x130d4,4))[0]
        index=max(1,min(request//0x2706,maximum))
        expected=struct.unpack('<I',u.mem_read(base+0x3270+index*8,4))[0]
        assert call(u,base,0xb3f2,[request],flags)[0]==expected
        call(u,base,0xb3d6,flags=flags)
    assert u.reg_read(UC_X86_REG_EFLAGS)&0x200==flags&0x200
    # Both published and legacy carry entry points must sample PIT, preserving
    # all state visible to their caller; no obsolete PM reads are permitted.
    for entry in [0xb95c,0xad8c]:
        before={r:u.reg_read(r) for r in REGS+[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX]}
        latches=pit.latches;call(u,base,entry,flags=flags)
        assert pit.latches==latches+1 and u.reg_read(UC_X86_REG_EFLAGS)==flags
        assert all(u.reg_read(r)==v for r,v in before.items())
    # Native save/restore dispatch with custom selector 0 is a no-op, not a
    # claim of suspend continuity. Native S0 transition is separately tested.
    count=len(io)
    call(u,base,0xb54a,flags=flags);call(u,base,0xb56e,flags=flags)
    assert len(io)==count
    assert all(row[1] in [0x40,0x42,0x43,0x61] for row in io)
    assert pit.program==[0xb4]
    return {'base':hex(base),'flags':hex(flags),'seed_hpet':hpet,'seed_source':legacy_source,
        'io_operations':len(io),'pit2_programs':len(pit.program),'native_time_increment_calls':len(kernel_calls)}

def s0_transition(base):
    u,pit,io,_=machine(base);call(u,base,0xb36a)
    request=f.DATA;frame=f.DATA+0x200
    u.mem_write(request+0x60,struct.pack('<I',frame));u.mem_write(frame+0xc,struct.pack('<I',1))
    boundaries=[]
    def api(m,addr,size,_):
        if addr==base+0x18bcc:boundaries.append('HalpAcpiFlushCache');f.finish_api(m,0,0)
    u.hook_add(UC_HOOK_CODE,api)
    assert call(u,base,0xb052,[request])[0]==0
    assert len(boundaries)==1 and not io
    return {'base':hex(base),'s0_transition_without_pm_read':True,'cache_flush_boundary_modeled':True}

def irq_body(base,request):
    u,pit,io,_=machine(base);u.mem_write(f.DATA+0x8000+0x18,b'\x04')
    call(u,base,0xb36a);call(u,base,0xb3a6)
    old_increment=struct.unpack('<I',u.mem_read(base+0x13ec8,4))[0]
    chosen=call(u,base,0xb3f2,[request])[0]
    u.mem_write(f.PCR+0x1c,struct.pack('<I',f.DATA+0x8000))
    u.mem_write(f.PCR+0x124,struct.pack('<I',f.DATA+0x4000))
    u.mem_write(f.PCR,struct.pack('<I',0xffffffff))
    u.mem_write(base+0x1254,struct.pack('<I',f.STUB+0x100))
    updates=[]
    def boundary(m,address,size,_):
        if address==f.STUB+0x100:
            updates.append(m.reg_read(UC_X86_REG_EAX));m.emu_stop()
    u.hook_add(UC_HOOK_CODE,boundary)
    for _ in range(3):
        u.mem_write(f.PCR+0x24,bytes(4));u.mem_write(f.DATA+0x8000+0x131,b'\0')
        u.mem_write(f.STACK+0x8000,struct.pack('<III',f.STOP,8,0x202))
        u.reg_write(UC_X86_REG_ESP,f.STACK+0x8000);u.reg_write(UC_X86_REG_EFLAGS,2)
        u.emu_start(base+0x124ec,f.STOP,count=10000)
        assert u.reg_read(UC_X86_REG_EIP)==f.STUB+0x100
    pending=struct.unpack('<I',u.mem_read(base+0x130d8,4))[0]
    assert pending==0 and updates==[old_increment,old_increment,chosen],(updates,chosen)
    assert pit.initialized and pit.program==[0xb4]
    assert any(row[0]=='out' and row[1]==0x20 and row[3]==0x60 for row in io)
    assert all(row[1] in [0x20,0x21,0xa0,0xa1,0x40,0x42,0x43,0x61] for row in io)
    return {'base':hex(base),'requested_increment':request,'kernel_time_updates':updates,
        'native_hal_begin_interrupt_executed':True,'native_pic_eoi_issued':True,
        'kernel_scheduler_and_interrupt_exit_executed':False}

def main():
    selectors=[phase_selector(*v) for v in itertools.product([0x80010000,0x90010000],[False,True],[0,1])]
    references=[missing_pm_reference(*v) for v in itertools.product([0x80010000,0x90010000],[0xb95c,0xad8c])]
    sequences=[sequence(*v) for v in itertools.product([0x80010000,0x90010000],[2,0x202,0x646],[0,1],[0,2,3,4])]
    transitions=[s0_transition(base) for base in [0x80010000,0x90010000]]
    irqs=[irq_body(*v) for v in itertools.product([0x80010000,0x90010000],[0,10000,50000,100000,0xffffffff])]
    write_json('etapa6-pruebas-temporizadores.json',{'generated_utc':utc_now(),'status':'pass',
        'native_selector_cases':len(selectors),'original_absent_pm_read_cases':len(references),
        'native_pit_sequence_cases':len(sequences),'native_s0_transition_cases':len(transitions),
        'native_irq0_body_cases':len(irqs),'irq0_results':irqs,
        'selectors':selectors,'reference_failures':references,'sequences':sequences,'transitions':transitions,
        'limitations':['PIT device and KeSetTimeIncrement/cache-flush service boundaries are models.',
            'ACPI.sys and hardware IRQ delivery are not exercised; no S3/S4 support is claimed.',
            'Unobserved PIT wraps remain ambiguous; these tests enforce subperiod sampling.']})
    print(json.dumps({'status':'pass','selectors':len(selectors),'original_pm_failures':len(references),
        'native_sequences':len(sequences),'s0_transitions':len(transitions)}))

if __name__=='__main__':main()
