"""Exact Vista #UD entry/IRETD and EH3, with explicit hardware/MM API models.

No Windows VM, real page manager, scheduler, DMA or hardware IRQ is involved.
The hardware privilege transition is supplied as an architectural stack frame.
"""
import itertools
import struct
import json
import os
from functools import lru_cache
from common import *
from types import SimpleNamespace
vs=SimpleNamespace(KERNEL=SOURCES/'ntoskrnl.exe',KERNEL_SHA=sha(pinned('ntoskrnl.exe')))
import bridge
cx8_sites=SimpleNamespace(sites=lambda:[])
lfh_candidate=SimpleNamespace(original_paths=lambda:[])
import pefile
from unicorn import Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_ERR_INSN_INVALID,UC_PROT_READ,UC_PROT_ALL
from unicorn.x86_const import *

FRAME,STACK,USER,DATA,ALIAS,MDL=0x30000000,0x31000000,0x32000000,0x37000128,0x91000128,0x35000000
KPCR,GDT,EXCEPTION,THREAD,USTACK,TEB=0xffdff000,0x36000000,0x38000000,0x39000000,0x34000000,0x3a000000
LIB=0x20000000
STOP=USER+0xf00
REGS=[UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]
CODE,RECORD=bridge.build()
CANDIDATE=os.environ.get('VISTA486_KERNEL_CANDIDATE')
SOURCE=Path(CANDIDATE).read_bytes() if CANDIDATE else vs.KERNEL.read_bytes()


def descriptor(base,access):
    return struct.pack('<HHBBBB',0xffff,base&65535,(base>>16)&255,access,0xcf,(base>>24)&255)


@lru_cache(maxsize=2)
def kernel_image(base):
    pe=pefile.PE(data=SOURCE);pe.relocate_image(base);image=pe.get_memory_mapped_image()
    return image


def machine(base,irql=0,count=1):
    image=kernel_image(base)
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(base,(len(image)+4095)&~4095);u.mem_write(base,image)
    if CANDIDATE:
        assert bytes(u.mem_read(base+bridge.CODE_RVA,len(CODE)))==CODE
        assert bytes(u.mem_read(base+bridge.HOOK,6))==bytes.fromhex(RECORD['hook_detour'])
    else:
        u.mem_map(base+bridge.CODE_RVA,4096);u.mem_write(base+bridge.CODE_RVA,CODE)
        u.mem_write(base+bridge.HOOK,bytes.fromhex(RECORD['hook_detour']))
    for a,n in [(FRAME,4096),(STACK,65536),(USER,4096),(DATA&~4095,4096),(ALIAS&~4095,4096),
                (MDL,4096),(KPCR,12288),(GDT,4096),(EXCEPTION,4096),(THREAD,8192),
                (USTACK,65536),(TEB,4096)]:u.mem_map(a,n)
    for offset,desc in [(8,descriptor(0,0x9a)),(16,descriptor(0,0x92)),(24,descriptor(0,0xfa)),
                        (32,descriptor(0,0xf2)),(48,descriptor(KPCR,0x92)),(56,descriptor(TEB,0xf2))]:
        u.mem_write(GDT+offset,desc)
    u.reg_write(UC_X86_REG_GDTR,(0,GDT,4095,0))
    for reg,value in [(UC_X86_REG_CS,8),(UC_X86_REG_SS,16),(UC_X86_REG_DS,16),
                      (UC_X86_REG_ES,16),(UC_X86_REG_FS,48),(UC_X86_REG_GS,16)]:u.reg_write(reg,value)
    u.reg_write(UC_X86_REG_DR7,0)
    u.mem_write(KPCR,struct.pack('<III',0xffffffff,STACK+65536,STACK))
    u.mem_write(KPCR+0x24,bytes([irql]));u.mem_write(KPCR+0x124,struct.pack('<I',THREAD))
    u.mem_write(THREAD+0x28,struct.pack('<III',STACK+65536,STACK,STACK+0xf000))
    u.mem_write(base+RECORD['symbols']['KeNumberProcessors'],bytes([count]))
    u.mem_write(base+RECORD['symbols']['MmUserProbeAddress'],struct.pack('<I',0x7fff0000))
    return u


class MemoryModel:
    def __init__(self,u,base,pointer=DATA,scenario='normal'):
        self.u,self.base,self.pointer,self.scenario=u,base,pointer,scenario
        self.resources={'allocated':False,'locked':False,'mapped':False}
        self.calls=[];self.eh3_executed=False;self.raised=False;self.cow_resolved=False
        self.names={base+RECORD['symbols'][n]:n for n in ['ProbeForRead','IoAllocateMdl','MmProbeAndLockPages',
            'MmMapLockedPagesSpecifyCache','MmUnmapLockedPages','MmUnlockPages','IoFreeMdl','RtlUnwind']}
    def arg(self,n):return struct.unpack('<I',self.u.mem_read(self.u.reg_read(UC_X86_REG_ESP)+4+4*n,4))[0]
    def ret(self,n,value=0):
        u=self.u;sp=u.reg_read(UC_X86_REG_ESP);target=struct.unpack('<I',u.mem_read(sp,4))[0]
        u.reg_write(UC_X86_REG_EAX,value);u.reg_write(UC_X86_REG_ESP,sp+4+4*n);u.reg_write(UC_X86_REG_EIP,target)
    def exception(self):
        u=self.u;self.raised=True
        registration=struct.unpack('<I',u.mem_read(KPCR,4))[0]
        u.mem_write(EXCEPTION,struct.pack('<IIIII',0xc0000005,0,0,u.reg_read(UC_X86_REG_EIP),0))
        sp=u.reg_read(UC_X86_REG_ESP)-0x200
        u.mem_write(sp,struct.pack('<IIIII',STOP,EXCEPTION,registration,EXCEPTION+0x100,0))
        u.reg_write(UC_X86_REG_ESP,sp)
        u.reg_write(UC_X86_REG_EIP,self.base+RECORD['symbols']['_except_handler3'])
    def trace(self,u,address,size,_):
        if address==self.base+RECORD['symbols']['_except_handler3']:self.eh3_executed=True
        if address==self.base+RECORD['labels']['atomic']:
            assert not u.reg_read(UC_X86_REG_EFLAGS)&0x200
            if self.resources['allocated']:assert all(self.resources.values())
            else:
                frame=u.reg_read(UC_X86_REG_ESI)
                assert struct.unpack('<H',u.mem_read(frame+0x6c,2))[0]==8
        name=self.names.get(address)
        if not name:return
        self.calls.append(name);r=self.resources
        assert u.reg_read(UC_X86_REG_EFLAGS)&0x200,('MM API with IF clear',name)
        if name=='ProbeForRead':
            assert self.arg(1) in [4,5] and self.arg(2)==1
            if self.scenario=='instruction_probe_exception':self.exception()
            else:self.ret(3)
        elif name=='IoAllocateMdl':
            assert [self.arg(i) for i in range(5)]==[self.pointer,8,0,0,0]
            assert not any(r.values())
            r['allocated']=self.scenario!='allocation_failure'
            if r['allocated']:
                u.mem_write(MDL,struct.pack('<IHHIIIII',0,32,0,0,0,self.pointer&~4095,8,self.pointer&4095))
            self.ret(5,MDL if r['allocated'] else 0)
        elif name=='MmProbeAndLockPages':
            assert r['allocated'] and [self.arg(i) for i in range(3)]==[MDL,int(self.pointer<0x80000000),2]
            if self.scenario in ['lock_exception','readonly_exception']:self.exception()
            else:
                if self.scenario=='cow':
                    u.mem_protect(self.pointer&~4095,4096,UC_PROT_ALL);self.cow_resolved=True
                r['locked']=True
                flags=0x802 if self.scenario=='io_space' else 0 if self.scenario=='missing_locked_flag' else 2
                u.mem_write(MDL+6,struct.pack('<H',flags));self.ret(3)
        elif name=='MmMapLockedPagesSpecifyCache':
            assert r['locked'] and [self.arg(i) for i in range(6)]==[MDL,0,1,0,0,16]
            r['mapped']=self.scenario!='mapping_failure'
            if self.scenario=='mapping_exception':r['mapped']=False;self.exception();return
            if r['mapped']:
                if self.scenario=='changed_before_mapping':u.mem_write(self.pointer,struct.pack('<Q',0xfedcba9876543210))
                u.mem_write(ALIAS,bytes(u.mem_read(self.pointer,8)))
            self.ret(6,ALIAS if r['mapped'] else 0)
        elif name=='MmUnmapLockedPages':
            assert r['mapped'] and [self.arg(i) for i in range(2)]==[ALIAS,MDL]
            u.mem_write(self.pointer,bytes(u.mem_read(ALIAS,8)));r['mapped']=False;self.ret(2)
        elif name=='MmUnlockPages':
            assert r['locked'] and not r['mapped'] and self.arg(0)==MDL
            r['locked']=False;self.ret(1)
        elif name=='IoFreeMdl':
            assert r['allocated'] and not r['locked'] and not r['mapped'] and self.arg(0)==MDL
            r['allocated']=False;self.ret(1)
        else:
            assert self.raised
            # Native Vista EH3 local unwind executes; global RtlUnwind boundary is modeled.
            self.ret(4)


def direct_case(base,operand,scenario,match=True):
    u=machine(base,irql=2 if scenario=='high_irql' else 0,count=2 if scenario=='smp' else 0 if scenario=='zero_cpus' else 1)
    enc={'esi':'f00fc70e','edi':'f00fc70f','ebp':'f00fc74d00'}[operand]
    raw=bytes.fromhex(enc)
    if scenario=='unknown_opcode':raw=bytes.fromhex('0f0b909090')
    u.mem_write(USER,raw)
    frame=bytearray(0x8c);flags=0x446 if scenario=='if_clear' else 0x20646 if scenario=='v86' else 0x646
    fields={'Eax':0x33334444^int(not match),'Edx':0x11112222,'Ecx':0xaaaabbbb,'Ebx':0xccccdddd,
        'Esi':DATA+0x100,'Edi':DATA+0x200,'Ebp':DATA+0x300,'Eip':USER,
        'SegCs':8 if scenario=='kernel_cs' else 0x1b,'HardwareSegSs':0x2b if scenario=='bad_ss' else 0x23,
        'SegDs':0x2b if scenario=='bad_ds' else 0x23,'EFlags':flags}
    fields[{'esi':'Esi','edi':'Edi','ebp':'Ebp'}[operand]]=DATA+int(scenario=='misaligned')
    for name,value in fields.items():struct.pack_into('<I',frame,RECORD['trap_offsets'][name],value)
    u.mem_write(FRAME,bytes(frame));u.mem_write(DATA,struct.pack('<Q',0x1111222233334444))
    if scenario=='cow':u.mem_protect(DATA&~4095,4096,UC_PROT_READ)
    u.mem_write(STACK+0xe000,struct.pack('<II',STOP,FRAME));u.reg_write(UC_X86_REG_ESP,STACK+0xe000)
    u.reg_write(UC_X86_REG_EFLAGS,2)
    mm=MemoryModel(u,base,scenario=scenario);u.hook_add(UC_HOOK_CODE,mm.trace)
    u.emu_start(base+RECORD['labels']['worker'],STOP,count=15000)
    assert u.reg_read(UC_X86_REG_EIP)==STOP
    assert not any(mm.resources.values()) and u.mem_read(KPCR,4)==b'\xff'*4
    assert not u.reg_read(UC_X86_REG_EFLAGS)&0x200
    handled=u.reg_read(UC_X86_REG_EAX)
    success=scenario in ['normal','cow','changed_before_mapping']
    assert bool(handled)==success,(operand,scenario,handled,mm.calls)
    actual=bytes(u.mem_read(FRAME,0x8c))
    if not success:assert actual==bytes(frame)
    else:
        observed=0xfedcba9876543210 if scenario=='changed_before_mapping' else 0x1111222233334444
        equal=match and scenario!='changed_before_mapping'
        assert struct.unpack_from('<I',actual,0x68)[0]==USER+len(raw)
        assert struct.unpack_from('<I',actual,0x70)[0]==((flags&~0x40)|(0x40 if equal else 0))
        assert struct.unpack_from('<I',actual,0x44)[0]==(fields['Eax'] if equal else observed&0xffffffff)
        assert struct.unpack_from('<I',actual,0x3c)[0]==(fields['Edx'] if equal else observed>>32)
        assert struct.unpack('<Q',u.mem_read(DATA,8))[0]==(0xaaaabbbbccccdddd if equal else observed)
        if scenario=='cow':assert mm.cow_resolved
    if scenario in ['instruction_probe_exception','lock_exception','readonly_exception','mapping_exception']:
        assert mm.eh3_executed
    return {'operand':operand,'scenario':scenario,'match':match,'handled':bool(handled),
            'native_eh3_executed':mm.eh3_executed,'modeled_mm_calls':mm.calls}


@lru_cache(maxsize=1)
def user_image():
    raw=lfh_candidate.original_paths()[0].read_bytes()
    return pefile.PE(data=raw).get_memory_mapped_image()


def native_case(base,site,match):
    u=machine(base);kernel_context=u.context_save()
    image=user_image();u.mem_map(LIB,(len(image)+4095)&~4095);u.mem_write(LIB,image)
    item=SITE_CACHE[site];ip=LIB+site;length=item['length']
    regs=[0x33334444^int(not match),0xccccdddd,0xaaaabbbb,0x11112222,DATA+0x100,DATA+0x200,DATA+0x300]
    regs[{'esi':4,'edi':5,'ebp':6}[item['operand_register']]]=DATA
    u.mem_write(DATA,struct.pack('<Q',0x1111222233334444))
    for reg,value in zip(REGS,regs):u.reg_write(reg,value)
    for reg,value in [(UC_X86_REG_DS,0x23),(UC_X86_REG_ES,0x23),(UC_X86_REG_FS,0x3b),(UC_X86_REG_GS,0)]:u.reg_write(reg,value)
    flags=0x646;sp=USTACK+0xf000;ksp=STACK+0xf000-20
    u.mem_write(USER,b'\xcf');u.mem_write(ksp,struct.pack('<IIIII',ip,0x1b,flags,sp,0x23))
    u.reg_write(UC_X86_REG_ESP,ksp);u.reg_write(UC_X86_REG_EFLAGS,2)
    try:u.emu_start(USER,ip+length,count=200)
    except UcError as error:assert error.errno==UC_ERR_INSN_INVALID and u.reg_read(UC_X86_REG_EIP)==ip
    else:raise AssertionError('486 unexpectedly executed native CX8')
    before=[u.reg_read(reg) for reg in REGS];fl=u.reg_read(UC_X86_REG_EFLAGS)
    u.mem_write(ksp,struct.pack('<IIIII',ip,0x1b,fl,sp,0x23));u.context_restore(kernel_context)
    for reg,value in [(UC_X86_REG_DS,0x23),(UC_X86_REG_ES,0x23),(UC_X86_REG_FS,0x3b),(UC_X86_REG_GS,0)]:u.reg_write(reg,value)
    for reg,value in zip(REGS,before):u.reg_write(reg,value)
    u.reg_write(UC_X86_REG_ESP,ksp);u.reg_write(UC_X86_REG_EFLAGS,fl&~0x300)
    mm=MemoryModel(u,base);u.hook_add(UC_HOOK_CODE,mm.trace)
    u.emu_start(base+RECORD['native_entry_rva'],ip+length,count=18000)
    expected=before.copy();expected[0]=0x33334444;expected[3]=0x11112222
    assert [u.reg_read(reg) for reg in REGS]==expected
    assert u.reg_read(UC_X86_REG_ESP)==sp and u.reg_read(UC_X86_REG_CS)==0x1b
    assert u.reg_read(UC_X86_REG_FS)==0x3b and u.reg_read(UC_X86_REG_EIP)==ip+length
    assert u.reg_read(UC_X86_REG_EFLAGS)==((fl&~0x40)|(0x40 if match else 0))
    assert struct.unpack('<Q',u.mem_read(DATA,8))[0]==(0xaaaabbbbccccdddd if match else 0x1111222233334444)
    assert not any(mm.resources.values()) and u.mem_read(KPCR,4)==b'\xff'*4
    return {'base':hex(base),'site_rva':hex(site),'operand':item['operand_register'],'match':match,'passed':True}


def main():
    global SITE_CACHE
    SITE_CACHE=cx8_sites.sites()
    bases=[0x400000,0x804d7000]
    scenarios=['normal','cow','changed_before_mapping','allocation_failure','instruction_probe_exception',
        'lock_exception','readonly_exception','mapping_failure','mapping_exception','io_space','missing_locked_flag',
        'high_irql','smp','zero_cpus','if_clear','v86','kernel_cs','bad_ss','bad_ds','misaligned','unknown_opcode']
    direct=[]
    for base,operand,scenario,match in itertools.product(bases,['esi','edi','ebp'],scenarios,[False,True]):
        direct.append(direct_case(base,operand,scenario,match))
    print(json.dumps({'worker_cases_completed':len(direct)}),flush=True)
    known=SITE_CACHE;native=[]
    selected=list(known)[:3] if '--quick' in sys.argv else list(known)
    for base,site,match in itertools.product(bases,selected,[False,True]):
        native.append(native_case(base,site,match))
    report={'generated_utc':utc_now(),'status':'pass','kernel_sha256':vs.KERNEL_SHA,
        'bridge_sha256':sha256(CODE),'tested_image_sha256':sha256(SOURCE),
        'packaged_pe_used':bool(CANDIDATE),
        'direct_worker_cases':len(direct),'native_ud_iretd_cases':len(native),
        'native_sites_checked':len(selected),'native_exception_entry_and_exit_executed':True,
        'native_eh3_local_unwind_executed':any(c['native_eh3_executed'] for c in direct),
        'direct_results':direct,'native_results':native,'real_memory_manager_executed':False,
        'limitations':['Hardware exception privilege transition is modeled; actual Vista entry and IRETD code execute.',
            'MM API admission/COW/MDL behavior and global RtlUnwind boundary are explicit host models.',
            'Only user-mode aligned ordinary RAM in a single CPU at PASSIVE_LEVEL is admitted.',
            'Real memory-manager/interrupt/DMA/physical-hardware validation still requires integrated execution.']}
    write_json('etapa3-pruebas-puente-vista.json',report)
    print(json.dumps({k:report[k] for k in ['status','direct_worker_cases','native_ud_iretd_cases','native_sites_checked']}))


if __name__=='__main__':main()
