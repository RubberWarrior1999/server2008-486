"""Original Vista CPU-detection decisions with explicit EFLAGS/CPUID models.

No CPUID instruction is silently allowed on an absent-feature model. Hardware
subtype tests are stopped before execution on old CPUs; not a full CPU probe.
"""
import itertools
import struct
from common import *
import test_vista_bridge as t
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *

ENTRY=0xe3120
CPUID_SITES={0xe319a,0xe31b3,0xe31d2,0xe31f5}
IDT=0x36010000


def case(base,has_cpuid,has_ac,signature=0x483,max_leaf=1,vendor='GenuineIntel'):
    u=t.machine(base);u.mem_map(IDT,4096);u.mem_write(t.KPCR+0x38,struct.pack('<I',IDT))
    idt_before=bytes(range(8));u.mem_write(IDT+0x30,idt_before)
    u.mem_write(t.STACK+0xe000,struct.pack('<I',t.STOP));u.reg_write(UC_X86_REG_ESP,t.STACK+0xe000)
    u.reg_write(UC_X86_REG_EFLAGS,0x202)
    calls=[];stopped=None
    def hook(machine,address,size,_):
        nonlocal stopped
        rva=address-base
        if rva==0xe3134 and not has_cpuid:
            machine.reg_write(UC_X86_REG_EFLAGS,machine.reg_read(UC_X86_REG_EFLAGS)&~(1<<21))
        if rva==0xe3146 and not has_ac:
            machine.reg_write(UC_X86_REG_EFLAGS,machine.reg_read(UC_X86_REG_EFLAGS)&~(1<<18))
        if rva in [0xe3154,0xe3166]:
            stopped='before_old_cpu_subtype_probe';machine.emu_stop();return
        if rva in CPUID_SITES:
            assert has_cpuid,'Original detection reached unsupported CPUID'
            leaf=machine.reg_read(UC_X86_REG_EAX);calls.append(leaf)
            if leaf==0:
                a,b,d,c=max_leaf,*struct.unpack('<III',vendor.encode())
            elif leaf==1:a,b,c,d=signature,0,0,1
            else:raise AssertionError('Unexpected leaf')
            for reg,value in [(UC_X86_REG_EAX,a),(UC_X86_REG_EBX,b),(UC_X86_REG_ECX,c),(UC_X86_REG_EDX,d)]:
                machine.reg_write(reg,value)
            machine.reg_write(UC_X86_REG_EIP,address+2)
    u.hook_add(UC_HOOK_CODE,hook)
    u.emu_start(base+ENTRY,t.STOP,count=500)
    family=u.mem_read(t.KPCR+0x138,1)[0]
    cpuid_recorded=u.mem_read(t.KPCR+0x139,1)[0]
    if not has_cpuid or max_leaf<1:
        assert stopped and family==(4 if has_ac else 3) and cpuid_recorded==0
    else:
        assert u.reg_read(UC_X86_REG_EIP)==t.STOP and family==((signature>>8)&15) and cpuid_recorded==1
        assert u.mem_read(IDT+0x30,8)==idt_before
        assert u.reg_read(UC_X86_REG_EFLAGS)==0x202 # final POPFD restores caller flags, including ID
    if not has_cpuid:assert not calls
    return {'base':hex(base),'has_cpuid_modeled':has_cpuid,'has_ac_modeled':has_ac,
        'signature':hex(signature),'max_leaf':max_leaf,'vendor':vendor,'family_recorded':family,
        'cpuid_recorded':cpuid_recorded,'cpuid_calls':calls,'stopped':stopped}


def main():
    results=[]
    for base in [0x400000,0x804d7000]:
        for ac in [False,True]:results.append(case(base,False,ac))
        for sig,vendor in itertools.product([0x433,0x483,0x531],['GenuineIntel','AuthenticAMD']):
            results.append(case(base,True,True,sig,vendor=vendor))
        results.append(case(base,True,True,max_leaf=0))
    report={'generated_utc':utc_now(),'status':'pass','decision_cases':len(results),
        'results':results,'kernel_sha256':t.vs.KERNEL_SHA,'original_detector_modified':False,
        'limitations':['EFLAGS mutability and CPUID results are explicit hardware models.',
            'Old-CPU subtype probes are not executed; this proves only dispatch to the 386/486 alternatives.',
            'The separate CPUID wrapper at RVA 0xe3480 and all its callers are not validated here.',
            'CPU feature admission and early boot still need separate analysis.']}
    write_json('etapa3-pruebas-detector-cpu.json',report)
    print(json.dumps({'status':'pass','decision_cases':len(results)}))


if __name__=='__main__':main()
