"""Original kernel CX8/#UD/IRETD with modeled non-PAE PTEs and MM APIs.

Paging itself remains disabled in Unicorn: self-map values test admission logic,
not actual Vista translations. Resident/ownership/NMI/DMA contracts still apply.
"""
import struct
import itertools
from common import *
import test_vista_bridge as t
from unicorn import UcError,UC_ERR_INSN_INVALID,UC_HOOK_CODE
from unicorn.x86_const import *

KDATA=0x90000128
PAIR=0x1111222233334444
DESIRED=0xaaaabbbbccccdddd


def setup(base,scenario='resident',irql=0):
    u=t.machine(base,irql=irql)
    u.mem_map(KDATA&~4095,4096);u.mem_map(0xc0000000,0x400000)
    pde=0 if scenario=='missing_pde' else 0x83 if scenario=='large_page' else 3
    pte=0 if scenario in {'pageable','high_irql_pageable'} else 0x13 if scenario=='uncached' else 3
    u.mem_write(0xc0300000+((KDATA>>20)&0xffc),struct.pack('<I',pde))
    u.mem_write(0xc0000000+((KDATA>>10)&0x3ffffc),struct.pack('<I',pte))
    u.mem_write(KDATA,struct.pack('<Q',PAIR))
    return u


def native(base,site,match,irql=0,flags=0x646,scenario='resident'):
    u=setup(base,scenario,irql)
    for reg,value in [(UC_X86_REG_DS,0x23),(UC_X86_REG_ES,0x23),(UC_X86_REG_FS,48),(UC_X86_REG_GS,0)]:u.reg_write(reg,value)
    context=u.context_save();item=t.RECORD['kernel_sites'][hex(site)];ip=base+site
    values=[0x33334444^int(not match),0xccccdddd,0xaaaabbbb,0x11112222,KDATA+0x100,KDATA+0x200,KDATA+0x300]
    values[{'esi':4,'edi':5,'ebp':6}[item['operand']]]=KDATA
    for reg,value in zip(t.REGS,values):u.reg_write(reg,value)
    u.reg_write(UC_X86_REG_EFLAGS,flags);u.reg_write(UC_X86_REG_ESP,t.STACK+0xf000)
    try:u.emu_start(ip,ip+item['length'],count=100)
    except UcError as e:assert e.errno==UC_ERR_INSN_INVALID and u.reg_read(UC_X86_REG_EIP)==ip
    else:raise AssertionError('486 unexpectedly executed kernel CX8')
    before=[u.reg_read(r) for r in t.REGS];saved=u.reg_read(UC_X86_REG_EFLAGS)
    ksp=t.STACK+0xf000-12;u.mem_write(ksp,struct.pack('<III',ip,8,saved));u.context_restore(context)
    for reg,value in zip(t.REGS,before):u.reg_write(reg,value)
    u.reg_write(UC_X86_REG_ESP,ksp);u.reg_write(UC_X86_REG_EFLAGS,saved&~0x300)
    mm=t.MemoryModel(u,base,pointer=KDATA)
    u.hook_add(UC_HOOK_CODE,mm.trace)
    u.emu_start(base+t.RECORD['native_entry_rva'],ip+item['length'],count=18000)
    expected=before.copy();expected[0]=0x33334444;expected[3]=0x11112222
    assert [u.reg_read(r) for r in t.REGS]==expected
    assert u.reg_read(UC_X86_REG_CS)==8 and u.reg_read(UC_X86_REG_ESP)==t.STACK+0xf000
    assert u.reg_read(UC_X86_REG_EFLAGS)==((saved&~0x40)|(0x40 if match else 0))
    assert struct.unpack('<Q',u.mem_read(KDATA,8))[0]==(DESIRED if match else PAIR)
    assert not any(mm.resources.values()) and u.mem_read(t.KPCR,4)==b'\xff'*4
    if scenario=='resident':assert not mm.calls
    else:assert 'MmProbeAndLockPages' in mm.calls
    return {'base':hex(base),'site':hex(site),'operand':item['operand'],'match':match,
        'irql':irql,'flags':hex(flags),'scenario':scenario,'mm_calls':mm.calls,'passed':True}


def rejected(base,scenario):
    u=setup(base,scenario,2 if scenario=='high_irql_pageable' else 0)
    site=int(next(iter(t.RECORD['kernel_sites'])),16)
    item=t.RECORD['kernel_sites'][hex(site)]
    frame=bytearray(0x8c)
    fields={'SegCs':8,'EFlags':2 if scenario=='if_clear_pageable' else 0x202,
        'Eip':t.USER if scenario=='unknown_site' else base+site,'Eax':0x33334444,'Edx':0x11112222,
        'Ecx':0xaaaabbbb,'Ebx':0xccccdddd,'Esi':KDATA,'Edi':KDATA,'Ebp':KDATA,'SegDs':0x23}
    if scenario=='if_clear_pageable':
        u.mem_write(0xc0000000+((KDATA>>10)&0x3ffffc),bytes(4))
    for name,value in fields.items():struct.pack_into('<I',frame,t.RECORD['trap_offsets'][name],value)
    u.mem_write(t.FRAME,bytes(frame));u.mem_write(t.STACK+0xe000,struct.pack('<II',t.STOP,t.FRAME))
    u.reg_write(UC_X86_REG_ESP,t.STACK+0xe000);u.reg_write(UC_X86_REG_EFLAGS,2)
    mm=t.MemoryModel(u,base,pointer=KDATA);u.hook_add(UC_HOOK_CODE,mm.trace)
    u.emu_start(base+t.RECORD['labels']['worker'],t.STOP,count=15000)
    assert u.reg_read(UC_X86_REG_EAX)==0 and bytes(u.mem_read(t.FRAME,0x8c))==bytes(frame)
    assert not any(mm.resources.values()) and not mm.calls
    return {'scenario':scenario,'passed':True}


def main():
    sites=[int(s,16) for s in t.RECORD['kernel_sites']]
    results=[]
    for base,site,match in itertools.product([0x400000,0x804d7000],sites,[False,True]):
        results.append(native(base,site,match))
    extra=[]
    for base,match in itertools.product([0x400000,0x804d7000],[False,True]):
        extra.append(native(base,sites[0],match,irql=2,flags=2))
        extra.append(native(base,sites[0],match,scenario='pageable'))
        extra.append(native(base,sites[0],match,scenario='missing_pde'))
    negative=[]
    for base,scenario in itertools.product([0x400000,0x804d7000],
        ['unknown_site','large_page','uncached','high_irql_pageable','if_clear_pageable']):
        negative.append(rejected(base,scenario))
    report={'generated_utc':utc_now(),'status':'pass','native_kernel_sites':len(sites),
        'native_kernel_ud_iretd_cases':len(results),'additional_context_cases':len(extra),
        'negative_admission_cases':len(negative),'results':results,'extra':extra,'negative':negative,
        'source_kernel_sha256':t.vs.KERNEL_SHA,'bridge_sha256':t.RECORD['bridge_sha256'],
        'tested_image_sha256':sha256(t.SOURCE),'packaged_pe_used':bool(t.CANDIDATE),
        'real_page_manager_or_hardware_paging_validated':False,
        'limitations':['PDE/PTE values, hardware exception switch and MM APIs are modeled.',
            'Real Vista entry/IRETD and bridge machine code execute, but not a complete OS.',
            'Fast path requires stable non-PAE resident ordinary RAM; NMI/SMI/DMA exclusion remains unproven.',
            'PAE, large pages, uncached mappings and unknown kernel sites are intentionally rejected.']}
    write_json('etapa3-pruebas-cx8-kernel.json',report)
    print(json.dumps({k:report[k] for k in ['status','native_kernel_sites','native_kernel_ud_iretd_cases','additional_context_cases','negative_admission_cases']}))


if __name__=='__main__':main()
