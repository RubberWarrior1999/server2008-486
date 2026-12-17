"""Differential access-fault checks and explicit out-of-contract counterexamples.

Uses Unicorn memory permissions, NOT Vista page tables, COW or exception entry.
Expected unsafe outcomes are negative controls, never compatibility passes.
"""
import json
import random
import struct
from dataclasses import replace
from common import *
import cx8_primitive as old
import cx8_primitive_v2 as new
import cx8_sites
import test_cx8_sites as site_tests
from unicorn import (Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,
    UC_HOOK_MEM_INVALID,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_ALL)
from unicorn.x86_const import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

CODE,DATA,STACK,STOP=0x100000,0x200000,0x300000,0x100f00
NATIVE=bytes.fromhex('f00fc70fc3')
INITIAL,DESIRED=0x1111222233334444,0xaaaabbbbccccdddd
NEW,LABELS=new.build()


def execute(code,*,flags=0x202,match=True,initial=INITIAL,desired=DESIRED,
            pointer=DATA+0x80,scenario='normal',irq_boundary=None):
    u=Uc(UC_ARCH_X86,UC_MODE_32)
    u.ctl_set_cpu_model(UC_CPU_X86_PENTIUM if code==NATIVE else UC_CPU_X86_486)
    u.mem_map(CODE,4096);u.mem_map(STACK,8192)
    if scenario!='first_page_missing': u.mem_map(DATA,4096)
    if scenario in {'cross_high_readonly'}: u.mem_map(DATA+4096,4096)
    # Initialize using host API before installing guest permission restrictions.
    if scenario=='second_page_missing':
        u.mem_write(pointer,struct.pack('<I',initial&0xffffffff))
    elif scenario!='first_page_missing':
        u.mem_write(pointer,struct.pack('<Q',initial))
    if scenario in {'readonly','cow_unresolved'}: u.mem_protect(DATA,4096,UC_PROT_READ)
    if scenario=='cross_high_readonly': u.mem_protect(DATA+4096,4096,UC_PROT_READ)
    u.mem_write(CODE,code);u.mem_write(STACK+0x1800,struct.pack('<I',STOP))
    reg_values={UC_X86_REG_EAX:(initial&0xffffffff)^int(not match),UC_X86_REG_EDX:initial>>32,
        UC_X86_REG_EBX:desired&0xffffffff,UC_X86_REG_ECX:desired>>32,
        UC_X86_REG_EDI:pointer,UC_X86_REG_ESI:0x456789ab,UC_X86_REG_EBP:0x89abcdef}
    for reg,value in reg_values.items(): u.reg_write(reg,value)
    u.reg_write(UC_X86_REG_ESP,STACK+0x1800);u.reg_write(UC_X86_REG_EFLAGS,flags)
    access_faults=[];trace=[];observations=[];pending=False
    def invalid(machine,access,address,size,value,_):
        access_faults.append({'access':access,'address':hex(address),'size':size})
        return False
    def step(machine,address,size,_):
        nonlocal pending
        offset=address-CODE;current_if=bool(machine.reg_read(UC_X86_REG_EFLAGS)&0x200)
        boundary=len(trace);trace.append(offset)
        if code==NEW and offset in [LABELS[k] for k in
                ['store_low','store_high','failed_store_low','failed_store_high']]:
            assert not current_if
        if code==NEW and scenario=='permission_changes_after_low' and offset==LABELS['store_high']:
            u.mem_protect(DATA,4096,UC_PROT_READ)
        if boundary==irq_boundary: pending=True
        if pending and current_if:
            observations.append(struct.unpack('<Q',machine.mem_read(pointer,8))[0]);pending=False
    u.hook_add(UC_HOOK_MEM_INVALID,invalid);u.hook_add(UC_HOOK_CODE,step)
    error=None
    try: u.emu_start(CODE,STOP,count=200)
    except UcError as exception: error={'number':exception.errno,'text':str(exception)}
    returned=u.reg_read(UC_X86_REG_EIP)==STOP
    memory=None
    if scenario!='first_page_missing':
        memory=(struct.unpack('<I',u.mem_read(pointer,4))[0] if scenario=='second_page_missing'
                else struct.unpack('<Q',u.mem_read(pointer,8))[0])
    result={'returned':returned,'error':error,'memory':memory,
        'registers':[u.reg_read(reg) for reg in reg_values],
        'flags':u.reg_read(UC_X86_REG_EFLAGS),'esp':u.reg_read(UC_X86_REG_ESP),
        'eip_offset':u.reg_read(UC_X86_REG_EIP)-CODE,'access_faults':access_faults}
    return result,trace,observations


def main():
    rng=random.Random(0x4862702)
    functional=0
    bit_values=[1,4,16,64,128,0x800,0x200,0x400]
    cases=[]
    for mask in range(256):
        flags=2|sum(bit for n,bit in enumerate(bit_values) if mask&(1<<n))
        for match in [True,False]: cases.append((INITIAL,DESIRED,flags,match))
    for _ in range(128): cases.append((rng.getrandbits(64),rng.getrandbits(64),0x246,bool(rng.getrandbits(1))))
    for initial,desired,flags,match in cases:
        actual,_,_=execute(NEW,initial=initial,desired=desired,flags=flags,match=match)
        oracle,_,_=execute(NATIVE,initial=initial,desired=desired,flags=flags,match=match)
        for key in ['returned','error','memory','registers','flags','esp']:
            assert actual[key]==oracle[key],(key,actual,oracle)
        functional+=1
    irq_cases=0
    for match in [True,False]:
        _,trace,_=execute(NEW,match=match)
        for boundary in range(len(trace)):
            result,_,observations=execute(NEW,match=match,irq_boundary=boundary)
            assert observations and all(value in {INITIAL,result['memory']} for value in observations)
            irq_cases+=1
    # Regression: old fallback returned on comparison failure, but native CX8
    # and v2 both perform a write cycle and fault on read-only memory.
    old_readonly,_,_=execute(old.build()[0],scenario='readonly',match=False)
    new_readonly,_,_=execute(NEW,scenario='readonly',match=False)
    native_readonly,_,_=execute(NATIVE,scenario='readonly',match=False)
    assert old_readonly['returned'] and old_readonly['error'] is None
    assert new_readonly['error'] and native_readonly['error']
    assert new_readonly['error']['number']==native_readonly['error']['number']
    assert new_readonly['memory']==native_readonly['memory']==INITIAL
    fault_cases=[]
    for scenario,pointer,match in [
        ('first_page_missing',DATA+0x80,True),('second_page_missing',DATA+0xffc,True),
        ('readonly',DATA+0x80,True),('readonly',DATA+0x80,False),
        ('cow_unresolved',DATA+0x80,True),('cross_high_readonly',DATA+0xffc,True),
        ('permission_changes_after_low',DATA+0x80,True)]:
        actual,_,_=execute(NEW,scenario=scenario,pointer=pointer,match=match)
        assert actual['error'] and not actual['returned']
        p=new.Preconditions(pointer)
        if scenario in {'first_page_missing','second_page_missing'}: p=replace(p,resident=False)
        elif scenario in {'readonly','cross_high_readonly'}: p=replace(p,writable=False)
        elif scenario=='cow_unresolved': p=replace(p,cow_resolved=False)
        else: p=replace(p,nmi_smi_dma_access_excluded=False)
        reasons=new.admit(p);assert reasons
        if scenario in {'cross_high_readonly','permission_changes_after_low'}:
            assert actual['memory']==((INITIAL&0xffffffff00000000)|(DESIRED&0xffffffff))
            assert not actual['flags']&0x200
        elif actual['memory'] is not None:
            assert actual['memory']==(INITIAL&0xffffffff if scenario=='second_page_missing' else INITIAL)
        fault_cases.append({'scenario':scenario,'match':match,'result':actual,
                            'python_contract_rejections':reasons,
                            'classification':'expected_out_of_contract_counterexample_not_fault_safety_pass'})
    known=cx8_sites.sites();adapter_cases=0
    for rva,item in known.items():
        instruction=bytes.fromhex(item['bytes']);reg=item['operand_register']
        pointer={'esi':site_tests.DATA+0x80,'edi':site_tests.DATA+0x180,'ebp':site_tests.DATA+0x280}[reg]
        for match in [True,False]:
            for flags in [0x202,0xed7]:
                native=site_tests.execute(instruction+b'\xc3',UC_CPU_X86_PENTIUM,pointer,match,flags)
                adapted=site_tests.execute(new.wrapper(reg),UC_CPU_X86_486,pointer,match,flags)
                assert native==adapted,(hex(rva),reg)
                adapter_cases+=1
    dis=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(NEW,0))
    assert sum(i.size for i in dis)==len(NEW)
    assert all(i.mnemonic in {'pushfd','cli','push','mov','cmp','jne','or','jmp','and','pop','popfd','ret'} for i in dis)
    CANDIDATES.mkdir(exist_ok=True)
    (CANDIDATES/'cx8-up-resident-primitive-v2.bin').write_bytes(NEW)
    for reg in ['esi','edi','ebp']:
        (CANDIDATES/f'cx8-up-resident-v2-{reg}.bin').write_bytes(new.wrapper(reg))
    report={'generated_utc':utc_now(),'status':'pass','kind':'v2_differential_and_expected_fault_counterexamples',
        'functional_differential_cases':functional,'modeled_irq_boundary_cases':irq_cases,
        'site_adapter_differential_cases':adapter_cases,'static_sites':len(known),
        'readonly_mismatch_regression':{'v1_returned':True,'native_and_v2_faulted':True},
        'out_of_contract_counterexamples':fault_cases,'primitive_bytes':len(NEW),'sha256':sha256(NEW),
        'v1_candidate_preserved':True,'vista_memory_backend_implemented':False,
        'limitations':['Unicorn flat mapped-page permissions are not Vista COW/page tables or exception delivery.',
            'Raw v2 still tears writes and leaves IF clear if residency/permissions/exclusion preconditions fail.',
            'Fault-time register/stack state is not an emulation of native CX8 fault context.',
            'Python admission rejects these cases only as a reference model; a real kernel backend remains mandatory.',
            'No safe arbitrary-memory, MMIO, NMI, DMA or SMP emulation claim.']}
    write_json('etapa2-pruebas-cx8-fallos.json',report)
    print(json.dumps({k:report[k] for k in ['status','functional_differential_cases','modeled_irq_boundary_cases','site_adapter_differential_cases','primitive_bytes']}))


if __name__=='__main__': main()
