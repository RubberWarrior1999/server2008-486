"""Original Vista HAL control-flow tests and restricted non-PGE specialization.

CPUID results and absent-feature traps are modeled. MOV CR3/CR4 execute in
Unicorn with paging disabled. This tests branches/registers, NOT TLB effects.
"""
import json
import struct
from common import *
import hal_486_tlb_candidate as candidate
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
from unicorn.x86_const import *

STACK, STOP = 0x30000000,0x30001000
CR4_SITES={0x288a,0x2895,0x289b,0x170c0,0x170c6,0x170cc,0x170d2}
MCE_ENTRIES={'enable':0x170c0,'disable':0x170cc}


def run(source,base,*,entry=0x2874,cpuid=True,features=1,cr4_present=True,
        initial_cr4=0,allowed_cr4=0xffffffff,flags=0x202):
    pe=pefile.PE(data=source);pe.relocate_image(base);image=pe.get_memory_mapped_image()
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_PENTIUM2)
    u.mem_map(base,(len(image)+4095)&~4095);u.mem_write(base,image)
    u.mem_map(STACK,8192);u.mem_write(STACK+0x800,struct.pack('<I',STOP))
    preserved={UC_X86_REG_EBX:0x11223344,UC_X86_REG_ESI:0x55667788,
               UC_X86_REG_EDI:0x99aabbcc,UC_X86_REG_EBP:0x12345678}
    for r,v in preserved.items(): u.reg_write(r,v)
    u.reg_write(UC_X86_REG_ESP,STACK+0x800);u.reg_write(UC_X86_REG_EFLAGS,flags)
    u.reg_write(UC_X86_REG_CR0,0x11) # deliberately no paging
    u.reg_write(UC_X86_REG_CR3,0x12345000);u.reg_write(UC_X86_REG_CR4,initial_cr4)
    events=[];fault=None
    def trace(machine,address,size,_):
        nonlocal fault
        rva=address-base
        if rva==candidate.CPUID_RVA and pe.get_data(rva,2)==b'\x0f\xa2':
            events.append({'kind':'cpuid','rva':hex(rva)})
            if not cpuid:
                fault='modeled_ud_cpuid';machine.emu_stop();return
            assert machine.reg_read(UC_X86_REG_EAX)==1
            for reg,value in [(UC_X86_REG_EAX,0x486),(UC_X86_REG_EBX,0),
                              (UC_X86_REG_ECX,0),(UC_X86_REG_EDX,features)]: machine.reg_write(reg,value)
            machine.reg_write(UC_X86_REG_EIP,address+2)
        if rva in CR4_SITES:
            events.append({'kind':'cr4','rva':hex(rva)})
            if not cr4_present:
                fault='modeled_ud_cr4';machine.emu_stop();return
            if rva in {0x2895,0x289b,0x170c6,0x170d2}:
                reg=UC_X86_REG_ECX if rva==0x2895 else UC_X86_REG_EDX if rva==0x289b else UC_X86_REG_EAX
                value=machine.reg_read(reg);events[-1]['write_value']=hex(value)
                if value&~allowed_cr4:
                    fault='modeled_gp_reserved_cr4_bit';machine.emu_stop();return
        if rva in {0x2898,0x28a0}:
            events.append({'kind':'cr3_write','rva':hex(rva),'value':hex(machine.reg_read(UC_X86_REG_ESI))})
    u.hook_add(UC_HOOK_CODE,trace)
    u.emu_start(base+entry,STOP,count=100)
    returned=u.reg_read(UC_X86_REG_EIP)==STOP
    if returned:
        assert u.reg_read(UC_X86_REG_ESP)==STACK+0x804
        for r,v in preserved.items(): assert u.reg_read(r)==v
        if entry==0x2874: assert u.reg_read(UC_X86_REG_EFLAGS)==flags
    elif fault is None: raise AssertionError('Unexpected non-return')
    return {'returned':returned,'fault':fault,'events':events,
            'cr3':u.reg_read(UC_X86_REG_CR3),'cr4':u.reg_read(UC_X86_REG_CR4)}


def main():
    source=candidate.SOURCE.read_bytes();patched,_=candidate.patch(source)
    original_cases=patched_cases=mce_cases=0
    results=[]
    profiles=[
        dict(name='cpuid_no_cr4_no_pge',cpuid=True,features=1,cr4_present=False,states=[0]),
        dict(name='cpuid_cr4_no_pge',cpuid=True,features=3,cr4_present=True,states=[0,3,0x10]),
        dict(name='modern_pge_control',cpuid=True,features=0x2001,cr4_present=True,states=[0,0x80,0x90]),
        dict(name='no_cpuid_or_cr4',cpuid=False,features=0,cr4_present=False,states=[0]),
        dict(name='inconsistent_pge_no_cr4_negative',cpuid=True,features=0x2000,cr4_present=False,states=[0])]
    for base in [0x80010000,0x90010000]:
        for p in profiles:
            for initial in p['states']:
                for flags in [2,0x202,0x602,0xed7]:
                    args={k:p[k] for k in ['cpuid','features','cr4_present']}
                    original=run(source,base,initial_cr4=initial,flags=flags,**args)
                    expected_fault=('modeled_ud_cpuid' if not p['cpuid'] else
                                    'modeled_ud_cr4' if p['features']&0x2000 and not p['cr4_present'] else None)
                    assert original['fault']==expected_fault
                    original_cases+=1
                    if expected_fault is None:
                        assert original['returned'] and original['cr4']==initial
                        assert original['cr3']==0x12345000
                        touches=[x for x in original['events'] if x['kind']=='cr4']
                        assert len(touches)==(3 if p['features']&0x2000 else 0)
                    if not p['features']&0x2000:
                        assert candidate.supported_profile(pge_supported=False,pge_enabled=False)
                        replay=run(patched,base,initial_cr4=initial,flags=flags,**args)
                        assert replay['returned'] and not replay['events'][:-1]
                        assert [e['kind'] for e in replay['events']]==['cr3_write']
                        assert replay['cr3']==0x12345000 and replay['cr4']==initial
                        patched_cases+=1
                    results.append({'profile':p['name'],'base':hex(base),'initial_cr4':hex(initial),
                        'flags':hex(flags),'original_fault':original['fault'],
                        'original_returned':original['returned']})
        for present,mask in [(False,0),(True,3),(True,0x43),(True,0xc3)]:
            for initial in [0,mask]:
                for name,entry in MCE_ENTRIES.items():
                    actual=run(source,base,entry=entry,cr4_present=present,allowed_cr4=mask,initial_cr4=initial)
                    expected=(initial|0x40) if name=='enable' else initial&~0x40
                    fault='modeled_ud_cr4' if not present else 'modeled_gp_reserved_cr4_bit' if expected&~mask else None
                    assert actual['fault']==fault
                    if fault is None: assert actual['returned'] and actual['cr4']==expected
                    mce_cases+=1
    for supported,enabled in [(True,False),(False,True),(True,True)]:
        assert not candidate.supported_profile(pge_supported=supported,pge_enabled=enabled)
    # Negative control: the specialized routine cannot serve a modern global-page flush.
    modern_original=run(source,0x80010000,features=0x2001,initial_cr4=0x80)
    modern_patched=run(patched,0x80010000,features=0x2001,initial_cr4=0x80)
    assert sum(e['kind']=='cr4' for e in modern_original['events'])==3
    assert not any(e['kind']=='cr4' for e in modern_patched['events'])
    tampered=bytearray(source);tampered[0x200]^=1
    for bad in [bytes(tampered),source[:-1],patched]:
        try: candidate.patch(bad)
        except ValueError: pass
        else: raise AssertionError('Unsupported HAL input accepted')
    report={'generated_utc':utc_now(),'status':'pass','kind':'original_hal_control_flow_and_nopge_candidate',
        'original_pge_path_cases':original_cases,'restricted_candidate_cases':patched_cases,
        'original_mce_path_cases':mce_cases,'negative_candidate_profiles':3,'negative_input_guards':3,
        'modern_negative_control_exposes_missing_global_flush':True,
        'results':results,'source_sha256':candidate.SOURCE_SHA,'candidate_sha256':sha256(patched),
        'paging_enabled':False,'tlb_invalidation_validated':False,'vista_exception_handler_executed':False,
        'limitations':['Absent CPUID/CR4 and reserved-bit traps are modeled stop conditions, not real exception delivery.',
            'Routine branch/register behavior executes in Unicorn; TLB translation correctness is not tested.',
            'MCE functions were entered directly; their callers/capability guards are not validated.',
            'Candidate is non-PGE-only; not a complete 486 HAL or a Windows-accepted signed image.']}
    write_json('etapa2-pruebas-hal-cr4.json',report)
    print(json.dumps({k:report[k] for k in ['status','original_pge_path_cases','restricted_candidate_cases','original_mce_path_cases']}))


if __name__=='__main__': main()
