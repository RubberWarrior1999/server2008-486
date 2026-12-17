"""Execute patched Vista sites directly on modeled 486/Pentium, without #UD."""
from pathlib import Path
import itertools
import json
import random
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN, sha256, utc_now
import pefile
from unicorn import UC_HOOK_CODE, UcError
from unicorn.x86_const import *
import test_ud7 as test

RUN=PLAN/'ejecuciones/20261128-I486-advanced-first'
META=json.loads((RUN/'direct-cx8-r6.json').read_text())
RAW=Path(META['destination']).read_bytes()
assert sha256(RAW)==META['sha256']
test.t.SOURCE=RAW
test.t.kernel_image.cache_clear()
PE=pefile.PE(data=RAW)
test.t.CODE=PE.get_data(test.RECORD['code_rva'],len(test.CODE))
LABELS=META['labels']


def run(base,change,family=4,cx8=False,cpuid=True,match=True,flags=0x246,
        pointer=0x9000012c,cached=0,irql=0,scenario='resident',seed=1,repeat=False):
    native=family>=5 and cx8 and cpuid
    original_model=test.t.UC_CPU_X86_486
    try:
        test.t.UC_CPU_X86_486=UC_CPU_X86_PENTIUM if native else original_model
        u=test.t.machine(base,irql=irql)
    finally:test.t.UC_CPU_X86_486=original_model
    u.mem_map(pointer&~4095,8192)
    u.mem_map(0xc0000000,0x400000)
    for p in [pointer,pointer+7]:
        pde=0x83 if scenario=='large_page' else 3
        pte=0x13 if scenario=='uncached' else 0 if scenario=='pageable' else 3
        u.mem_write(0xc0300000+((p>>20)&0xffc),struct.pack('<I',pde))
        u.mem_write(0xc0000000+((p>>10)&0x3ffffc),struct.pack('<I',pte))
    rng=random.Random(seed)
    old=rng.getrandbits(64);desired=rng.getrandbits(64)
    u.mem_write(pointer,struct.pack('<Q',old))
    values=[(old&0xffffffff)^int(not match),desired&0xffffffff,desired>>32,old>>32,
            0x98765430,0x98765440,0x98765450]
    values[{'esi':4,'edi':5,'ebp':6}[change['operand']]]=pointer
    for reg,value in zip(test.t.REGS,values):u.reg_write(reg,value)
    stack=test.t.STACK+0xe000
    u.reg_write(UC_X86_REG_ESP,stack)
    u.reg_write(UC_X86_REG_EFLAGS,flags)
    u.mem_write(base+LABELS['mode'],bytes([cached]))
    # Stop after the replacement operation, before replaying a stolen CMP/MOV.
    stop=base+int(change['trampoline'],16)+9
    record={'instructions':0,'cpuid_calls':0,'native_calls':0,'software_calls':0,
            'ud_entries':0,'stopped':False,'stores':0}
    def step(m,address,size,_):
        if address==stop:
            record['stopped']=True;m.emu_stop();return
        record['instructions']+=1
        if address==base+test.RECORD['native_entry_rva']:record['ud_entries']+=1
        if address==base+LABELS['native_cx8']:record['native_calls']+=1
        if address==base+LABELS['software']:record['software_calls']+=1
        if address in [base+x for x in META['atomic_labels'].values() if isinstance(x,int)]:
            if address in [base+META['atomic_labels'][n] for n in ['store_low','store_high','failed_store_low','failed_store_high']]:
                assert not m.reg_read(UC_X86_REG_EFLAGS)&0x200
                record['stores']+=1
        if address==base+LABELS['id_readback'] and not cpuid:
            m.reg_write(UC_X86_REG_EFLAGS,m.reg_read(UC_X86_REG_EFLAGS)&~0x200000)
        if bytes(m.mem_read(address,2))==bytes.fromhex('0fa2'):
            record['cpuid_calls']+=1
            leaf=m.reg_read(UC_X86_REG_EAX)
            m.reg_write(UC_X86_REG_EAX,1 if leaf==0 else family<<8)
            m.reg_write(UC_X86_REG_EBX,0x756e6547 if leaf==0 else 0)
            m.reg_write(UC_X86_REG_ECX,0)
            m.reg_write(UC_X86_REG_EDX,0x49656e69 if leaf==0 else 1|(0x100 if cx8 else 0))
            m.reg_write(UC_X86_REG_EIP,address+2)
    u.hook_add(UC_HOOK_CODE,step)
    fault=None
    try:u.emu_start(base+int(change['site'],16),stop,count=20000)
    except UcError as err:fault=str(err)
    invalid_memory=scenario!='resident' or pointer&3 or pointer&4095>4088
    if invalid_memory and not native:
        assert fault and record['native_calls']==1 and record['software_calls']==0
        assert bytes(u.mem_read(pointer,8))==struct.pack('<Q',old)
        assert u.reg_read(UC_X86_REG_EFLAGS)==flags
        return {'rejected_before_store':True,'pointer':hex(pointer),'scenario':scenario,**record}
    assert not fault,(fault,change,record)
    record['stopped'] = record['stopped'] or u.reg_read(UC_X86_REG_EIP)==stop
    assert record['stopped'] and record['ud_entries']==0
    expected=values.copy();expected[0]=old&0xffffffff;expected[3]=old>>32
    assert [u.reg_read(r) for r in test.t.REGS]==expected,(change,record)
    assert u.reg_read(UC_X86_REG_ESP)==stack
    assert u.reg_read(UC_X86_REG_EFLAGS)==((flags&~0x40)|(0x40 if match else 0))
    assert struct.unpack('<Q',u.mem_read(pointer,8))[0]==(desired if match else old)
    assert u.mem_read(base+LABELS['mode'],1)==bytes([1 if native else 2])
    assert record['native_calls']==int(native) and record['software_calls']==int(not native)
    assert record['cpuid_calls']==(0 if cached or not cpuid else 2)
    if repeat:
        previous_cpuid=record['cpuid_calls']
        u.mem_write(pointer,struct.pack('<Q',old))
        for reg,value in zip(test.t.REGS,values):u.reg_write(reg,value)
        u.reg_write(UC_X86_REG_ESP,stack);u.reg_write(UC_X86_REG_EFLAGS,flags)
        record['stopped']=False
        u.emu_start(base+int(change['site'],16),stop,count=20000)
        record['stopped'] = record['stopped'] or u.reg_read(UC_X86_REG_EIP)==stop
        assert record['stopped'] and record['cpuid_calls']==previous_cpuid
        assert [u.reg_read(r) for r in test.t.REGS]==expected
        assert u.reg_read(UC_X86_REG_EFLAGS)==((flags&~0x40)|(0x40 if match else 0))
        assert struct.unpack('<Q',u.mem_read(pointer,8))[0]==(desired if match else old)
        assert u.reg_read(UC_X86_REG_ESP)==stack
    return {'base':hex(base),'site':change['site'],'family':family,'cx8':cx8,'cpuid':cpuid,
            'match':match,'flags':hex(flags),'pointer':hex(pointer),'cached':cached,'irql':irql,
            'second_call_reused_cpu_selection':repeat,**record}


def main():
    results=[]
    for base,change,match in itertools.product([0x400000,0x8a00a000],META['changes'],[False,True]):
        results.append(run(base,change,match=match,cached=2))
    selected=next(r for r in META['changes'] if r['site']=='0x5b579')
    cpu=[]
    for family,cx8,cpuid in [(4,False,True),(4,True,True),(5,True,True),(6,True,True),
                              (15,True,True),(5,False,True),(4,False,False)]:
        for base,match,flags in itertools.product([0x400000,0x8a00a000],[False,True],[2,0x246,0x646]):
            cpu.append(run(base,selected,family=family,cx8=cx8,cpuid=cpuid,match=match,flags=flags,repeat=True))
    aligned=[]
    for pointer,match,irql in itertools.product([0x81299194,0x90000ff4,0x90000ff8],[False,True],[0,31]):
        aligned.append(run(0x8a00a000,selected,pointer=pointer,match=match,irql=irql,cached=2))
    negative=[run(0x8a00a000,selected,pointer=p,scenario=s,cached=2)
              for p,s in [(0x90000129,'resident'),(0x90000ffc,'resident'),
                          (0x9000012c,'large_page'),(0x9000012c,'uncached'),(0x9000012c,'pageable')]]
    # Warm native execution must also avoid repeating CPUID.
    native_warm=[run(0x8a00a000,selected,family=5,cx8=True,cached=1,match=m) for m in [False,True]]
    output={'generated_utc':utc_now(),'status':'isolated_direct_cx8_pass','kernel_sha256':META['sha256'],
            'direct_site_cases':results,'cold_cpu_selection_cases':cpu,'alignment_irql_cases':aligned,
            'memory_rejection_cases':negative,'warm_native_cases':native_warm,
            'cpuid_boundaries_and_page_tables_modeled':True,'hardware_irq_nmi_dma_and_native_mm_unvalidated':True,
            'native_pentium_instruction_executed':True,'live_boot_validated':False}
    (RUN/'direct-cx8-r6-tests.json').write_text(json.dumps(output,indent=2),encoding='utf-8')
    META['status']='isolated_tests_pass'
    META['test_report']='direct-cx8-r6-tests.json'
    (RUN/'direct-cx8-r6.json').write_text(json.dumps(META,indent=2),encoding='utf-8')
    print(json.dumps({'status':output['status'],'direct_sites':len(META['changes']),
        'site_cases':len(results),'cpu_selection_cases':len(cpu),'alignment_cases':len(aligned),
        'negative_cases':len(negative),'warm_native_cases':len(native_warm),
        'warm_486_instruction_counts':sorted(set(r['instructions'] for r in results))}))


if __name__=='__main__':main()
