"""Reproduce r8's zero/OUT boundary mismatch and exercise the bounded retry."""
import json,struct,sys
import test_pit_reload8 as previous
import pit_reload8 as candidate
from common import utc_now
from unicorn import UC_HOOK_INSN,UcError,UC_ERR_INSN_INVALID
from unicorn.x86_const import *

class BoundaryPit(previous.PhasePit):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs);self.ambiguous_latches=0
    def output(self,u,port,size,value,unused):
        super().output(u,port,size,value,unused)
        if port==0x43 and value==0xca and self.mode==3:
            # Exactly the observed condition: count zero but OUT still has
            # the preceding half-cycle level. The next nonzero count is stable.
            if self.queue[0x40][1:]==[0,0]:
                self.queue[0x40][0]^=0x80;self.ambiguous_latches+=1

def machine(patched=True,**kwargs):
    # Replace factory globals only in this isolated test process.
    original_class=previous.PhasePit
    original_build=candidate.build_test_code
    previous.PhasePit=BoundaryPit
    if patched:candidate.build_test_code=lambda state,budget:candidate_build(state,budget)
    try:return previous.machine(**kwargs)
    finally:previous.PhasePit=original_class;candidate.build_test_code=original_build

# Capture original builder: boundary builder calls build_test_code internally.
original_build=candidate.build_test_code
def candidate_build(state,budget):
    active=candidate.build_test_code;candidate.build_test_code=original_build
    try:return candidate.build_boundary_test_code(state,budget)
    finally:candidate.build_test_code=active

def captured():
    results=[]
    for patched in [False,True]:
        u,p,l=machine(patched=patched)
        p.initialized=True;p.ticks=65500;p.origin2=0
        p.origin0=65500-65526;p.step=10
        u.mem_write(previous.STATE+48,struct.pack('<II',20,0x36))
        for reg,value in [(UC_X86_REG_ESI,previous.STATE),(UC_X86_REG_EBX,65500),
                          (UC_X86_REG_EDI,65526),(UC_X86_REG_ECX,3)]:u.reg_write(reg,value)
        rejected=False
        try:previous.call(u,l['verify_reload'],2,False)
        except UcError as err:assert err.errno==UC_ERR_INSN_INVALID;rejected=True
        if not patched:assert rejected and u.reg_read(UC_X86_REG_EAX)==0x8002
        else:assert not rejected
        results.append({'patched':patched,'rejected':rejected,'eax':hex(u.reg_read(UC_X86_REG_EAX)),
                        'ambiguous_latches':p.ambiguous_latches,'total_latches':p.latches})
    return results

def zero_budget():
    u,p,l=machine();p.step=0;p.origin0=0
    address=l['read_pair']+1
    assert bytes(u.mem_read(address,4))==struct.pack('<I',100000)
    # Shorten only the fixture's read-pair budget, leaving production intact.
    u.mem_write(address,struct.pack('<I',8))
    try:previous.call(u,l['clock_update'])
    except UcError as err:assert err.errno==UC_ERR_INSN_INVALID
    else:raise AssertionError('Constant zero never exhausted the retry budget')
    assert p.latches==8 and struct.unpack('<I',u.mem_read(previous.STATE,4))[0]==0
    return {'constant_zero_rejected':True,'fixture_latches':p.latches,'production_budget':100000}

def main():
    repro=captured()
    old_class=previous.PhasePit;old_build=candidate.build_test_code
    previous.PhasePit=BoundaryPit;candidate.build_test_code=lambda state,budget:candidate_build(state,budget)
    try:good=previous.valid_cases();bad=previous.invalid_cases();numbers=previous.arithmetic()
    finally:previous.PhasePit=old_class;candidate.build_test_code=old_build
    # Force zero on the first latch and exercise re-reading the exact boundary.
    boundaries=[]
    for phase in [0,32768]:
        u,p,l=machine();p.origin0=731-phase;p.step=731
        assert previous.call(u,l['clock_update'])==0 and p.ambiguous_latches>=1
        assert p.latches>8
        boundaries.append({'first_phase':phase,'ambiguous_latches':p.ambiguous_latches,'passed':True})
    termination=zero_budget()
    report={'generated_utc':utc_now(),'status':'isolated_zero_boundary_retry_pass','captured_r8':repro,
        'forced_first_latch_boundaries':boundaries,'valid_configurations':len(good),
        'counter_gap_cases':sum(x['counter_gaps'] for x in good),'reentrant_cached_reads':len(good),
        'negative_cases':len(bad),'arithmetic_cases':numbers['native_cases'],
        'negative_cases_including_constant_zero':len(bad)+1,'zero_retry_termination':termination,
        'production_retry_budget':100000,'watchdog_bypass':False,'runtime_boot_validated':False}
    (previous.RUN/'pit-boundary-r9-tests.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps(report),flush=True)

if __name__=='__main__':
    if '--zero-only' in sys.argv:
        result=zero_budget();path=previous.RUN/'pit-boundary-r9-tests.json'
        report=json.loads(path.read_text());report['zero_retry_termination']=result
        report['negative_cases_including_constant_zero']=report['negative_cases']+1
        path.write_text(json.dumps(report,indent=2),encoding='utf-8');print(json.dumps(result))
    else:main()
