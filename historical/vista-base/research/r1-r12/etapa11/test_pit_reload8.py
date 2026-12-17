"""Native timer tests with phase skew, closest wrong periods and captured r7 data."""
from pathlib import Path
import itertools
import json
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN,utc_now
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_INSN,UcError,UC_ERR_INSN_INVALID
from unicorn.x86_const import *
import pit_dual7 as dual
from test_dual7 import DualPit
from vista_cx8_bridge import Code
from fix_pit_phase import run_native
import pit_reload8 as candidate

RUN=PLAN/'ejecuciones/20261128-I486-advanced-first'
CODE,STATE,STACK,STOP=0x100000,0x200000,0x300000,0x100f00
REGS=[UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]


class PhasePit(DualPit):
    def __init__(self,owned=False,mode=3,null=0,pattern=(0,)):
        super().__init__(owned,mode,null);self.pattern=pattern
    def output(self,u,port,size,value,unused):
        if port!=0x43 or value!=0xca:return super().output(u,port,size,value,unused)
        assert size==1 and self.initialized and not u.reg_read(UC_X86_REG_EFLAGS)&0x200
        assert not self.queue[0x40] and not self.queue[0x42]
        skew=self.pattern[self.latches%len(self.pattern)]
        self.ticks+=self.step;self.latches+=1
        phase=(self.ticks-self.origin0+skew)%self.reload0
        if self.mode==3:
            count=(self.reload0-2*(phase%(self.reload0//2)))&65535
            status=0x36|(0x80 if phase<self.reload0//2 else 0)
        else:count=self.reload0-phase;status=0xb4
        count2=dual.P2-(self.ticks-self.origin2)%dual.P2;status2=0xb4
        if self.null:self.null-=1;status2|=0x40
        self.queue[0x40]=[status,count&255,count>>8&255]
        self.queue[0x42]=[status2,count2&255,count2>>8&255]


def machine(owned=False,mode=3,pattern=(0,),patched=True,budget=candidate.POLL_BUDGET,build_fn=None,device_cls=None):
    blob,labels=(build_fn or candidate.build_test_code)(STATE,budget) if patched else dual.build(STATE)
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(CODE,0x5000);u.mem_write(CODE,blob)
    u.mem_map(STATE,4096);u.mem_map(STACK,4096)
    if owned:u.mem_write(STATE+56,struct.pack('<I',1))
    device=(device_cls or PhasePit)(owned,mode,pattern=pattern)
    u.hook_add(UC_HOOK_INSN,device.input,None,1,0,UC_X86_INS_IN)
    u.hook_add(UC_HOOK_INSN,device.output,None,1,0,UC_X86_INS_OUT)
    return u,device,labels


def call(u,entry,flags=0x202,preserve=True):
    before={r:u.reg_read(r) for r in REGS}
    u.mem_write(STACK+0x800,struct.pack('<I',STOP));u.reg_write(UC_X86_REG_ESP,STACK+0x800)
    u.reg_write(UC_X86_REG_EFLAGS,flags)
    u.emu_start(entry,STOP,count=10000000)
    assert u.reg_read(UC_X86_REG_EIP)==STOP and u.reg_read(UC_X86_REG_ESP)==STACK+0x804
    if preserve:
        assert u.reg_read(UC_X86_REG_EFLAGS)==flags
        assert all(u.reg_read(r)==value for r,value in before.items())
    return u.reg_read(UC_X86_REG_EAX)|(u.reg_read(UC_X86_REG_EDX)<<32)


def captured_failure():
    report=json.loads((RUN/'r7-78-page-tables.json').read_text())['page_table_findings'][0]['phase0_exception']
    words=[int(x,16) for x in report['stack_dwords']]
    assert words[:4]==[0x2a0a,6,0xb6,3]
    assert int(report['registers']['Eax'],16)==0xfffe
    outcomes=[]
    for patched in [False,True]:
        u,p,labels=machine(pattern=(1,),patched=patched)
        p.initialized=True;p.ticks=words[0];p.origin2=0;p.origin0=words[0]-32765;p.step=10
        u.mem_write(STATE+48,struct.pack('<II',words[1],words[2]))
        for r,v in [(UC_X86_REG_ESI,STATE),(UC_X86_REG_EBX,words[0]),
                    (UC_X86_REG_EDI,32765),(UC_X86_REG_ECX,3)]:u.reg_write(r,v)
        rejected=False
        try:call(u,labels['verify_reload'],2,False)
        except UcError as err:
            assert err.errno==UC_ERR_INSN_INVALID;rejected=True
        if not patched:
            assert rejected and u.reg_read(UC_X86_REG_EAX)==0xfffe
        else:assert not rejected and p.latches>8
        outcomes.append({'patched':patched,'rejected':rejected,'latches':p.latches,
                         'eax':hex(u.reg_read(UC_X86_REG_EAX))})
    return {'previous_phase2':words[0],'previous_raw0':words[1],'previous_status0':words[2],
        'current_phase2':0x2a14,'current_raw0':65520,'old_inferred_reload':65534,
        'old_failure_reproduced_and_multi_edge_passed':True,'results':outcomes}


def valid_cases():
    results=[]
    patterns=[(0,),(1,),(-1,),(0,1),(-1,1),(1,0,-1,0)]
    for (owned,mode),flags,pattern,phase in itertools.product([(False,2),(False,3),(True,2)],
            [2,0x202,0x646],patterns,[0,113,32765,32768]):
        u,p,l=machine(owned,mode,pattern);p.origin0=phase;p.step=731
        assert call(u,l['clock_update'],flags)==0
        epoch=p.ticks
        gaps=[0,1,2,17,65520,65521,65536,dual.HZ,17*dual.HZ+23,
              (80 if owned else 200)*dual.HZ-1]
        for gap in gaps:
            p.step=gap;assert call(u,l['clock_update'],flags)==p.ticks-epoch
        latches=p.latches;u.mem_write(STATE+16,struct.pack('<I',1))
        assert call(u,l['clock_update'],flags)==p.ticks-epoch and p.latches==latches
        results.append({'owned':owned,'mode':mode,'flags':hex(flags),'pattern':pattern,
                        'initial_phase':phase,'counter_gaps':len(gaps),'reentrant_cached_read':True})
    return results


def invalid_cases():
    results=[]
    wrong=[(False,3,65534),(False,3,65532),(False,3,32768),(False,2,65535),
           (False,2,30000),(True,2,11948),(True,2,11950),(True,2,10000)]
    for (owned,mode,reload),pattern in itertools.product(wrong,[(0,),(0,1),(-1,1),(1,0,-1,0)]):
        u,p,l=machine(owned,mode,pattern);p.reload0=reload;p.step=731
        try:call(u,l['clock_update'])
        except UcError as err:assert err.errno==UC_ERR_INSN_INVALID
        else:raise AssertionError(('Accepted wrong reload',owned,mode,reload,pattern))
        assert struct.unpack('<I',u.mem_read(STATE,4))[0]==0
        results.append({'owned':owned,'mode':mode,'actual_reload':reload,'pattern':pattern,'rejected':True})
    for owned,mode,step in [(False,3,16384),(True,2,2987),(False,2,16384)]:
        u,p,l=machine(owned,mode);p.step=step
        try:call(u,l['clock_update'])
        except UcError as err:assert err.errno==UC_ERR_INSN_INVALID
        else:raise AssertionError('Accepted excluded poll interval')
        results.append({'owned':owned,'mode':mode,'excluded_poll_ticks':step,'rejected':True})
    u,p,l=machine(budget=8);p.step=0
    try:call(u,l['clock_update'])
    except UcError as err:assert err.errno==UC_ERR_INSN_INVALID
    else:raise AssertionError('Stuck counters did not exhaust the test budget')
    results.append({'stuck_counter_rejected':True,'fixture_budget':8,'production_budget':candidate.POLL_BUDGET})
    return results


def arithmetic():
    c=Code(0x100000);candidate.phase_decoder(c);blob=c.finish();count=0;separations=[]
    for tag,modulus,bound in [(2,65536,200),(3,65536,200),(4,dual.HAL_RELOAD,80)]:
        period=modulus*dual.P2;step=pow(dual.P2,-1,modulus)*dual.P2
        minimum=min(min((k*step)%period,period-(k*step)%period) for k in range(1,5))
        assert minimum>bound*dual.HZ
        separations.append({'tag':tag,'minimum_alias_gap_ticks':minimum,'minimum_alias_gap_seconds':minimum/dual.HZ,
                            'strict_sampling_bound_seconds':bound})
        for elapsed,error in itertools.product([0,1,2,16,modulus-1,modulus,dual.P2-1,dual.P2,
                                                dual.HZ,17*dual.HZ+23,bound*dual.HZ-1],range(-2,3)):
            assert run_native(blob,c.labels['phase_tolerant_crt'],(elapsed+error)%modulus,elapsed%dual.P2,tag)==elapsed
            count+=1
        try:run_native(blob,c.labels['phase_tolerant_crt'],(bound*dual.HZ)%modulus,(bound*dual.HZ)%dual.P2,tag)
        except UcError:count+=1
        else:raise AssertionError('Accepted excluded sampling bound')
    return {'native_cases':count,'alias_separation_checks':separations}


def main():
    reproduced=captured_failure();print(json.dumps({'captured_r7':reproduced}),flush=True)
    good=valid_cases();bad=invalid_cases();numbers=arithmetic()
    report={'generated_utc':utc_now(),'status':'isolated_period_and_phase_pass','captured_r7':reproduced,
        'valid_configurations':good,'valid_counter_gap_cases':sum(r['counter_gaps'] for r in good),
        'invalid_results':bad,'phase_decoder':numbers,'edges_required':candidate.EDGES,
        'production_poll_budget_per_edge':candidate.POLL_BUDGET,'endpoint_phase_error_ticks':2,
        'contract':'Same PIT input clock; phase offset within +/-1 tick per snapshot; polls less than one quarter expected P0 period; 8 valid edges before admission',
        'limits':['PIT clock and bus behavior are modeled, not physical hardware.',
                  'Whole missed PIT2 periods cannot be independently detected.',
                  'NMI/SMI/DMA and timer ownership remain platform constraints.'],
        'hal_watchdog_bypass':False,'full_os_boot_validated':False}
    (RUN/'pit-reload-r8-tests.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps({'status':report['status'],'valid_configurations':len(good),
        'gap_cases':report['valid_counter_gap_cases'],'negative_cases':len(bad),'arithmetic_cases':numbers['native_cases']}))


if __name__=='__main__':main()
