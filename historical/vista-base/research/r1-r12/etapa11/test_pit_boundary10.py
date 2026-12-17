"""Reproduce r9 Copying files UD2 and test mode-2 boundary retries."""
import json,struct
import test_pit_reload8 as base
import pit_reload8 as previous
from test_pit_boundary9 import BoundaryPit
import pit_boundary10 as candidate
from common import utc_now
from unicorn import UcError,UC_ERR_INSN_INVALID
from unicorn.x86_const import *

FACTORY=base.machine
class BiasPit(BoundaryPit):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs);self.peaks0=0;self.peaks2=0
        self.force0=None;self.force2=None;self.schedule=[]
    def output(self,u,port,size,value,unused):
        if port==0x43 and value==0xca and self.schedule:self.step=self.schedule.pop(0)
        super().output(u,port,size,value,unused)
        if port==0x43 and value==0xca:
            for portnum,bias,forced in [(0x40,self.mode==2,self.force0),(0x42,True,self.force2)]:
                q=self.queue[portnum];number=q[1]|q[2]<<8
                # Fast PIT mode-2 read_timer adds one; timer path clamps at65536.
                if bias:number=min(65536,(number or 65536)+1)
                if forced is not None:number=forced
                if portnum==0x40 and number==self.reload0+1:self.peaks0+=1
                if portnum==0x42 and number==65522:self.peaks2+=1
                q[1:]=[number&255,number>>8&255]

def machine(owned=False,mode=3,pattern=(0,),patched=True,budget=100000):
    u,p,l=FACTORY(owned,mode,pattern,True,budget,
        build_fn=candidate.build if patched else previous.build_boundary_test_code,device_cls=BiasPit)
    if budget!=100000:
        address=l['read_pair']+1;assert bytes(u.mem_read(address,4))==struct.pack('<I',100000)
        u.mem_write(address,struct.pack('<I',budget))
    return u,p,l

def captured():
    crash=json.loads((base.RUN/'r9-8e-page-tables.json').read_text())['page_table_findings'][0]
    regs=crash['specified_trap_frame']['fields']
    assert regs['eip']=='0x8941c202' and regs['edi']=='0x2eae' and regs['ebx']=='0xe227' and regs['eax']=='0x34'
    outcomes=[]
    for patched in [False,True]:
        u,p,l=machine(True,patched=patched);p.initialized=True;p.ticks=55654;p.origin2=0
        p.origin0=p.ticks-9707;p.step=2242
        words=[1,55653,1999304451,0,0,0,1999304451,0,1999304422,0,9706,4,0,0,1,0]
        u.mem_write(base.STATE,struct.pack('<16I',*words))
        rejected=False
        try:value=base.call(u,l['clock_update'],2)
        except UcError as err:assert err.errno==UC_ERR_INSN_INVALID;rejected=True
        if not patched:
            assert rejected and u.reg_read(UC_X86_REG_EDI)==11950 and u.reg_read(UC_X86_REG_EBX)==57895 and u.reg_read(UC_X86_REG_EAX)==0x34
        else:assert not rejected and value==1999304451+4484 and p.peaks0==1 and p.latches==2
        outcomes.append({'patched':patched,'rejected':rejected,'latches':p.latches,'peak0_samples':p.peaks0,
            'total':None if rejected else value})
    return outcomes

def boundary_cases():
    rows=[]
    for owned,mode in [(False,2),(False,3),(True,2)]:
        u,p,l=machine(owned,mode);p.schedule=[65521,731];p.step=731
        assert base.call(u,l['clock_update'])==0 and p.peaks2>=1
        rows.append({'owned':owned,'mode':mode,'forced_pit2_reload_plus_one':True,'latches':p.latches})
    u,p,l=machine(True);p.origin0=731;p.step=731
    assert base.call(u,l['clock_update'])==0 and p.peaks0>=1
    rows.append({'forced_hal_pit0_reload_plus_one':True,'latches':p.latches})
    for phase in [0,32768]:
        u,p,l=machine();p.origin0=731-phase;p.step=731
        assert base.call(u,l['clock_update'])==0 and p.ambiguous_latches>=1
        rows.append({'retained_mode3_boundary':phase,'passed':True})
    for channel,value in [('pit0',0),('pit0',11950),('pit0',11951),('pit2',0),('pit2',65522),('pit2',65523)]:
        u,p,l=machine(True,budget=8)
        if channel=='pit0':p.force0=value
        else:p.force2=value
        try:base.call(u,l['clock_update'])
        except UcError as err:assert err.errno==UC_ERR_INSN_INVALID
        else:raise AssertionError(('Persistent invalid counter admitted',channel,value))
        assert struct.unpack('<I',u.mem_read(base.STATE,4))[0]==0
        expected=1 if value in [11951,65523] else 8
        assert p.latches==expected
        rows.append({'channel':channel,'constant_count':value,'rejected':True,'latches':p.latches,'fixture_budget':8})
    return rows

def main():
    repro=captured();print(json.dumps({'captured_r9':repro}),flush=True)
    saved=base.machine;base.machine=machine
    try:good=base.valid_cases();bad=base.invalid_cases();arithmetic=base.arithmetic()
    finally:base.machine=saved
    boundary=boundary_cases()
    report={'generated_utc':utc_now(),'status':'isolated_mode2_boundary_retry_pass','captured_r9':repro,
        'valid_configurations':len(good),'counter_gap_cases':sum(x['counter_gaps'] for x in good),
        'reentrant_cached_reads':len(good),'retained_negative_cases':len(bad),'arithmetic_cases':arithmetic['native_cases'],
        'boundary_cases':boundary,'production_read_retry_budget':100000,
        'policy':'Mode-2 PIT2 or HAL-owned PIT0: retry zero or exactly reload+1; reject larger values. Do not clamp, accept a sample, change reload, or bypass period/phase/watchdog checks.',
        'runtime_boot_validated':False,'hardware_model_limit':'Modeled fast-PIT +1 count quantization; real hardware validation remains separate.'}
    (base.RUN/'pit-boundary-r10-tests.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps({k:v for k,v in report.items() if k!='boundary_cases'}),flush=True)

if __name__=='__main__':main()
