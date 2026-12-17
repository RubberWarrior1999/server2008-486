"""Native paired-PIT arithmetic and simultaneous-latch model; no hardware proof."""
import struct,random,itertools
from common import *
import pit_dual7 as dual
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_INSN,UcError,UC_ERR_INSN_INVALID
from unicorn.x86_const import *

CODE,STATE,STACK,STOP=0x100000,0x200000,0x300000,0x100f00
REGS=[UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]

class DualPit:
    def __init__(self,owned=False,mode=3,null=0):
        self.ticks=0;self.step=17;self.reload0=dual.HAL_RELOAD if owned else 65536
        self.mode=2 if owned else mode;self.origin0=113;self.origin2=0;self.pending=None;self.writes=[]
        self.queue={0x40:[],0x42:[]};self.speaker=0xae;self.initialized=False;self.null=null;self.latches=0
    def output(self,u,port,size,value,_):
        assert size==1
        if port in [0x42,0x61] or port==0x43 and value in [0xb4,0xca]:
            assert not u.reg_read(UC_X86_REG_EFLAGS)&0x200
        if port==0x61:self.speaker=value
        elif port==0x43:
            if value==0xb4:self.pending=0x42;self.writes=[]
            elif value==0x34:self.pending=0x40;self.writes=[]
            else:
                assert value==0xca and self.initialized
                assert not self.queue[0x40] and not self.queue[0x42]
                self.ticks+=self.step;self.latches+=1
                phase0=(self.ticks-self.origin0)%self.reload0
                if self.mode==3:
                    half=self.reload0//2;count0=(self.reload0-2*(phase0%half))&65535
                    status0=0x36|(0x80 if phase0<half else 0)
                else:count0=self.reload0-phase0;status0=0xb4
                count2=dual.P2-(self.ticks-self.origin2)%dual.P2;status2=0xb4
                if self.null:self.null-=1;status2|=0x40
                self.queue[0x40]=[status0,count0&255,count0>>8&255]
                self.queue[0x42]=[status2,count2&255,count2>>8&255]
        elif port in [0x40,0x42]:
            assert self.pending==port;self.writes.append(value)
            if len(self.writes)==2:
                number=self.writes[0]|self.writes[1]<<8
                if port==0x42:assert number==dual.P2;self.initialized=True;self.origin2=self.ticks
                else:self.reload0=number or 65536;self.mode=2;self.origin0=self.ticks
                self.pending=None
        elif port in [0x20,0x21,0xa0,0xa1]:return
        else:raise AssertionError(('Unexpected out',hex(port),value))
    def input(self,u,port,size,_):
        assert size==1
        if port==0x61:return self.speaker
        if port in [0x20,0x21,0xa0,0xa1]:return 0xff
        assert port in self.queue and self.queue[port]
        assert not u.reg_read(UC_X86_REG_EFLAGS)&0x200
        return self.queue[port].pop(0)

def machine(owned=False,mode=3,null=0):
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    code,labels=dual.build(STATE);u.mem_map(CODE,4096);u.mem_write(CODE,code)
    u.mem_map(STATE,4096);u.mem_map(STACK,4096)
    if owned:u.mem_write(STATE+56,struct.pack('<I',1))
    device=DualPit(owned,mode,null)
    u.hook_add(UC_HOOK_INSN,device.input,None,1,0,UC_X86_INS_IN)
    u.hook_add(UC_HOOK_INSN,device.output,None,1,0,UC_X86_INS_OUT)
    return u,device,labels

def call(u,entry,flags=0x202):
    before={r:u.reg_read(r) for r in REGS};u.mem_write(STACK+0x800,struct.pack('<I',STOP))
    u.reg_write(UC_X86_REG_ESP,STACK+0x800);u.reg_write(UC_X86_REG_EFLAGS,flags)
    u.emu_start(entry,STOP,count=1000000)
    assert u.reg_read(UC_X86_REG_EIP)==STOP and u.reg_read(UC_X86_REG_ESP)==STACK+0x804
    assert u.reg_read(UC_X86_REG_EFLAGS)==flags
    for r,v in before.items():assert u.reg_read(r)==v
    return u.reg_read(UC_X86_REG_EAX)|u.reg_read(UC_X86_REG_EDX)<<32

def arithmetic():
    rng=random.Random(0x486700);u,_,labels=machine();count=0
    for tag,n0 in [(2,65536),(3,65536),(4,dual.HAL_RELOAD)]:
        period=n0*dual.P2
        for value in [0,1,65535,65536,65549,period-1]+[rng.randrange(period) for _ in range(1500)]:
            u.reg_write(UC_X86_REG_EAX,value%n0);u.reg_write(UC_X86_REG_EDX,value%dual.P2)
            u.reg_write(UC_X86_REG_ECX,tag);assert call(u,labels['crt'])==value;count+=1
    return count

def sequences():
    rng=random.Random(0x7007);rows=[]
    for owned,mode,flags,null in itertools.product([False,True],[2,3],[2,0x202,0x646],[0,3]):
        u,p,l=machine(owned,mode,null);assert call(u,l['clock_update'],flags)==0;epoch=p.ticks
        period=p.reload0*dual.P2
        gaps=[0,13,65536,65549,131085,1193182*60,period-1]
        gaps += [rng.randrange(period) for _ in range(120)]
        for gap in gaps:
            p.step=gap;assert call(u,l['clock_update'],flags)==p.ticks-epoch
        # Reentrant/NMI query returns the published snapshot, with no device I/O.
        snapshot=p.ticks-epoch;latches=p.latches;u.mem_write(STATE+16,struct.pack('<I',1))
        assert call(u,l['clock_update'],flags)==snapshot and p.latches==latches
        rows.append({'hal_owned':owned,'pit0_mode':p.mode,'flags':hex(flags),'null_polls':null,
            'gap_cases':len(gaps),'joint_period_ticks':period,'joint_period_seconds':period/dual.HZ})
    return rows

def aliases():
    rows=[]
    for owned in [False,True]:
        u,p,l=machine(owned);call(u,l['clock_update']);period=p.reload0*dual.P2
        p.step=period+13;actual=call(u,l['clock_update']);assert actual==13
        rows.append({'owned':owned,'elapsed_ticks':period+13,'observed_ticks':actual,
            'exact_recovery_outside_joint_period':False})
    return rows

def reload_admission():
    rows=[]
    for owned,actual in [(False,65536),(False,30000),(True,dual.HAL_RELOAD),(True,10000)]:
        u,p,l=machine(owned);p.reload0=actual;rejected=False
        try:call(u,l['clock_update'])
        except UcError as exc:assert exc.errno==UC_ERR_INSN_INVALID;rejected=True
        assert rejected==(actual!=(dual.HAL_RELOAD if owned else 65536))
        rows.append({'hal_owned':owned,'actual_reload':actual,'rejected':rejected})
    # Exercise first-probe phases far from a wrap/OUT edge.
    for phase in [0,1,16384,32768]:
        u,p,l=machine();p.origin0=phase
        assert call(u,l['clock_update'])==0
        p.step=65549;assert call(u,l['clock_update'])==65549
        rows.append({'initial_phase_offset':phase,'accepted':True})
    return rows

def main():
    a=arithmetic();s=sequences();bad=aliases();admissions=reload_admission()
    write_json('etapa7-pruebas-pit-doble.json',{'generated_utc':utc_now(),'status':'pass',
        'native_crt_arithmetic_cases':a,'paired_clock_sequence_cases':sum(x['gap_cases'] for x in s),
        'configurations':s,'out_of_contract_aliases':bad,'native_backend_bytes':len(dual.build()[0]),
        'reload_admission_cases':len(admissions),'reload_admission_results':admissions,
        'resolution_hz':dual.HZ,'pit2_reload':dual.P2,'arbitrary_multiwrap_recovery':False,
        'limitations':['Requires an 8254 with simultaneous readback and both counters driven by the same clock.',
            'PIT0 reload is checked from a short observed edge/wrap; mode and continued exclusive ownership remain profile contracts.',
            'Exactness requires gaps strictly less than the joint period; no independent RTC epoch is implemented.']})
    print(json.dumps({'status':'pass','crt_cases':a,'paired_clock_cases':sum(x['gap_cases'] for x in s)}))

if __name__=='__main__':main()
