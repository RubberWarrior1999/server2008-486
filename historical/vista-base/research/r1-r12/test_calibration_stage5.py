"""Native reference MHz algorithm versus defined synthetic-rate replacement."""
import struct,itertools
from collections import deque
from common import *
import fixture_stage5 as f
import cycle_scale5 as scale
import pefile
from test_cycle_sites5 import old_image,OLD
from unicorn import UC_HOOK_CODE,UcError,UC_ERR_INSN_INVALID
from unicorn.x86_const import *

HAL_PE=pefile.PE(data=Path(f.META['hal']['path']).read_bytes())
KERNEL_PE=pefile.PE(data=Path(f.META['kernel']['path']).read_bytes())
DIV_IMPORT=next(i.address-HAL_PE.OPTIONAL_HEADER.ImageBase for d in HAL_PE.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name==b'_aulldiv')
DIV_EXPORT=next(s.address for s in KERNEL_PE.DIRECTORY_ENTRY_EXPORT.symbols if s.name==b'_aulldiv')


def mhz(base,candidate,flags,start):
    u=f.machine('hal',base)
    if not candidate:u.mem_write(base,old_image('hal',base))
    kernel_base=0x804d7000;kernel=f.image('kernel',kernel_base)
    u.mem_map(kernel_base,(len(kernel)+4095)&~4095);u.mem_write(kernel_base,kernel)
    u.mem_write(base+DIV_IMPORT,struct.pack('<I',kernel_base+DIV_EXPORT))
    wait=0;reads=0;trace=deque(maxlen=16)
    def boundary(m,addr,size,_):
        nonlocal wait,reads
        trace.append(hex(addr-base))
        rva=addr-base
        if not candidate and rva in [0x2738,0x278c,0xbc7c]:
            if rva==0xbc7c:wait+=1
            f.finish_api(m,0,0)
        if not candidate and rva==int(OLD['hal']['clock_labels']['qpc'],16):
            value=(start+reads*scale.CYCLE_HZ)&0xffffffffffffffff;reads+=1
            f.finish_api(m,value&0xffffffff,4);m.reg_write(UC_X86_REG_EDX,value>>32)
    u.hook_add(UC_HOOK_CODE,boundary);u.reg_write(UC_X86_REG_EFLAGS,flags)
    f.prepare(u,[])
    try:u.emu_start(base+0xbca2,f.STOP,count=2000)
    except UcError as error:raise AssertionError((candidate,hex(base),hex(u.reg_read(UC_X86_REG_EIP)),wait,reads,list(trace))) from error
    assert u.reg_read(UC_X86_REG_EIP)==f.STOP and u.reg_read(UC_X86_REG_EAX)==0
    value=struct.unpack('<I',u.mem_read(f.DATA+0x8000+0x3c4,4))[0]
    assert value==scale.CYCLE_HZ//1000000
    assert bool(u.reg_read(UC_X86_REG_EFLAGS)&0x200)==bool(flags&0x200)
    assert wait==(0 if candidate else 2) and reads==(0 if candidate else 2)
    return {'base':hex(base),'candidate':candidate,'flags':hex(flags),'start_cycles':start,
        'reported_synthetic_mhz':value,'rtc_wait_calls':wait,'physical_cpu_mhz_measured':False}


def barrier(base,flags,count,newcount):
    u=f.machine('hal',base);ptr=f.DATA;u.mem_write(ptr,struct.pack('<I',count));u.reg_write(UC_X86_REG_EFLAGS,flags)
    f.prepare(u,[ptr,newcount&0xffffffff,newcount>>32])
    rejected=False
    try:u.emu_start(base+0xb4c2,f.STOP,count=200)
    except UcError as error:assert error.errno==UC_ERR_INSN_INVALID;rejected=True
    assert rejected==(count!=1)
    actual=struct.unpack('<I',u.mem_read(ptr,4))[0];assert actual==(0 if count==1 else count)
    if not rejected:
        assert u.reg_read(UC_X86_REG_ESP)==f.STACK+0x8010
        assert u.reg_read(UC_X86_REG_EFLAGS)==flags
    return {'base':hex(base),'flags':hex(flags),'count':count,'newcount_ignored_on_up':newcount,'rejected':rejected}


def main():
    rates=[mhz(base,candidate,flags,start) for base,candidate,flags,start in itertools.product(
        [0x80010000,0x90010000],[False,True],[2,0x202],[0,0xfffffff0])]
    barriers=[barrier(base,flags,count,newcount) for base,flags,count,newcount in itertools.product(
        [0x80010000,0x90010000],[2,0x202],[0,1,2],[0,0xffffffffffffffff])]
    write_json('etapa5-pruebas-calibracion.json',{'generated_utc':utc_now(),'status':'pass',
        'native_mhz_algorithm_cases':len(rates),'up_calibration_barrier_cases':len(barriers),
        'rate_results':rates,'barrier_results':barriers,'physical_cpu_mhz_measured':False,
        'limitations':['Original RTC-edge and spinlock boundaries are fixtures.',
            'MHz field describes the synthetic cycle rate, not the physical/emulated CPU clock.',
            'Single-CPU barrier intentionally ignores NewCount, and rejects an inconsistent CPU count.']})
    print(json.dumps({'status':'pass','mhz_cases':len(rates),'barrier_cases':len(barriers)}))


if __name__=='__main__':main()
