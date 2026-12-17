"""All stage-4 TSC substitutions retain instruction-window effects after scaling.

Reference PE is stage 4 with a modeled counter in expected output units.
Candidate PE executes the real scale helper with raw PIT-valued QPC fixture.
"""
import struct,itertools
from functools import lru_cache
from common import *
import fixture_stage5 as f
import cycle_scale5 as scale
import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *

OLD=json.loads((REPORTS/'etapa4-candidatos.json').read_text())['components']
TICKS=0x100001234
CYCLES=(TICKS*scale.CYCLE_HZ//scale.PIT_HZ)&0xffffffffffffffff
REGS=[UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]


@lru_cache(maxsize=6)
def old_image(name,base):
    p=pefile.PE(data=Path(OLD[name]['path']).read_bytes());p.relocate_image(base);return p.get_memory_mapped_image()


def execute(name,item,base,candidate,flags,choice=1):
    u=f.machine(name,base)
    if not candidate:u.mem_write(base,old_image(name,base))
    for reg in REGS:u.reg_write(reg,f.DATA+0x8000)
    expected_ticks=TICKS if item['label']=='rdtsc_existing_qpc_path' and choice==0 else CYCLES
    qpc=TICKS if candidate else expected_ticks
    stub=b'\xb8'+struct.pack('<I',qpc&0xffffffff)+b'\xba'+struct.pack('<I',qpc>>32)+b'\xc2\x04\x00'
    u.mem_write(f.STUB,stub)
    if name=='kernel':u.mem_write(base+0x1128,struct.pack('<I',f.STUB))
    else:
        label=f.META[name]['labels']['qpc'] if candidate else OLD[name]['clock_labels']['qpc']
        u.mem_write(base+int(label,16),stub)
    start=int(item.get('hook_site',item['site']),16);length=item['length']
    if item['label']=='rdtsc_whole_function':start=0x7a9f;length=0x22
    if item['label']=='rdtsc_existing_qpc_path':
        start=0x6f246;length=0xf;u.reg_write(UC_X86_REG_EAX,choice);u.reg_write(UC_X86_REG_EDX,0)
    f.prepare(u,[]);u.reg_write(UC_X86_REG_EFLAGS,flags)
    section=int(OLD[name]['section_rva'],16);new_end=int(f.META[name]['code_rva'],16)+0x2000
    def trace(m,addr,size,_):
        rva=addr-base
        allowed=start<=rva<start+length or section<=rva<new_end or f.STUB<=addr<f.STUB+13
        if 'near_cave' in item:allowed=allowed or int(item['near_cave'],16)<=rva<int(item['near_cave'],16)+5
        if not allowed:m.emu_stop();return
        if bytes(m.mem_read(addr,2))==b'\x0f\x31':raise AssertionError('Native RDTSC reached')
    u.hook_add(UC_HOOK_CODE,trace);u.emu_start(base+start,f.STOP,count=3000)
    sp=u.reg_read(UC_X86_REG_ESP)
    return {'regs':[u.reg_read(reg) for reg in REGS]+[sp], 'flags':u.reg_read(UC_X86_REG_EFLAGS),
        'end':u.reg_read(UC_X86_REG_EIP),'data':bytes(u.mem_read(f.DATA,0x20000)),
        'live_stack':bytes(u.mem_read(min(sp,f.STACK+0x8000),0x9000-min(sp-f.STACK,0x8000)))}


def main():
    results=[]
    for name,meta in OLD.items():
        bases=[0x80010000,0x90010000] if name=='hal' else [0x400000,0x804d7000]
        for item in meta['patches']:
            if not item['label'].startswith('rdtsc'):continue
            for base,flags,choice in itertools.product(bases,[0x202,0x646],
                    [0,1] if item['label']=='rdtsc_existing_qpc_path' else [1]):
                reference=execute(name,item,base,False,flags,choice)
                actual=execute(name,item,base,True,flags,choice)
                for key in reference:assert reference[key]==actual[key],(name,item['site'],choice,key)
                results.append({'component':name,'site':item['site'],'base':hex(base),'flags':hex(flags),
                    'qpc_vs_cycles_choice':choice,'passed':True})
    write_json('etapa5-pruebas-consumidores-ciclos.json',{'generated_utc':utc_now(),'status':'pass',
        'differential_cycle_window_cases':len(results),'reference_pit_ticks':TICKS,'synthetic_cycles':CYCLES,
        'cycle_hz':scale.CYCLE_HZ,'qpc_hz':scale.PIT_HZ,'results':results,
        'full_consumer_algorithms_validated':False,
        'limitations':['This checks all substituted read windows, not every complete calibration/accounting algorithm.',
            'QPC values are controlled fixtures; synthetic cycles do not measure physical CPU instructions.']})
    print(json.dumps({'status':'pass','differential_cycle_window_cases':len(results)}))


if __name__=='__main__':main()
