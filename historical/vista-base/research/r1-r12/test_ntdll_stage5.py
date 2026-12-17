"""CPL3 ntdll counter substitutions using native NT wrapper and INT 2E gateway.

The syscall's kernel service is an explicit fixture; no Windows process runs.
"""
import struct,itertools
from functools import lru_cache
from common import *
import fixture_stage5 as f
import cycle_scale5 as scale
import lfh_candidate,pefile
from unicorn import UC_HOOK_CODE,UC_HOOK_INTR
from unicorn.x86_const import *

META=f.META['ntdll'];REGS=[UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]


@lru_cache(maxsize=2)
def original(base):
    p=pefile.PE(data=lfh_candidate.original_paths()[0].read_bytes());p.relocate_image(base);return p.get_memory_mapped_image()


def execute(base,item,candidate,ticks,status=0):
    u=f.machine('ntdll',base)
    if not candidate:u.mem_write(base,original(base))
    u.mem_map(0x7ffe0000,4096);u.mem_write(0x7ffe0300,struct.pack('<I',base+0x65e80))
    u.mem_write(f.GDT+40,f.desc(0,0xfa));u.mem_write(f.GDT+48,f.desc(0,0xf2))
    u.mem_write(f.GDT+56,f.desc(f.DATA+0x10000,0xf2))
    for reg in REGS:u.reg_write(reg,f.DATA+0x8000)
    for reg in [UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_GS]:u.reg_write(reg,0x33)
    u.reg_write(UC_X86_REG_FS,0x3b)
    start=int(item.get('hook_site',item['site']),16);site=int(item['site'],16);length=item['length']
    u.mem_write(f.STUB,b'\xcf');u.mem_write(f.STACK+0x7000,struct.pack('<IIIII',base+start,0x2b,0x646,f.STACK+0x9000,0x33))
    u.reg_write(UC_X86_REG_ESP,f.STACK+0x7000);u.reg_write(UC_X86_REG_EFLAGS,2)
    calls=0;guard=False
    def interrupt(m,number,_):
        nonlocal calls
        assert number==0x2e,('Unexpected user exception',number,hex(m.reg_read(UC_X86_REG_EIP)))
        assert m.reg_read(UC_X86_REG_CS)==0x2b and m.reg_read(UC_X86_REG_EAX)==0xf0
        pointer,frequency=struct.unpack('<II',m.mem_read(m.reg_read(UC_X86_REG_EDX),8));assert frequency==0
        if status==0:m.mem_write(pointer,struct.pack('<Q',ticks))
        m.reg_write(UC_X86_REG_EAX,status);calls+=1
    def trace(m,addr,size,_):
        nonlocal guard
        if addr==f.STUB:return
        rva=addr-base
        allowed=start<=rva<start+length
        if candidate:
            allowed=allowed or int(META['code_rva'],16)<=rva<int(META['code_rva'],16)+0x2000 or 0x64f14<=rva<0x64f23 or 0x65e80<=rva<0x65e87
            if 'near_cave' in item:allowed=allowed or int(item['near_cave'],16)<=rva<int(item['near_cave'],16)+5
        if not allowed:m.emu_stop();return
        opcode=bytes(m.mem_read(addr,2))
        if opcode==b'\x0f\x31':
            assert not candidate
            value=ticks*scale.CYCLE_HZ//scale.PIT_HZ&0xffffffffffffffff
            m.reg_write(UC_X86_REG_EAX,value&0xffffffff);m.reg_write(UC_X86_REG_EDX,value>>32);m.reg_write(UC_X86_REG_EIP,addr+2)
        elif opcode==b'\x0f\x0b':guard=True;m.emu_stop()
    u.hook_add(UC_HOOK_INTR,interrupt);u.hook_add(UC_HOOK_CODE,trace)
    u.emu_start(f.STUB,f.STOP,count=3000)
    assert u.reg_read(UC_X86_REG_CS)==0x2b
    assert guard==(status!=0 and candidate)
    if candidate:assert calls==1
    sp=u.reg_read(UC_X86_REG_ESP)
    return {'regs':[u.reg_read(reg) for reg in REGS]+[sp], 'flags':u.reg_read(UC_X86_REG_EFLAGS),
        'end':u.reg_read(UC_X86_REG_EIP),'data':bytes(u.mem_read(f.DATA,0x10000)),
        'guard':guard,'syscall_calls':calls}


def main():
    results=[];failures=0
    for base,item,ticks in itertools.product([0x10000000,0x50000000],META['sites'],[0,1,0xfffffff0,0x100000001]):
        expected=execute(base,item,False,ticks);actual=execute(base,item,True,ticks)
        for key in ['regs','flags','end','data']:assert expected[key]==actual[key],(base,item,key)
        results.append({'base':hex(base),'site':item['site'],'ticks':ticks,'cpl':3,'native_int2e_gateway':True})
    for base,item in itertools.product([0x10000000,0x50000000],META['sites']):
        assert execute(base,item,True,0,status=0xc000000d)['guard'];failures+=1
    write_json('etapa5-pruebas-ntdll-usuario.json',{'generated_utc':utc_now(),'status':'pass',
        'cpl3_cycle_window_cases':len(results),'syscall_failure_guard_cases':failures,'results':results,
        'native_ntqpc_wrapper_and_int2e_executed':True,'kernel_service_body_modeled':True,
        'limitations':['Ring transition into the INT 2E kernel service is intercepted by the fixture.',
            'Windows syscall dispatch/probing and complete heap/process startup were not executed.']})
    print(json.dumps({'status':'pass','cpl3_cases':len(results),'failure_cases':failures}))


if __name__=='__main__':main()
