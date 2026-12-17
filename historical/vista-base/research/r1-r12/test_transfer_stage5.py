"""Native loader GDT/IDT/segment/far-return handoff to kernel entry.

Processor-context helper and initial tables are fixtures. Kernel entry is stop.
"""
import struct,itertools
from common import *
import fixture_stage5 as f
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *


def case(loader_base,kernel_base):
    u=f.machine('winload',loader_base);kernel=f.image('kernel',kernel_base)
    u.mem_map(kernel_base,(len(kernel)+4095)&~4095);u.mem_write(kernel_base,kernel)
    gdt=f.GDT+0x800;idt=f.DATA+0x12000;tss=f.DATA+0x14000;block=f.DATA+0x16000
    u.mem_write(gdt+8,f.desc(0,0x9a));u.mem_write(gdt+16,f.desc(0,0x92));u.mem_write(gdt+48,f.desc(f.PCR,0x92))
    u.mem_write(gdt+40,struct.pack('<HHBBBB',0x67,tss&65535,tss>>16&255,0x89,0,tss>>24&255))
    u.mem_write(tss+0x66,struct.pack('<H',0x68))
    u.mem_write(loader_base+0x100ea8,struct.pack('<HI',0x3ff,gdt))
    u.mem_write(loader_base+0x100ea0,struct.pack('<HI',0x7ff,idt))
    target=kernel_base+0xe34b0;entered=False
    def hook(m,addr,size,_):
        nonlocal entered
        if addr==loader_base+0x7cfa:f.finish_api(m,0,0)
        elif addr==target:entered=True;m.emu_stop()
    u.hook_add(UC_HOOK_CODE,hook);f.prepare(u,[block,target]);u.emu_start(loader_base+0x38d14,f.STOP,count=200)
    assert entered
    assert u.reg_read(UC_X86_REG_CS)==8 and u.reg_read(UC_X86_REG_FS)==0x30
    for reg in [UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_SS,UC_X86_REG_GS]:assert u.reg_read(reg)==0x10
    sp=u.reg_read(UC_X86_REG_ESP);assert struct.unpack('<II',u.mem_read(sp,8))==(0,block)
    assert u.reg_read(UC_X86_REG_ECX)==block
    assert u.reg_read(UC_X86_REG_GDTR)[1:3]==(gdt,0x3ff)
    assert u.reg_read(UC_X86_REG_IDTR)[1:3]==(idt,0x7ff)
    return {'loader_base':hex(loader_base),'kernel_base':hex(kernel_base),'entry_reached':hex(target),
        'native_lgdt_lidt_ltr_retf_executed':True,'kernel_initialization_executed':False}


def main():
    rows=[case(a,b) for a,b in [(0x400000,0x804d7000),(0x804d7000,0x82000000)]]
    write_json('etapa5-pruebas-transferencia.json',{'generated_utc':utc_now(),'status':'pass',
        'native_transfer_cases':len(rows),'results':rows,'full_boot_validated':False,
        'limitations':['The context-preparation helper is stubbed and tables are supplied by the fixture.',
            'Execution stops at KiSystemStartup; no complete kernel initialization or physical paging proof.']})
    print(json.dumps({'status':'pass','native_transfer_cases':len(rows)}))


if __name__=='__main__':main()
