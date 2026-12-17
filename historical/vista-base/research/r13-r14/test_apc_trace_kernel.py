"""Differentially execute original and instrumented critical-region APIs."""
from stage2lib import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn.x86_const import *
import itertools

meta=json.loads((REPORTS/'apc-trace-kernel.json').read_text());raw=Path(meta['path']).read_bytes();assert sha(raw)==meta['sha256']
original=(BIN/'nt486krn.exe').read_bytes();MEM=0x30000000;THREAD=MEM+0x1000;SP=MEM+0x8000;STOP=0x31000000
REGS=[UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_ESP]
initial=[0x11223344,0x22334455,0x33445566,0x44556677,SP+0x100,0x55667788,0x66778899,SP]
def machine(data,base,counter,flags):
    p=pefile.PE(data=data);p.relocate_image(base);mapped=p.get_memory_mapped_image()
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(base,align(len(mapped),4096));u.mem_write(base,mapped)
    u.mem_map(MEM,0x10000);u.mem_map(STOP,4096)
    # 32-bit present writable FS segment with PCR base MEM, selector 0x30.
    gdt=MEM+0xf000;limit=0xfffff;segment_base=MEM
    desc=(limit&0xffff)|((segment_base&0xffffff)<<16)|(0x92<<40)|(((limit>>16)&15)<<48)|(0xc<<52)|(((segment_base>>24)&255)<<56)
    u.mem_write(gdt+8,struct.pack('<Q',0x00cf9a000000ffff));u.mem_write(gdt+16,struct.pack('<Q',0x00cf92000000ffff))
    u.mem_write(gdt+0x30,struct.pack('<Q',desc));u.reg_write(UC_X86_REG_CR0,0x11);u.reg_write(UC_X86_REG_GDTR,(0,gdt,0xff,0))
    u.reg_write(UC_X86_REG_CS,8)
    for reg in [UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_SS]:u.reg_write(reg,16)
    u.reg_write(UC_X86_REG_FS,0x30)
    u.mem_write(MEM+0x124,struct.pack('<I',THREAD));u.mem_write(THREAD+0x80,struct.pack('<HH',counter&0xffff,0))
    u.mem_write(THREAD+0x38,struct.pack('<II',THREAD+0x38,THREAD+0x38))
    u.mem_write(SP,struct.pack('<I',STOP))
    syms=json.loads((REPORTS/'symbols-ntoskrnl.exe.json').read_text())['symbols']
    u.mem_write(base+syms['KeTickCount']['rva'],struct.pack('<I',0x1234))
    for reg,value in zip(REGS,initial):u.reg_write(reg,value)
    u.reg_write(UC_X86_REG_EFLAGS,flags)
    return u
rows=[]
for hook,base,counter,flags in itertools.product(meta['hooks'],[0x8185e000,0x92000000],[0,-1,-2,-16],[0x202,0x247]):
    native=machine(original,base,counter,flags);traced=machine(raw,base,counter,flags)
    for label,u in [('native',native),('traced',traced)]:
        try:u.emu_start(base+hook['site_rva'],STOP,count=1000)
        except Exception as error:raise RuntimeError((label,hook['function'],hex(u.reg_read(UC_X86_REG_EIP)),str(error))) from error
    assert [native.reg_read(r) for r in REGS]==[traced.reg_read(r) for r in REGS]
    assert native.reg_read(UC_X86_REG_EFLAGS)==traced.reg_read(UC_X86_REG_EFLAGS)
    assert native.mem_read(THREAD,0x100)==traced.mem_read(THREAD,0x100)
    count=struct.unpack('<I',traced.mem_read(base+meta['state_rva'],4))[0];assert count==1
    record=struct.unpack('<8I',traced.mem_read(base+meta['state_rva']+32,32))
    assert record==(THREAD,STOP,counter&0xffff,hook['event'],initial[4],SP-4,0x1234,flags)
    rows.append({'function':hook['function'],'base':hex(base),'initial_counter':counter,'initial_flags':hex(flags),'native_behavior_identical':True})
report('apc-trace-kernel-tests.json',{'utc':now(),'status':'pass','candidate_sha256':meta['sha256'],'cases':len(rows),'rows':rows})
print(json.dumps({'status':'pass','cases':len(rows),'native_behavior_identical':True}))
