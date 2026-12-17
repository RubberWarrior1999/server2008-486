"""Execute both media guards across no-CPUID/non-MMX/MMX and relocation cases."""
from stage2lib import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
import itertools

meta=json.loads((REPORTS/'winsat-guard-component.json').read_text())
raw=Path(meta['path']).read_bytes();assert sha(raw)==meta['sha256']
original=pefile.PE(str(SOURCES/'Vista-winsat.exe'))
patched=pefile.PE(data=raw)
def imports(p):return [(d.dll,[(i.name,i.ordinal,i.address-p.OPTIONAL_HEADER.ImageBase) for i in d.imports]) for d in p.DIRECTORY_ENTRY_IMPORT]
assert imports(original)==imports(patched)
assert not patched.OPTIONAL_HEADER.DATA_DIRECTORY[11].Size
assert patched.OPTIONAL_HEADER.CheckSum==patched.generate_checksum()
assert patched.OPTIONAL_HEADER.SizeOfImage==align(patched.sections[-1].VirtualAddress+patched.sections[-1].Misc_VirtualSize,4096)
rows=[];MEM=0x30000000;SP=MEM+0x8000;OBJ=MEM+0x100;STOP=0x31000000
registers=[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]
for hook,base,cpuid,maxleaf,mmx,flags in itertools.product(meta['hooks'],[0x1000000,0x14000000],[False,True],[0,1],[False,True],[0x202,0x247]):
    if not cpuid and maxleaf!=0:continue
    p=pefile.PE(data=raw);p.relocate_image(base);mapped=p.get_memory_mapped_image()
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(base,align(len(mapped),4096));u.mem_write(base,mapped)
    u.mem_map(MEM,0x10000);u.mem_map(STOP,4096)
    initial=[0x11223344,OBJ,0x33445566,0x44556677,0x55667788,0x66778899,0x778899aa]
    for reg,v in zip(registers,initial):u.reg_write(reg,v)
    u.reg_write(UC_X86_REG_ESP,SP);u.reg_write(UC_X86_REG_EFLAGS,flags)
    u.mem_write(SP,struct.pack('<4I',STOP,0xaabbccdd,0xbbccddee,0xccddeeff))
    u.mem_write(OBJ,bytes([0x55])*128);before=bytes(u.mem_read(OBJ,128));calls=[];ending=[]
    native=cpuid and maxleaf>=1 and mmx
    def boundary(cpu,at,size,_):
        code=bytes(cpu.mem_read(at,size))
        if code==b'\x9d' and not cpuid:
            stack=cpu.reg_read(UC_X86_REG_ESP);v=struct.unpack('<I',cpu.mem_read(stack,4))[0]
            cpu.mem_write(stack,struct.pack('<I',v&~0x200000))
        elif code==b'\x0f\xa2':
            assert cpuid
            leaf=cpu.reg_read(UC_X86_REG_EAX);calls.append(leaf)
            cpu.reg_write(UC_X86_REG_EAX,maxleaf if leaf==0 else 0x543)
            cpu.reg_write(UC_X86_REG_EBX,0xdeadbeef);cpu.reg_write(UC_X86_REG_ECX,0xfeedface)
            cpu.reg_write(UC_X86_REG_EDX,0x800000 if leaf==1 and mmx else 0)
            cpu.reg_write(UC_X86_REG_EIP,at+2)
        elif at==base+hook['continuation_rva']:
            assert native
            assert [cpu.reg_read(r) for r in registers]==initial
            assert cpu.reg_read(UC_X86_REG_ESP)==SP-4
            assert struct.unpack('<I',cpu.mem_read(SP-4,4))[0]==0x424
            ending.append('original_prologue');cpu.emu_stop()
        elif at==STOP:
            assert not native;ending.append('unsupported');cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,boundary)
    u.emu_start(base+hook['site_rva'],STOP+1,count=500)
    assert ending==['original_prologue' if native else 'unsupported']
    assert u.reg_read(UC_X86_REG_EFLAGS)==flags
    after=bytes(u.mem_read(OBJ,128))
    if native:assert after==before
    else:
        expected=bytearray(before);struct.pack_into('<I',expected,0x18,5);assert after==bytes(expected)
        assert u.reg_read(UC_X86_REG_ESP)==SP+16
        assert [u.reg_read(r) for r in registers]==[(initial[0]&0xffffff00)|1,*initial[1:]]
    assert calls==([] if not cpuid else [0] if maxleaf==0 else [0,1])
    rows.append({'function':hook['function'],'base':hex(base),'CPUID':cpuid,'maximum_leaf':maxleaf,'MMX':mmx,'flags':hex(flags),'route':ending[0]})
report('winsat-guard-tests.json',{'utc':now(),'status':'pass','cases':len(rows),'rows':rows,
       'scope':'Actual guard machine code; modeled EFLAGS.ID availability and CPUID results. Registers, flags, stack, object state, original import table, relocation, and original prologue verified. No guest OOBE integration test yet.'})
print(json.dumps({'status':'pass','cases':len(rows),'runtime_test_pending':True}))
