"""Run the real retained GRUB4DOS checkrange parser against checktype."""
from build_support import *
sys.path.insert(0,str(VISTA))
from inspect_grub_selector import FatImage,discover
from grub_cpu_selector import patch_grub
from cpu_route import classify
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *

def case(exists,signature,vendor,legacy_range):
    original=FatImage(VISTA/'bin/ACPIBOOT-no-cr4.img').read('/GRLDR');raw=FatImage(BIN/'ACPIBOOT.IMG').read('/GRLDR');layout=discover(original)
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(0,0x100000);u.mem_write(layout['bias'],raw)
    u.mem_map(0x200000,0x10000);u.mem_map(0x300000,4096);u.mem_map(0x400000,4096)
    argument=('1 checktype' if legacy_range else '2:6 checktype').encode()+b'\0';u.mem_write(0x400000,argument)
    u.mem_write(0x208000,struct.pack('<III',0x300000,0x400000,0x20));u.reg_write(UC_X86_REG_ESP,0x208000)
    u.reg_write(UC_X86_REG_EFLAGS,0x202);state={'popfd':False,'queries':[]}
    def trace(u,address,size,_):
        if state['popfd'] and not exists:u.reg_write(UC_X86_REG_EFLAGS,u.reg_read(UC_X86_REG_EFLAGS)&~0x200000)
        opcode=bytes(u.mem_read(address,min(size,15)));state['popfd']=opcode==b'\x9d'
        if opcode==b'\x0f\xa2':
            if not exists:raise AssertionError('GRUB executed missing CPUID')
            leaf=u.reg_read(UC_X86_REG_EAX);state['queries'].append(leaf);chunks=struct.unpack('<III',vendor.encode())
            values=[1,chunks[0],chunks[2],chunks[1]] if leaf==0 else [signature,0,0,0x1bf]
            for r,v in zip([UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX],values):u.reg_write(r,v)
            u.reg_write(UC_X86_REG_EIP,address+2)
    u.hook_add(UC_HOOK_CODE,trace)
    u.emu_start(layout['related']['checkrange']['function']+layout['bias'],0x300000,count=100000)
    route=classify(exists,1,signature,vendor)['route'];expected=route==1 if legacy_range else 2<=route<=6
    actual=bool(u.reg_read(UC_X86_REG_EAX))
    if actual!=expected or u.reg_read(UC_X86_REG_EIP)!=0x300000:raise AssertionError('Real GRUB parser selected wrong route')
    return {'cpuid':exists,'signature':hex(signature),'vendor':vendor,'range':argument[:-1].decode(),'matched':actual,'route':route}

def main():
    cases=[]
    for exists,signature,vendor in [(False,0,'GenuineIntel'),(True,0x421,'GenuineIntel'),(True,0x513,'GenuineIntel'),(True,0x526,'GenuineIntel'),(True,0x1531,'GenuineIntel'),(True,0x1532,'GenuineIntel'),(True,0x153f,'GenuineIntel'),(True,0x530,'AuthenticAMD'),(True,0x20f00,'GenuineIntel')]:
        for legacy in (False,True):cases.append(case(exists,signature,vendor,legacy))
    result={'status':'pass','real_GRUB_044_checkrange_parser_executed':True,'cases':cases,'bios_boot_validated':False}
    (REPORTS/'r1-grub-selector-tests.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'status':'pass','cases':len(cases)}))

if __name__=='__main__':main()

