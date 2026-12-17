"""Execute Vista's actual token parser, CI initialization and header validator."""
from stage2lib import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
import itertools

def machine(raw,base):
    p=pefile.PE(data=raw);p.relocate_image(base);image=p.get_memory_mapped_image()
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(base,align(len(image),4096));u.mem_write(base,image);u.mem_map(0x30000000,0x10000);u.mem_map(0x31000000,4096)
    return u

def main():
    row=json.loads((ROOT/'components.json').read_text())['components']['ntoskrnl.exe'];raw=Path(row['path']).read_bytes();assert sha(raw)==row['sha256']
    syms=symbols('ntoskrnl.exe');ci=row['ci_policy'];cases=[];validation=[]
    options=[('',6),('NUMPROC=1',6),('/DISABLE_INTEGRITY_CHECKS',0),('/TESTSIGNING',14),
        ('/DISABLE_INTEGRITY_CHECKS /TESTSIGNING',8),('DISABLE_INTEGRITY_CHECKS',6),('TESTSIGNING',6),
        ('VISTA_486_CI_OFF',0),('VISTA_486_CI_OFF /TESTSIGNING',8),('/VISTA_486_CI_OFF',0),('/VISTA_486_CI_OFF /TESTSIGNING',8),
        ('XVISTA_486_CI_OFF',6),('VISTA_486_CI_OFF=0',6),('/VISTA_486_CI_OFF=0',6)]
    for base,(text,expected) in itertools.product((0x400000,0x8140e000),options):
        u=machine(raw,base);loader=0x30001000;string=0x30002000;stack=0x30008000
        u.mem_write(base+0xf6544,b'\0');u.mem_write(base+syms['KeLoaderBlock']['rva'],struct.pack('<I',loader))
        u.mem_write(loader+0x44,struct.pack('<I',string));u.mem_write(string,text.encode()+b'\0')
        u.mem_write(stack,struct.pack('<I',0x31000000));u.reg_write(UC_X86_REG_ESP,stack);seen=[]
        def initialize(cpu,address,size,_):
            if address!=base+syms['CiInitialize']['rva']:return
            sp=cpu.reg_read(UC_X86_REG_ESP);ret,flags,context,callbacks=struct.unpack('<4I',cpu.mem_read(sp,16))
            assert context==loader+0x10 and callbacks==base+syms['g_CiCallbacks']['rva']
            seen.append(flags);cpu.reg_write(UC_X86_REG_EAX,0);cpu.reg_write(UC_X86_REG_ESP,sp+16);cpu.reg_write(UC_X86_REG_EIP,ret)
        hook_id=u.hook_add(UC_HOOK_CODE,initialize)
        u.emu_start(base+syms['SepInitializeCodeIntegrity']['rva'],0x31000000,count=20000);u.hook_del(hook_id)
        assert seen==[expected] and u.reg_read(UC_X86_REG_ESP)==stack+4,(hex(base),text,seen,expected,hex(u.reg_read(UC_X86_REG_ESP)))
        enabled=u.mem_read(base+ci['ci_enabled_rva'],1)[0];assert enabled==bool(expected&6)
        cases.append({'base':hex(base),'options':text,'CiInitialize_flags':expected,'g_CiEnabled':enabled})
        for allocated in (0x30000300,0):
            u.mem_write(base+syms['g_CiCallbacks']['rva'],struct.pack('<I',0x31000010));u.mem_write(0x30000200,bytes(4))
            u.mem_write(stack,struct.pack('<5I',0x31000020,0x30003000,0x30004000,4096,0));u.reg_write(UC_X86_REG_ESP,stack);u.reg_write(UC_X86_REG_ESI,0x30000200);calls=[]
            def boundary(cpu,address,size,_):
                if address not in (0x31000010,base+syms['ExAllocatePoolWithTag']['rva']):return
                count=20 if address==0x31000010 else 12;sp=cpu.reg_read(UC_X86_REG_ESP);ret=struct.unpack('<I',cpu.mem_read(sp,4))[0]
                calls.append('CI' if count==20 else 'allocate');cpu.reg_write(UC_X86_REG_EAX,0xc0000428 if count==20 else allocated)
                cpu.reg_write(UC_X86_REG_ESP,sp+4+count);cpu.reg_write(UC_X86_REG_EIP,ret)
            hook_id=u.hook_add(UC_HOOK_CODE,boundary)
            u.emu_start(base+syms['SeValidateImageHeader']['rva'],0x31000020,count=200);u.hook_del(hook_id)
            expected_status=0xc0000428 if enabled else 0 if allocated else 0xc0000017
            assert u.reg_read(UC_X86_REG_EAX)==expected_status and u.reg_read(UC_X86_REG_ESP)==stack+20
            assert calls==(['CI'] if enabled else ['allocate'])
            if not enabled:assert struct.unpack('<I',u.mem_read(0x30000200,4))[0]==allocated
            validation.append({'base':hex(base),'options':text,'allocation_succeeds':bool(allocated),'status':hex(expected_status),'native_context_path_preserved':True})
    record('ci-policy-tests.json',{'status':'pass','kernel_sha256':sha(raw),'initialization_cases':cases,'header_validation_cases':validation,
        'native_Vista_token_parser_executed':True,'CI_callback_and_allocator_modeled':True,'host_trust_modified':False})
    print(json.dumps({'status':'pass','initializations':len(cases),'validation_cases':len(validation)}))

if __name__=='__main__':main()
