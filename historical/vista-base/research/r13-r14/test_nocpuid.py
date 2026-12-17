"""Vista detector and emitted #UD CPU worker tests, explicit hardware/MM models."""
from stage2lib import *
import os,struct,itertools,bridge,global_ud
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *

def main():
    row=json.loads((ROOT/'components.json').read_text())['components']['ntoskrnl.exe'];meta=row['global_ud']
    code,_=global_ud.build(meta['code_rva'],row['clock_helper_rva'],user_alignment=4)
    bridge.CODE_RVA=meta['code_rva'];bridge.build=lambda:(code,meta)
    os.environ['VISTA486_KERNEL_CANDIDATE']=row['path']
    import test_bridge_fixture as t
    raw=Path(row['path']).read_bytes();old=Path(row['source']).read_bytes()
    assert sha(old)==row['source_sha256']
    assert pefile.PE(data=raw).get_data(0xe3120,0x100)==pefile.PE(data=old).get_data(0xe3120,0x100)
    cases=[]
    for base,ac in itertools.product((0x400000,0x804d7000),(False,True)):
        u=t.machine(base);idt=0x36010000;u.mem_map(idt,4096);u.mem_write(t.KPCR+0x38,struct.pack('<I',idt))
        u.mem_write(t.STACK+0xe000,struct.pack('<I',t.STOP));u.reg_write(UC_X86_REG_ESP,t.STACK+0xe000);u.reg_write(UC_X86_REG_EFLAGS,0x202)
        def hook(m,ip,size,unused):
            rva=ip-base
            if rva==0xe3134:m.reg_write(UC_X86_REG_EFLAGS,m.reg_read(UC_X86_REG_EFLAGS)&~(1<<21))
            if rva==0xe3146 and not ac:m.reg_write(UC_X86_REG_EFLAGS,m.reg_read(UC_X86_REG_EFLAGS)&~(1<<18))
            if rva in (0xe3154,0xe3166):m.emu_stop()
            assert rva not in (0xe319a,0xe31b3,0xe31d2,0xe31f5),'Unsupported CPUID reached'
        u.hook_add(UC_HOOK_CODE,hook);u.emu_start(base+0xe3120,t.STOP,count=500)
        assert u.mem_read(t.KPCR+0x138,2)==bytes([4 if ac else 3,0])
        cases.append({'base':hex(base),'AC_mutable':ac,'CPUID_executed':False,'subtype_probe_executed':False})
    class Model(t.MemoryModel):
        def trace(self,u,address,size,unused):
            if address==self.base+meta['symbols']['ProbeForRead']:
                assert self.arg(1)==2 and self.arg(2)==1;self.ret(3);return
            if address==self.base+meta['symbols']['MmIsAddressValid']:
                self.ret(1,1);return
            if address==self.base+row['clock_helper_rva']:
                self.ret(1,0x12345678);u.reg_write(UC_X86_REG_EDX,0x12);return
            super().trace(u,address,size,unused)
    cpu=[]
    for base,kernel,opcode,leaf in itertools.product((0x400000,0x804d7000),(False,True),('cpuid','rdtsc'),(0,1,2,0x80000000)):
        u=t.machine(base);ip=t.USER if not kernel else 0x88000100
        if kernel:u.mem_map(ip&~4095,4096)
        u.mem_write(ip,bytes.fromhex('0fa2' if opcode=='cpuid' else '0f31'))
        frame=bytearray(0x8c);fields={'Eax':leaf,'Edx':0x123456,'Ecx':0x66778899,'Ebx':0xaabbccdd,'Eip':ip,'SegCs':8 if kernel else 0x1b,'HardwareSegSs':0x23,'SegDs':0x23,'EFlags':0x246}
        for key,value in fields.items():struct.pack_into('<I',frame,meta['trap_offsets'][key],value)
        u.mem_write(t.FRAME,bytes(frame));u.mem_write(t.STACK+0xe000,struct.pack('<II',t.STOP,t.FRAME));u.reg_write(UC_X86_REG_ESP,t.STACK+0xe000)
        model=Model(u,base);u.hook_add(UC_HOOK_CODE,model.trace);u.emu_start(base+meta['labels']['worker'],t.STOP,count=10000)
        assert u.reg_read(UC_X86_REG_EAX)==1
        f=bytes(u.mem_read(t.FRAME,0x8c));get=lambda k:struct.unpack_from('<I',f,meta['trap_offsets'][k])[0]
        assert get('Eip')==ip+2 and get('EFlags')==0x246
        if opcode=='cpuid':
            assert [get(k) for k in ('Eax','Ebx','Ecx','Edx')]==([1,0,0,0] if leaf==0 else [0x400,0,0,1] if leaf==1 else [0,0,0,0])
        else:assert get('Eax')==0x12345678 and get('Edx')==0x12
        assert not any(model.resources.values()) and u.mem_read(t.KPCR,4)==b'\xff'*4
        cpu.append({'base':hex(base),'kernel':kernel,'opcode':opcode,'leaf':hex(leaf)})
    record('no-cpuid-tests.json',{'status':'pass','kernel_sha256':sha(raw),'detector_cases':cases,'worker_cases':cpu,'hardware_models_explicit':True,'boot_validated':False,'limitations':['Old CPU subtype probe stops before hardware execution.','Hardware #UD entry and complete boot require 86Box validation.','Cycle helper result modeled; actual retained PIT code tested in earlier Vista revisions.']})
    print(json.dumps({'status':'pass','detector_cases':len(cases),'CPU_worker_cases':len(cpu)}))

if __name__=='__main__':main()
