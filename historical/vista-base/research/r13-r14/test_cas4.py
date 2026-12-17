"""Run the compiled Vista MDL/SEH CAS worker, with explicit memory API models."""
from stage2lib import *
import os,itertools
import bridge,global_ud
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *

def main():
    row=json.loads((ROOT/'components.json').read_text())['components']['ntoskrnl.exe'];raw=Path(row['path']).read_bytes();meta=row['global_ud']
    code,built=global_ud.build(meta['code_rva'],row['clock_helper_rva'],user_alignment=4)
    assert pefile.PE(data=raw).get_data(meta['code_rva'],len(code))==code
    bridge.CODE_RVA=meta['code_rva'];bridge.build=lambda:(code,meta)
    os.environ['VISTA486_KERNEL_CANDIDATE']=row['path']
    import test_bridge_fixture as t
    class Model(t.MemoryModel):
        def trace(self,u,address,size,unused):
            if address==self.base+t.RECORD['symbols']['ProbeForRead']:
                assert self.arg(1) in (2,3,4,5) and self.arg(2)==1
                self.calls.append('ProbeForRead');self.ret(3);return
            super().trace(u,address,size,unused)
    original_alias=t.ALIAS;cases=[]
    for base,operand,locked,offset,ac,match in itertools.product((0x400000,0x804d7000),('esi','edi','ebp'),(True,False),(0,4,0xffc,1),(False,True),(False,True)):
        pointer=t.DATA+offset;t.ALIAS=original_alias+(offset&4095);u=t.machine(base)
        if offset==0xffc:u.mem_map((t.DATA&~4095)+4096,4096);u.mem_map((t.ALIAS&~4095)+4096,4096)
        opcode=bytes.fromhex({'esi':'f00fc70e','edi':'f00fc70f','ebp':'f00fc74d00'}[operand]);opcode=opcode if locked else opcode[1:]
        u.mem_write(t.USER,opcode);flags=0x246|(0x40000 if ac else 0);frame=bytearray(0x8c)
        fields={'Eax':0x33334444^int(not match),'Edx':0x11112222,'Ecx':0xaaaabbbb,'Ebx':0xccccdddd,
            'Esi':t.DATA+0x100,'Edi':t.DATA+0x200,'Ebp':t.DATA+0x300,'Eip':t.USER,'SegCs':0x1b,'HardwareSegSs':0x23,'SegDs':0x23,'EFlags':flags}
        fields[{'esi':'Esi','edi':'Edi','ebp':'Ebp'}[operand]]=pointer
        for name,value in fields.items():struct.pack_into('<I',frame,meta['trap_offsets'][name],value)
        u.mem_write(t.FRAME,bytes(frame));u.mem_write(pointer,struct.pack('<Q',0x1111222233334444))
        u.mem_write(t.STACK+0xe000,struct.pack('<II',t.STOP,t.FRAME));u.reg_write(UC_X86_REG_ESP,t.STACK+0xe000);u.reg_write(UC_X86_REG_EFLAGS,2)
        model=Model(u,base,pointer=pointer);u.hook_add(UC_HOOK_CODE,model.trace)
        u.emu_start(base+meta['labels']['worker'],t.STOP,count=20000)
        expected=offset%4==0 and not (offset%8 and ac)
        assert bool(u.reg_read(UC_X86_REG_EAX))==expected,(operand,locked,offset,ac)
        assert not any(model.resources.values()) and bytes(u.mem_read(t.KPCR,4))==b'\xff'*4
        observed=bytes(u.mem_read(t.FRAME,0x8c))
        if not expected:assert observed==bytes(frame)
        else:
            assert struct.unpack_from('<I',observed,0x68)[0]==t.USER+len(opcode)
            assert struct.unpack_from('<I',observed,0x70)[0]==((flags&~0x40)|(0x40 if match else 0))
            assert struct.unpack_from('<I',observed,0x44)[0]==0x33334444
            assert struct.unpack_from('<I',observed,0x3c)[0]==0x11112222
            assert struct.unpack('<Q',u.mem_read(pointer,8))[0]==(0xaaaabbbbccccdddd if match else 0x1111222233334444)
        cases.append({'base':hex(base),'operand':operand,'locked':locked,'offset':hex(offset),'AC':ac,'match':match,'handled':expected})
    record('CAS4-tests.json',{'status':'pass','kernel_sha256':sha(raw),'cases':cases,'Vista_MDL_SEH_machine_code_executed':True,'memory_apis_modeled':True})
    print(json.dumps({'status':'pass','cases':len(cases)}))

if __name__=='__main__':main()
