"""Execute diagnostic hooks to verify filtering, saved context and native ABI."""
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from build_support import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *

HERE=Path(os.environ.get('S08_TRACE_DIR',Path(__file__).resolve().parent)).resolve()
REGS=[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]

def case(meta,hook,base,flags=0x246,code=0xc0000005,mode=1,name=b'lsass.exe'):
    pe=pefile.PE(meta['path']);pe.relocate_image(base);mapped=pe.get_memory_mapped_image()
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_PENTIUM)
    u.mem_map(base,(len(mapped)+4095)&~4095);u.mem_write(base,mapped)
    u.mem_map(0,4096);u.mem_map(0x90000000,0x20000);u.mem_map(0x91220000,0x20000)
    thread=0x91220000;process=0x91230000;frame=0x90010000;exception=0x90011000;stack=0x90008000
    offsets=meta['offsets'];u.mem_write(0x124,struct.pack('<I',thread))
    u.mem_write(thread+offsets['process'],struct.pack('<I',process))
    u.mem_write(thread+offsets['teb'],struct.pack('<I',0x7ffdf000))
    u.mem_write(thread+offsets['tid'],struct.pack('<I',123))
    u.mem_write(thread+offsets['trap_frame'],struct.pack('<I',frame))
    u.mem_write(process+offsets['image'],name+b'\0'*(16-len(name)))
    u.mem_write(process+offsets['pid'],struct.pack('<I',111))
    trap=bytes((i*7)&255 for i in range(140));u.mem_write(frame,trap)
    record=struct.pack('<7I',code,0,0,0x77771234,2,0,0x18);u.mem_write(exception,record)
    if hook['event']==1:args=[0x76543210,exception,0,frame,mode,1]
    else:args=[0x76543210,0,code]
    u.mem_write(stack,struct.pack('<'+'I'*len(args),*args))
    saved={reg:0x11223300+i for i,reg in enumerate(REGS)}
    for reg,value in saved.items():u.reg_write(reg,value)
    u.reg_write(UC_X86_REG_ESP,stack);u.reg_write(UC_X86_REG_EFLAGS,flags)
    state=base+meta['state_rva'];holds=[]
    def trace(machine,address,size,_):
        label=meta['labels'].get(hook['name']+'_hold')
        if label and address==base+label:
            value=struct.unpack('<I',machine.mem_read(state+8,4))[0]
            holds.append(value);machine.mem_write(state+8,bytes(4))
    u.hook_add(UC_HOOK_CODE,trace)
    u.emu_start(base+hook['rva'],base+hook['rva']+hook['length'],count=1000)
    admitted=code>=0xc0000000 and name.startswith(b'lsass') and (hook['event']!=1 or mode==1)
    count=struct.unpack('<I',u.mem_read(state+4,4))[0]
    assert count==int(admitted),(hook['name'],count,admitted)
    assert u.reg_read(UC_X86_REG_EFLAGS)==flags
    assert u.reg_read(UC_X86_REG_ESP)==stack-4
    for reg,value in saved.items():
        if reg==UC_X86_REG_EBP and hook['event']!=1:value=stack-4
        assert u.reg_read(reg)==value,(hook['name'],reg)
    if admitted:
        data=bytes(u.mem_read(state+32,256))
        assert struct.unpack_from('<I',data)[0]==1
        assert struct.unpack_from('<I',data,4)[0]==hook['event']
        assert data[32:32+len(name)]==name
        assert struct.unpack_from('<II',data,24)==(111,123)
        assert struct.unpack_from('<I',data,232)[0]==0x7ffdf000
        assert data[76:216]==trap
        if hook['event']==1:assert data[48:76]==record
    assert bool(holds)==bool(admitted and hook['event']!=1)
    return {'event':hook['event'],'base':hex(base),'flags':hex(flags),'code':hex(code),'mode':mode,'name':name.decode(),'logged':admitted,'hold_observed':holds}

def main():
    meta=json.loads((HERE/'trace-kernel.json').read_text());results=[]
    for hook in meta['hooks']:
        for base in (0x82000000,0x89000000):
            for flags in (0x202,0x246,0x646):results.append(case(meta,hook,base,flags))
            results.append(case(meta,hook,base,code=0xc000001d))
            results.append(case(meta,hook,base,code=0xc0000374))
            results.append(case(meta,hook,base,code=0))
            results.append(case(meta,hook,base,code=0x80000003))
            results.append(case(meta,hook,base,name=b'smss.exe'))
            if hook['event']==1:results.append(case(meta,hook,base,mode=0))
    result={'status':'pass','candidate_sha256':digest(meta['path']),'cases':len(results),'machine_code_executed':True,
            'original_registers_flags_and_prologue_preserved':True,'results':results}
    (HERE/'trace-kernel-tests.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'status':'pass','cases':len(results)}))

if __name__=='__main__':main()
