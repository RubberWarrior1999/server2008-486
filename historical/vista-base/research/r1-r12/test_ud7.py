"""Native Vista #UD/EH3/IRETD regression for global CPU and driver admission."""
import os,struct,itertools
from common import *
import pefile
from unicorn import UC_HOOK_CODE,UcError
from unicorn.x86_const import *

META=json.loads((REPORTS/'etapa7-candidatos.json').read_text())['components']
KERNEL=META['kernel'];RECORD=KERNEL['ud_bridge7'];RAW=Path(KERNEL['path']).read_bytes()
CODE=pefile.PE(data=RAW).get_data(RECORD['code_rva'],json.loads((REPORTS/'etapa7-puente-ud.json').read_text())['code_bytes'])
assert sha256(CODE)==RECORD['bridge_sha256']
os.environ['VISTA486_KERNEL_CANDIDATE']=KERNEL['path']
import vista_cx8_bridge as bridge
bridge.CODE_RVA=RECORD['code_rva'];bridge.build=lambda:(CODE,RECORD)
import test_vista_bridge as t
import test_vista_kernel_cx8 as k

TICKS=0x100001234
CYCLES=TICKS*100000000//1193182
EXTRA_CODE={}
previous_machine=t.machine;previous_model=t.MemoryModel

def api_return(u,pop,value):
    sp=u.reg_read(UC_X86_REG_ESP);dest=struct.unpack('<I',u.mem_read(sp,4))[0]
    u.reg_write(UC_X86_REG_EAX,value);u.reg_write(UC_X86_REG_ESP,sp+4+pop);u.reg_write(UC_X86_REG_EIP,dest)

def machine(base,*args,**kwargs):
    u=previous_machine(base,*args,**kwargs);stub=0x26000000;u.mem_map(stub,4096)
    u.mem_write(stub,b'\xb8'+struct.pack('<I',TICKS&0xffffffff)+b'\xba'+struct.pack('<I',TICKS>>32)+bytes.fromhex('c20400'))
    u.mem_write(base+0x1128,struct.pack('<I',stub))
    for ip,raw in EXTRA_CODE.items():
        u.mem_map(ip&~4095,8192);u.mem_write(ip,raw)
    def boundary(m,addr,size,_):
        if addr!=base+RECORD['symbols']['MmIsAddressValid']:return
        ptr=struct.unpack('<I',m.mem_read(m.reg_read(UC_X86_REG_ESP)+4,4))[0]
        try:m.mem_read(ptr,1);valid=1
        except UcError:valid=0
        api_return(m,4,valid)
    u.hook_add(UC_HOOK_CODE,boundary);return u

class Model(previous_model):
    def trace(self,u,address,size,user):
        if self.names.get(address)=='ProbeForRead' and self.arg(1) in [2,3]:
            self.calls.append('ProbeForRead');assert self.arg(2)==1 and u.reg_read(UC_X86_REG_EFLAGS)&0x200
            if self.scenario=='instruction_probe_exception':self.exception()
            else:self.ret(3)
            return
        return super().trace(u,address,size,user)

t.machine=machine;t.MemoryModel=Model
ntdll=pefile.PE(data=Path(META['ntdll']['path']).read_bytes()).get_memory_mapped_image()
t.user_image=lambda:ntdll

def cpu_case(base,kernel,opcode,leaf,flags):
    ip=0x88000100 if kernel else t.USER+0x100
    EXTRA_CODE.clear()
    if kernel:EXTRA_CODE[ip]=opcode
    u=machine(base);u.mem_write(ip,opcode);before=[leaf,0x55667788,0xaabbccdd,0x12345678,0x87654321,0x10203040,0x11223344]
    user_sp=t.USTACK+0xf000;kernel_sp=t.STACK+0xf000
    frame=struct.pack('<III',ip,8,flags) if kernel else struct.pack('<IIIII',ip,0x1b,flags,user_sp,0x23)
    sp=kernel_sp-len(frame);u.mem_write(sp,frame)
    for reg,value in zip(t.REGS,before):u.reg_write(reg,value)
    for reg,value in [(UC_X86_REG_DS,0x23),(UC_X86_REG_ES,0x23),(UC_X86_REG_FS,48 if kernel else 0x3b),(UC_X86_REG_GS,0)]:u.reg_write(reg,value)
    u.reg_write(UC_X86_REG_ESP,sp);u.reg_write(UC_X86_REG_EFLAGS,flags&~0x300)
    mm=Model(u,base);u.hook_add(UC_HOOK_CODE,mm.trace)
    u.emu_start(base+RECORD['native_entry_rva'],ip+2,count=30000)
    expected=before.copy()
    if opcode==bytes.fromhex('0fa2'):
        expected[:4]=[1,0,0,0] if leaf==0 else [0x400,0,0,1] if leaf==1 else [0,0,0,0]
    else:expected[0]=CYCLES&0xffffffff;expected[3]=CYCLES>>32
    assert [u.reg_read(r) for r in t.REGS]==expected
    assert u.reg_read(UC_X86_REG_EIP)==ip+2 and u.reg_read(UC_X86_REG_CS)==(8 if kernel else 0x1b)
    assert u.reg_read(UC_X86_REG_ESP)==(kernel_sp if kernel else user_sp)
    assert u.reg_read(UC_X86_REG_EFLAGS)==flags
    assert u.mem_read(t.KPCR,4)==bytes.fromhex('ffffffff') and not any(mm.resources.values())
    return {'base':hex(base),'kernel_mode':kernel,'opcode':opcode.hex(),'input_leaf':leaf,'flags':hex(flags),
        'native_trap_and_iretd':True,'hardware_fault_transition_modeled':True}

def driver_cases():
    candidates=[]
    for line in (PLAN/'evidencias/etapa7-isa-medios.jsonl').open(encoding='utf-8'):
        row=json.loads(line)
        if not row['path'].lower().startswith('windows\\system32\\drivers\\'):continue
        for site in row['sites']:
            if site['category']=='cmpxchg8b' and site['bytes'] in RECORD['admitted_cx8_encodings']:
                candidates.append((row,site))
    results=[];old_rejections=[]
    old=json.loads((REPORTS/'etapa3-puente-cx8.json').read_text())
    for number,(row,site) in enumerate(candidates):
        raw=bytes.fromhex(site['bytes']);operand='ebp' if raw[-2:]==bytes.fromhex('4d00') else 'esi' if raw[-1]==0x0e else 'edi'
        ip=0x88000000+int(site['rva'],16);EXTRA_CODE.clear();EXTRA_CODE[ip]=raw
        for base,match in itertools.product([0x400000,0x804d7000],[False,True]):
            rva=ip-base;key=hex(rva);RECORD['kernel_sites'][key]={'bytes':raw.hex(),'operand':operand,'length':len(raw)}
            try:case=k.native(base,rva,match,irql=2,flags=2)
            finally:del RECORD['kernel_sites'][key]
            results.append({'driver':row['path'],'driver_sha256':row['sha256'],'source_rva':site['rva'],**case})
            if number<3 and match:
                u=k.setup(base);frame=bytearray(0x8c)
                fields={'SegCs':8,'EFlags':0x202,'Eip':ip,'Eax':0x33334444,'Edx':0x11112222,
                    'Ebx':0xccccdddd,'Ecx':0xaaaabbbb,'Esi':k.KDATA,'Edi':k.KDATA,'Ebp':k.KDATA,'SegDs':0x23}
                for name,value in fields.items():struct.pack_into('<I',frame,RECORD['trap_offsets'][name],value)
                u.mem_write(t.FRAME,bytes(frame));u.mem_write(t.STACK+0xe000,struct.pack('<II',t.STOP,t.FRAME));u.reg_write(UC_X86_REG_ESP,t.STACK+0xe000)
                u.emu_start(base+old['labels']['worker'],t.STOP,count=15000)
                assert u.reg_read(UC_X86_REG_EAX)==0 and bytes(u.mem_read(t.FRAME,len(frame)))==bytes(frame)
                old_rejections.append({'driver':row['path'],'base':hex(base),'old_whitelist_rejected':True})
    EXTRA_CODE.clear();return results,old_rejections,len(candidates)

def main():
    # Legacy semantic/negative cases are rerun without modifying their reports.
    scenarios=['normal','cow','changed_before_mapping','allocation_failure','instruction_probe_exception','lock_exception',
        'readonly_exception','mapping_failure','mapping_exception','io_space','missing_locked_flag','high_irql','smp',
        'zero_cpus','if_clear','v86','kernel_cs','bad_ss','bad_ds','misaligned','unknown_opcode']
    direct=[t.direct_case(*v) for v in itertools.product([0x400000,0x804d7000],['esi','edi','ebp'],scenarios,[False,True])]
    t.SITE_CACHE=t.cx8_sites.sites()
    user=[t.native_case(*v) for v in itertools.product([0x400000,0x804d7000],t.SITE_CACHE,[False,True])]
    original_sites=[int(s,16) for s in RECORD['kernel_sites']]
    kernel=[k.native(*v) for v in itertools.product([0x400000,0x804d7000],original_sites,[False,True])]
    negative=[k.rejected(*v) for v in itertools.product([0x400000,0x804d7000],
        ['unknown_site','large_page','uncached','high_irql_pageable','if_clear_pageable'])]
    cpu=[cpu_case(*v) for v in itertools.product([0x400000,0x804d7000],[False,True],
        [bytes.fromhex('0fa2'),bytes.fromhex('0f31')],[0,1,2,0x80000001],[0x202,0x646])]
    EXTRA_CODE.clear();drivers,before,count=driver_cases()
    write_json('etapa7-pruebas-ud-global.json',{'generated_utc':utc_now(),'status':'pass',
        'legacy_direct_worker_cases':len(direct),'native_ntdll_cx8_cases':len(user),'native_original_kernel_cx8_cases':len(kernel),
        'negative_kernel_admission_cases':len(negative),'native_cpu_ud_cases':len(cpu),'source_driver_sites_checked':count,
        'native_driver_cx8_cases':len(drivers),'old_driver_whitelist_rejections_reproduced':len(before),
        'cpu_results':cpu,'driver_results':drivers,'old_rejections':before,
        'kernel_sha256':KERNEL['candidate_sha256'],'mm_is_address_valid_modeled':True,'hal_qpc_boundary_modeled':True,
        'real_mm_or_hardware_paging_validated':False,'full_os_boot_validated':False})
    print(json.dumps({'status':'pass','legacy_worker':len(direct),'ntdll':len(user),'kernel':len(kernel),
        'cpu_ud':len(cpu),'source_driver_sites':count,'driver_cases':len(drivers),'old_driver_rejections':len(before)}),flush=True)

if __name__=='__main__':main()
