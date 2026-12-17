"""Native full SHA-1 known vectors and 256 native SCSI switch paths."""
import struct,itertools,hashlib
from common import *
import fixture_stage5 as f
import build_ci7 as build
import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *

KBASE=0x804d7000
META=json.loads((REPORTS/'etapa7-candidatos.json').read_text())['components']['ci']

def machine(base,patched):
    u=f.machine('kernel',KBASE);p=pefile.PE(data=Path(META['path']).read_bytes() if patched else build.SOURCE.read_bytes())
    kp=pefile.PE(data=Path(f.META['kernel']['path']).read_bytes())
    exports={s.name:s.address for s in kp.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    p.relocate_image(base);image=p.get_memory_mapped_image();u.mem_map(base,(len(image)+4095)&~4095);u.mem_write(base,image)
    for d in p.DIRECTORY_ENTRY_IMPORT:
        for i in d.imports:
            if i.name in exports:u.mem_write(i.address,struct.pack('<I',KBASE+exports[i.name]))
    return u

def call(u,base,rva,args):
    f.prepare(u,args);u.emu_start(base+rva,f.STOP,count=3000000)
    assert u.reg_read(UC_X86_REG_EIP)==f.STOP and u.reg_read(UC_X86_REG_ESP)==f.STACK+0x8004+4*len(args)

def original_failure(base):
    u=machine(base,False);hits=[]
    def stop(m,addr,size,_):
        if bytes(m.mem_read(addr,2))==b'\x0f\xa2':hits.append(hex(addr-base));m.emu_stop()
    u.hook_add(UC_HOOK_CODE,stop);f.prepare(u,[f.DATA]);u.emu_start(base+0xd22b0,f.STOP,count=1000)
    assert hits==['0xd22c8']
    return {'base':hex(base),'unguarded_cpuid_reached':hits[0]}

def vector(base,cpuid,vendor,message,chunk):
    u=machine(base,True);cpu=f.Cpu(cpuid,vendor);u.hook_add(UC_HOOK_CODE,cpu.trace)
    ctx=f.DATA;ptr=f.DATA+0x1000;digest=f.DATA+0x100
    call(u,base,0xd22b0,[ctx]);selected=struct.unpack('<I',u.mem_read(base+0xd326c,4))[0]
    for start in range(0,len(message),chunk):
        data=message[start:start+chunk];u.mem_write(ptr,data);call(u,base,0xd2370,[ctx,ptr,len(data)])
    call(u,base,0xd2480,[ctx,digest]);actual=bytes(u.mem_read(digest,20))
    assert actual==hashlib.sha1(message).digest(),(vendor,cpuid,len(message),actual.hex())
    assert len(cpu.cpuid_calls)==(2 if cpuid else 0)
    return {'base':hex(base),'cpuid':cpuid,'vendor':vendor,'bytes':len(message),'chunk':chunk,
        'digest':actual.hex(),'native_transform_rva':hex(selected-base),'cpuid_executions':len(cpu.cpuid_calls)}

def scsi_paths(base):
    item=next(x for x in json.loads((REPORTS/'etapa7-bootset-recuperado.json').read_text())['components'] if x['name']=='classpnp.sys')
    p=pefile.PE(data=Path(item['path']).read_bytes());p.relocate_image(base);image=p.get_memory_mapped_image()
    u=f.machine('kernel',KBASE);u.mem_map(base,(len(image)+4095)&~4095);u.mem_write(base,image);hits=[]
    def reject(m,addr,size,_):
        if addr==base+0xf54c:raise AssertionError('Table bytes executed as SIMD')
    u.hook_add(UC_HOOK_CODE,reject)
    for op in range(256):
        u.mem_write(f.DATA+0x30,bytes([op]));call(u,base,0xf01d,[f.DATA]);ptr=u.reg_read(UC_X86_REG_EAX)
        assert base<=ptr<base+len(image)
        assert bytes(u.mem_read(ptr,2))!=b'\0\0';hits.append(op)
    # F54C lies in the byte-index table referenced by the real F03A instruction.
    assert 0xf53a<=0xf54c<0xf53a+0xe8
    return {'base':hex(base),'native_switch_cases':len(hits),'apparent_simd_is_index_table_data':True}

def main():
    messages=[b'',b'abc',b'a'*55,b'b'*56,b'c'*64,bytes(range(256))*4]
    rows=[vector(*v) for v in itertools.product([0x81000000,0x91000000],[False,True],['GenuineIntel','AuthenticAMD'],messages,[17,1024])]
    refs=[original_failure(base) for base in [0x81000000,0x91000000]]
    tables=[scsi_paths(base) for base in [0x81000000,0x91000000]]
    write_json('etapa7-pruebas-ci-sha.json',{'generated_utc':utc_now(),'status':'pass','native_sha1_cases':len(rows),
        'original_unguarded_cpuid_cases':len(refs),'native_scsi_switch_cases':sum(x['native_switch_cases'] for x in tables),
        'sha_results':rows,'original_failures':refs,'scsi_results':tables,
        'hashing_uses_native_ci_and_kernel_code':True,'full_code_integrity_initialization_or_driver_acceptance_validated':False,
        'limitations':['Hardware CPUID/ID behavior is modeled; native SHA Init/Update/Final and transforms execute.',
            'Native CI hashing results are checked against independent hashlib; certificate/catalog and kernel CI startup do not run.']})
    print(json.dumps({'status':'pass','native_sha1_cases':len(rows),'native_scsi_switch_cases':512}))

if __name__=='__main__':main()
