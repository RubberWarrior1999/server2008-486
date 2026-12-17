"""Execute Vista bfsvc's real packed-image validator, without file writes."""
import ctypes as C
import json,struct,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN,sha256,utc_now
from bootmgr_envelope11 import finalize,envelope
from build_bootmgr5 import unpack
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *

RUN=PLAN/'ejecuciones/20261128-I486-advanced-first'
SOURCE=RUN/'r10-boot-service-diagnosis/bfsvc.exe'

def validate(raw,step=16):
    service=SOURCE.read_bytes()
    assert sha256(service)=='c92e15bc02aeaaf9a708410f5c7fb58b7edc007240ce8ca402a6946434dd87c7'
    pe=pefile.PE(data=service);base=0x1000000;buffer=0x2000000;stack=0x3000000;stop=0x4000000;hook=0x5000000
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(base,(pe.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,pe.get_memory_mapped_image(ImageBase=base))
    u.mem_map(buffer,(len(raw)+4095)&~4095);u.mem_write(buffer,raw)
    u.mem_map(stack,4096);u.mem_map(stop,4096);u.mem_map(hook,4096)
    iat=next(x.address for d in pe.DIRECTORY_ENTRY_IMPORT for x in d.imports if x.name==b'CheckSumMappedFile')
    u.mem_write(base+iat-pe.OPTIONAL_HEADER.ImageBase,struct.pack('<I',hook))
    api=C.WinDLL('imagehlp',use_last_error=True)
    api.CheckSumMappedFile.argtypes=[C.c_void_p,C.c_uint32,C.POINTER(C.c_uint32),C.POINTER(C.c_uint32)];api.CheckSumMappedFile.restype=C.c_void_p
    calls=[]
    def checksum(machine,address,size,unused):
        if address!=hook:return
        sp=machine.reg_read(UC_X86_REG_ESP)
        ret,p,n,stored_at,computed_at=struct.unpack('<5I',machine.mem_read(sp,20))
        data=bytes(machine.mem_read(p,n));local=C.create_string_buffer(data);stored,computed=C.c_uint32(),C.c_uint32()
        header=api.CheckSumMappedFile(local,n,C.byref(stored),C.byref(computed))
        machine.mem_write(stored_at,struct.pack('<I',stored.value));machine.mem_write(computed_at,struct.pack('<I',computed.value))
        value=p+(header-C.addressof(local)) if header else 0
        machine.reg_write(UC_X86_REG_EAX,value);machine.reg_write(UC_X86_REG_ESP,sp+20);machine.reg_write(UC_X86_REG_EIP,ret)
        calls.append({'image_offset':p-buffer,'length':n,'stored':stored.value,'computed':computed.value,'header_valid':bool(header)})
    u.hook_add(UC_HOOK_CODE,checksum,begin=hook,end=hook)
    u.mem_write(stack+0x800,struct.pack('<4I',stop,buffer,len(raw),step));u.reg_write(UC_X86_REG_ESP,stack+0x800)
    u.emu_start(base+0xa261,stop,count=2000000)
    assert u.reg_read(UC_X86_REG_EIP)==stop and u.reg_read(UC_X86_REG_ESP)==stack+0x810
    return {'accepted':bool(u.reg_read(UC_X86_REG_EAX)),'checksum_calls':calls,'scan_step':step,'validator_rva':'0xa261','checksum_helper_rva':'0xa223'}

def main():
    original=(PLAN/'fuentes-medios-etapa7/2ade4419f61ebcfe-bootmgr').read_bytes()
    source=RUN/'BOOTMGR.pit-r10';raw=source.read_bytes();fixed,change=finalize(raw)
    cases=[]
    for name,data,expected in [('retained_original',original,True),('r10_stale_envelope',raw,False),('r11_fixed_envelope',fixed,True)]:
        for step in [1,16]:
            result=validate(data,step);assert result['accepted']==expected
            cases.append({'name':name,**result})
    for n in [0,1,2,3]:
        bad=bytearray(fixed);bad[change['after']['checksum_offset']+n]^=1
        result=validate(bytes(bad));assert not result['accepted']
        cases.append({'name':'negative_checksum_byte_'+str(n),**result})
    assert unpack(fixed)[0]==(RUN/'bootmgr-app.pit-r10.exe').read_bytes()
    destination=RUN/'BOOTMGR.envelope-r11';destination.write_bytes(fixed)
    report={'generated_utc':utc_now(),'status':'bfsvc_envelope_checksum_tests_pass','validator_source':str(SOURCE),
        'validator_sha256':sha256(SOURCE.read_bytes()),'source':str(source),'source_sha256':sha256(raw),
        'destination':str(destination),'sha256':sha256(fixed),'bytes':len(fixed),'change':change,'cases':cases,
        'inner_app_sha256':sha256(unpack(fixed)[0]),'r10_inner_app_unchanged':True,
        'note':'Executes original Vista bfsvc validator; calls host CheckSumMappedFile through a modeled IAT thunk. No file servicing or guest code execution.',
        'runtime_setup_servicing_validated':False,'clean_install_validated':False}
    (RUN/'bootmgr-envelope-r11-tests.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps(report),flush=True)

if __name__=='__main__':main()
