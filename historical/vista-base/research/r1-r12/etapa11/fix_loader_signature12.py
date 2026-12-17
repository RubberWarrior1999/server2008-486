"""Lab-only Vista loader: filter INVALID_IMAGE_HASH, preserve all other statuses."""
import sys,json,struct,itertools
from functools import lru_cache
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN,sha256,utc_now
from normalize_pe import native_file_checksum,bootmgr_checksum
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *

RUN=PLAN/'ejecuciones/20261128-I486-advanced-first'
ENTRY=0x21d35;SITE=0x21d42;EXPECTED=bytes.fromhex('f6450c20');PATCH=bytes.fromhex('33c9eb21')

@lru_cache(maxsize=4)
def mapped_image(raw,base):
    pe=pefile.PE(data=raw)
    return (pe.OPTIONAL_HEADER.SizeOfImage+4095)&~4095,pe.get_memory_mapped_image(ImageBase=base)

def machine(raw,base):
    size,mapped=mapped_image(raw,base)
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(base,size);u.mem_write(base,mapped)
    stack=0x30000000;data=0x31000000;stop=0x32000000
    for addr in [stack,data,stop]:u.mem_map(addr,0x10000)
    u.mem_write(data,'\\Windows\\System32\\nt486krn.exe\0'.encode('utf-16le'))
    for reg in [UC_X86_REG_EBX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]:u.reg_write(reg,0x12345678+reg)
    return u,stack,data,stop

def filter_case(raw,base,status,flags,debug):
    u,stack,data,stop=machine(raw,base);calls=[]
    def hook(m,address,size,unused):
        rva=address-base
        if rva not in [0x7ce5,0x24a9a,0x2caa6]:return
        calls.append(hex(rva));sp=m.reg_read(UC_X86_REG_ESP);ret=struct.unpack('<I',m.mem_read(sp,4))[0]
        m.reg_write(UC_X86_REG_EAX,int(debug) if rva==0x7ce5 else 0)
        m.reg_write(UC_X86_REG_ESP,sp+4);m.reg_write(UC_X86_REG_EIP,ret)
    u.hook_add(UC_HOOK_CODE,hook)
    u.mem_write(stack+0x800,struct.pack('<3I',stop,data,flags));u.reg_write(UC_X86_REG_ESP,stack+0x800)
    u.reg_write(UC_X86_REG_ECX,status);u.emu_start(base+ENTRY,stop,count=3000)
    assert u.reg_read(UC_X86_REG_EIP)==stop and u.reg_read(UC_X86_REG_ESP)==stack+0x80c
    for reg in [UC_X86_REG_EBX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]:assert u.reg_read(reg)==0x12345678+reg
    return {'status':u.reg_read(UC_X86_REG_EAX),'ecx':u.reg_read(UC_X86_REG_ECX),'calls':calls}

def caller_case(raw,base,status,flags):
    u,stack,data,stop=machine(raw,base);frame=stack+0x2000
    u.reg_write(UC_X86_REG_EBP,frame);u.reg_write(UC_X86_REG_ESP,frame-0x600)
    u.reg_write(UC_X86_REG_EAX,status)
    u.mem_write(frame+0x10,struct.pack('<I',data));u.mem_write(frame+0x20,struct.pack('<2I',flags,0))
    def hook(m,address,size,unused):
        if address==base+0x7ce5:
            sp=m.reg_read(UC_X86_REG_ESP);ret=struct.unpack('<I',m.mem_read(sp,4))[0]
            m.reg_write(UC_X86_REG_EAX,0);m.reg_write(UC_X86_REG_ESP,sp+4);m.reg_write(UC_X86_REG_EIP,ret)
        if address in [base+0x2109f,base+0x210f4]:m.emu_stop()
    u.hook_add(UC_HOOK_CODE,hook);u.emu_start(base+0x21070,stop,count=3000)
    at=u.reg_read(UC_X86_REG_EIP);assert at in [base+0x2109f,base+0x210f4]
    return {'continued':at==base+0x2109f,'saved_status':struct.unpack('<I',u.mem_read(frame+8,4))[0]}

def main():
    source=RUN/'winload.pit-r10.exe';raw=source.read_bytes()
    assert sha256(raw)=='20a55137d10345b470c19054174414ac6a9499be719b76e487fefac17e6c77e0'
    pe=pefile.PE(data=raw);offset=pe.get_offset_from_rva(SITE)
    assert pe.get_data(SITE,4)==EXPECTED and pe.get_data(ENTRY+5,8)==bytes.fromhex('81f9280400c07525')
    result=bytearray(raw);result[offset:offset+4]=PATCH
    field=pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    struct.pack_into('<I',result,field,0);struct.pack_into('<I',result,field,native_file_checksum(bytes(result))[1])
    fixed=bytes(result);new=pefile.PE(data=fixed)
    assert native_file_checksum(fixed)[0]==native_file_checksum(fixed)[1]==new.generate_checksum()==bootmgr_checksum(fixed)
    changes=[i for i,(a,b) in enumerate(zip(raw,fixed)) if a!=b]
    assert all(offset<=i<offset+4 or field<=i<field+4 for i in changes)
    statuses=[0,1,0x80000005,0xc0000428,0xc0000221,0xc0000098,0xc000000d,0xc0000017,0xc000000f,0xc000007b,0xc0000005,0xc0000034]
    flags=[0,0x10,0x20,0x30,0x40,0x60,0x80,0x210,0x270,0xffffffff]
    cases=[];callers=[]
    for base,status,flag,debug in itertools.product([0x400000,0x88000000],statuses,flags,[False,True]):
        old=filter_case(raw,base,status,flag,debug);after=filter_case(fixed,base,status,flag,debug)
        if status==0xc0000428:assert after['status']==after['ecx']==0
        else:assert after==old
        cases.append({'base':hex(base),'input_status':hex(status),'flags':hex(flag),'debugger':debug,
            'before_status':hex(old['status']),'after_status':hex(after['status']),'abi_preserved':True})
    for base,status,flag in itertools.product([0x400000,0x88000000],statuses,flags):
        old=caller_case(raw,base,status,flag);after=caller_case(fixed,base,status,flag)
        if status==0xc0000428:assert after=={'continued':True,'saved_status':0}
        else:assert after==old
        callers.append({'base':hex(base),'input_status':hex(status),'flags':hex(flag),'before':old,'after':after})
    destination=RUN/'winload.signature-r12.exe';destination.write_bytes(fixed)
    row={'component':'winload','source':str(source),'source_sha256':sha256(raw),'destination':str(destination),
        'sha256':sha256(fixed),'bytes':len(fixed),'rva':hex(SITE),'file_offset':hex(offset),
        'before':EXPECTED.hex(),'after':PATCH.hex(),'changed_file_offsets':changes,
        'checksums':'ImageHlp, pefile and actual Vista BOOTMGR agree'}
    report={'generated_utc':utc_now(),'status':'loader_r12_signature_filter_tested','replacements':[row],
        'filter_cases':cases,'native_caller_cases':callers,'total_pe_executions':2*(len(cases)+len(callers)),
        'scope':'Experimental guest loader filters STATUS_INVALID_IMAGE_HASH (0xc0000428) for all image names; not a Microsoft signature or a per-file trust exception. All other status handling and image-format/checksum paths are unchanged. No host trust/BCD changes.',
        'testsigning_enabled':False,'host_modified':False,'runtime_validated':False,'clean_install_validated':False}
    (RUN/'loader-signature-r12-components.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps({'status':report['status'],'replacement':row,'total_pe_executions':report['total_pe_executions']}),flush=True)

if __name__=='__main__':main()
