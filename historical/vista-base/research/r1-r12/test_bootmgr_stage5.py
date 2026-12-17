"""Recovered bootmgr: ISA windows, native no-PAE selection, PIT and 16-bit A20.

BIOS/device/library boundaries remain explicit fixtures. No full boot is run.
"""
import struct,itertools
from functools import lru_cache
from common import *
import fixture_stage5 as f
import build_bootmgr5 as build
import cycle_scale5 as scale
from test_clock_stage4 import Pit
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE,UC_HOOK_INSN,UcError
from unicorn.x86_const import *

META=f.META['bootmgr'];REGS=[UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]
ORIGINAL=build.APP.read_bytes();PE=pefile.PE(data=ORIGINAL,fast_load=True)


@lru_cache(maxsize=2)
def original_image(base):
    p=pefile.PE(data=ORIGINAL);p.relocate_image(base);return p.get_memory_mapped_image()


def window(base,item,patched,flags,cpuid=False,leaf=1):
    if base!=PE.OPTIONAL_HEADER.ImageBase:raise ValueError('Original bootmgr has no relocation directory; fixed base required')
    u=f.machine('bootmgr',base)
    if not patched:u.mem_write(base,original_image(base))
    for reg in REGS:u.reg_write(reg,f.DATA+0x8000)
    label=item['label'];site=int(item['site'],16);start=int(item.get('hook_site',item['site']),16);length=item['length']
    if label=='cpuid':u.reg_write(UC_X86_REG_EAX,leaf)
    if label=='no_cr4_write_guard':
        reg=[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_ESP,
            UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI][PE.get_data(site,3)[2]&7];u.reg_write(reg,0)
    ticks=0x100001234;cycles=ticks*scale.CYCLE_HZ//scale.PIT_HZ&0xffffffffffffffff
    stub=b'\xb8'+struct.pack('<I',ticks&0xffffffff)+b'\xba'+struct.pack('<I',ticks>>32)+b'\xc2\x04\x00'
    if patched:u.mem_write(base+int(META['labels']['qpc'],16),stub)
    f.prepare(u,[]);u.reg_write(UC_X86_REG_EFLAGS,flags)
    def trace(m,address,size,_):
        rva=address-base
        allowed=start<=rva<start+length or patched and int(META['code_rva'],16)<=rva<int(META['code_rva'],16)+0x10000
        if patched and 'near_cave' in item:allowed=allowed or int(item['near_cave'],16)<=rva<int(item['near_cave'],16)+5
        if not allowed:m.emu_stop();return
        if patched and not cpuid and m.reg_read(UC_X86_REG_EFLAGS)&0x200000:m.reg_write(UC_X86_REG_EFLAGS,m.reg_read(UC_X86_REG_EFLAGS)&~0x200000)
        raw=bytes(m.mem_read(address,min(size,15)))
        if raw[:2]==b'\x0f\x31':
            assert not patched;m.reg_write(UC_X86_REG_EAX,cycles&0xffffffff);m.reg_write(UC_X86_REG_EDX,cycles>>32);m.reg_write(UC_X86_REG_EIP,address+2)
        elif raw[:2]==b'\x0f\xa2':
            assert not patched or cpuid
            hardware=[4,0x756e6547,0x6c65746e,0x49656e69] if leaf==0 else [0x483,0xffffffff,0xffffffff,0xffffffff]
            policy=[1,*hardware[1:]] if leaf==0 else [0x483,0,0,1] if leaf==1 else [0,0,0,0]
            values=hardware if patched else policy if cpuid else [0,0,0,0]
            for reg,value in zip([UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX],values):m.reg_write(reg,value)
            m.reg_write(UC_X86_REG_EIP,address+2)
        elif not patched and raw[:2] in [b'\x0f\x20',b'\x0f\x22'] and raw[2]>>3&7==4:
            reg=[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_ESP,
                UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI][raw[2]&7]
            if raw[1]==0x20:m.reg_write(reg,0)
            m.reg_write(UC_X86_REG_EIP,address+3)
    u.hook_add(UC_HOOK_CODE,trace)
    try:u.emu_start(base+start,f.STOP,count=3000)
    except UcError as error:raise AssertionError((item,patched,cpuid,leaf,hex(u.reg_read(UC_X86_REG_EIP)))) from error
    sp=u.reg_read(UC_X86_REG_ESP)
    return [u.reg_read(r) for r in REGS]+[sp,u.reg_read(UC_X86_REG_EFLAGS),u.reg_read(UC_X86_REG_EIP),
        bytes(u.mem_read(f.DATA,0x10000)),bytes(u.mem_read(min(sp,f.STACK+0x8000),0x9000-min(sp-f.STACK,0x8000)))]


def entry_and_selector(base,kind):
    u=f.machine('bootmgr',base);captured=[]
    def stop(m,addr,size,_):
        if addr==base+0x1df5c:
            captured.append(struct.unpack('<7I',m.mem_read(m.reg_read(UC_X86_REG_EAX),28))[1]);m.emu_stop()
    u.hook_add(UC_HOOK_CODE,stop);f.prepare(u,[f.DATA]);u.emu_start(base+0x1000,f.STOP,count=300)
    assert captured==[0] # BmMain requests the non-paged identity library context.
    u=f.machine('bootmgr',base);calls=[]
    def api(m,addr,size,_):
        rva=addr-base
        if rva==0x29f3f:f.finish_api(m,0,4)
        elif rva==0x1e0ee:f.finish_api(m,0xc0000034,8)
        elif rva in [0x2a023,0x2a7c5]:calls.append(rva);f.finish_api(m,0,8)
    u.hook_add(UC_HOOK_CODE,api);f.prepare(u,[1,0,kind]);u.reg_write(UC_X86_REG_EAX,0)
    u.emu_start(base+0x2990f,f.STOP,count=2000)
    assert u.reg_read(UC_X86_REG_EIP)==f.STOP and u.reg_read(UC_X86_REG_EAX)==0
    enable,disable=struct.unpack('<II',u.mem_read(base+0x7f774,8))
    if kind==0:assert enable==disable and bytes(u.mem_read(enable,1))==b'\xc3' and not calls
    else:assert (enable-base,disable-base)==((0x2a9bb,0x2a9de) if kind==1 else (0x2a31f,0x2a351))
    return {'base':hex(base),'bm_main_library_translation':captured[0],'selector_input':kind,'enable_rva':hex(enable-base)}


def a20(packed,delay):
    raw=Path(META['packed_bootmgr']['path']).read_bytes() if packed else build.SOURCE.read_bytes()
    u=Uc(UC_ARCH_X86,UC_MODE_16);u.ctl_set_cpu_model(UC_CPU_X86_486);u.mem_map(0,0x100000)
    u.mem_write(0x20000,raw[:0x7b90]);u.reg_write(UC_X86_REG_CS,0x2000);u.reg_write(UC_X86_REG_SS,0x3000)
    u.reg_write(UC_X86_REG_DS,0x2000);u.reg_write(UC_X86_REG_SP,0x8000);u.mem_write(0x38000,struct.pack('<H',0xf00))
    outputs=[];polls=0
    def input(m,port,size,_):
        nonlocal polls
        assert (port,size)==(0x64,1);polls+=1
        return 2 if delay<0 or polls<=delay else 0
    def output(m,port,size,value,_):outputs.append((port,size,value))
    u.hook_add(UC_HOOK_INSN,input,None,1,0,UC_X86_INS_IN);u.hook_add(UC_HOOK_INSN,output,None,1,0,UC_X86_INS_OUT)
    u.emu_start(0x20ac2,0x20f00,count=1000000)
    assert u.reg_read(UC_X86_REG_SP)==0x8002
    assert outputs==([] if delay<0 else [(0x64,1,0xd1),(0x60,1,0xdf),(0x64,1,0xff)])
    return {'packed_candidate':packed,'busy_polls':delay,'native_16bit_routine_executed':True,'port_writes':outputs}


def clock_cases(base):
    u=f.machine('bootmgr',base);pit=Pit(17)
    u.hook_add(UC_HOOK_INSN,pit.input,None,1,0,UC_X86_INS_IN);u.hook_add(UC_HOOK_INSN,pit.output,None,1,0,UC_X86_INS_OUT)
    for index in range(40):
        f.prepare(u,[0]);u.emu_start(base+int(META['labels']['virtual_cycles'],16),f.STOP,count=1500)
        assert (u.reg_read(UC_X86_REG_EDX)<<32)|u.reg_read(UC_X86_REG_EAX)==index*17*scale.CYCLE_HZ//scale.PIT_HZ
    return 40


def main():
    windows=0
    for item in META['sites']:
        for base,flags,cpuid,leaf in itertools.product([0x400000],[0x202,0x646],
                [False,True] if item['label']=='cpuid' else [False],[0,1,0x80000001] if item['label']=='cpuid' else [1]):
            assert window(base,item,False,flags,cpuid,leaf)==window(base,item,True,flags,cpuid,leaf),(item,base,cpuid,leaf)
            windows+=1
    entries=[entry_and_selector(base,kind) for base,kind in itertools.product([0x400000],[0,1,2])]
    gates=[a20(packed,delay) for packed,delay in itertools.product([False,True],[0,3,100,-1])]
    clocks=clock_cases(0x400000)
    try:window(0x50000000,META['sites'][0],True,0x202)
    except ValueError:relocation_rejections=1
    else:raise AssertionError('Unsupported bootmgr relocation accepted')
    unpacked,_=build.unpack(Path(META['packed_bootmgr']['path']).read_bytes())
    assert sha256(unpacked)==META['candidate_sha256']
    write_json('etapa5-pruebas-bootmgr.json',{'generated_utc':utc_now(),'status':'pass','differential_isa_window_cases':windows,
        'native_entry_and_selector_cases':len(entries),'native_a20_cases':len(gates),'clock_cases':clocks,
        'entry_results':entries,'a20_results':gates,'compression_roundtrip':'pass','full_boot_validated':False,
        'unsupported_relocation_guard_cases':relocation_rejections,'bootmgr_required_base':'0x400000',
        'limitations':['CPU/port/BCD/library responses are fixtures.',
            '16-bit A20 routine runs, but not the full BIOS/bootstrap or its native decompressor.',
            'No self-integrity/signature-policy acceptance or disk/WIM loading was tested.']})
    print(json.dumps({'status':'pass','isa_windows':windows,'entry_selector_cases':len(entries),'a20_cases':len(gates),'clock_cases':clocks}))


if __name__=='__main__':main()
