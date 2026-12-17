"""Execute Vista's real status-filter functions and audit preserved native instructions."""
from build_native_profile import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn.x86_const import *

audit=json.loads((REPORTS/'native-profile-audit.json').read_text());cases=[]
for name,site in [('winload',0x21d42),('bootmgr-app',0x208b5)]:
    path=Path(audit['loader_filters'][name]['path']);original=path.read_bytes();candidate=filtered(original,site)
    p=pefile.PE(data=original);q=pefile.PE(data=candidate)
    prior=p.get_data(site-40,40);start=site-40+prior.rfind(bytes.fromhex('8bff558bec'))
    assert start>=site-40 and p.get_data(start,5)==bytes.fromhex('8bff558bec')
    assert bytes.fromhex('280400c0') in p.get_data(start,site-start)
    for section in p.sections:
        new=q.get_section_by_rva(section.VirtualAddress);before=bytearray(section.get_data());after=new.get_data()
        if section.contains_rva(site):
            offset=site-section.VirtualAddress;before[offset:offset+4]=bytes.fromhex('33c9eb21')
        # Normalization can update debug file offsets, never executable instructions.
        if section.Characteristics&0x20000000:assert bytes(before)==after
    for raw,patched in [(original,False),(candidate,True)]:
        pe=pefile.PE(data=raw);base=pe.OPTIONAL_HEADER.ImageBase;mapped=pe.get_memory_mapped_image()
        for status in [0,0xc0000428,0xc000007b,0xc0000001,0xc000009a,0x80000003]:
            u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(len(mapped)+4095)&~4095);u.mem_write(base,mapped)
            u.mem_map(0x10000000,0x10000);u.mem_map(0x20000000,4096)
            stack=0x10008000;u.reg_write(UC_X86_REG_ESP,stack)
            u.mem_write(stack,struct.pack('<III',0x20000000,0,0));u.reg_write(UC_X86_REG_EBP,0x12345678)
            u.reg_write(UC_X86_REG_ECX,status) # Vista's real internal ABI passes NTSTATUS in ECX.
            u.emu_start(base+start,0x20000000,count=100)
            expected=0 if patched and status==0xc0000428 else status
            assert u.reg_read(UC_X86_REG_EAX)==expected,(name,hex(status),patched,hex(u.reg_read(UC_X86_REG_EAX)))
            assert u.reg_read(UC_X86_REG_ESP)==stack+12 and u.reg_read(UC_X86_REG_EBP)==0x12345678
            cases.append({'image':name,'patched':patched,'status':hex(status),'result':hex(expected)})
report('native-loader-filter-tests.json',{'status':'pass','cases':cases,'only_INVALID_IMAGE_HASH_filtered':True,
    'all_other_executable_section_bytes_preserved':True,'native_CPUID_TSC_CX8_CR4_bytes_unchanged':True})
print(json.dumps({'status':'pass','cases':len(cases)}))
