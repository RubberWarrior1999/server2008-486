"""Keep copied KINTERRUPT code position independent; use the existing #UD path."""
from pathlib import Path
import json
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import PLAN, sha256, utc_now
import vista_symbols as original
import pefile
from normalize_pe import native_file_checksum

RUN = PLAN/'ejecuciones/20261128-I486-advanced-first'


def copied_case(test, base, irql, flags, copied_base, template, offset):
    from unicorn import UC_HOOK_CODE
    from unicorn.x86_const import (UC_X86_REG_ESP, UC_X86_REG_EFLAGS, UC_X86_REG_EIP,
        UC_X86_REG_CS, UC_X86_REG_FS, UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_GS)
    ip = copied_base+offset
    test.EXTRA_CODE.clear()
    test.EXTRA_CODE[copied_base] = template
    u = test.machine(base)
    before = [0x12345678,0x55667788,0xaabbccdd,0x12345678,0x87654321,0x10203040,0x11223344]
    stack = test.t.STACK+0xf000
    u.mem_write(stack-12,struct.pack('<III',ip,8,flags))
    for reg,value in zip(test.t.REGS,before):u.reg_write(reg,value)
    for reg,value in [(UC_X86_REG_DS,0x23),(UC_X86_REG_ES,0x23),(UC_X86_REG_FS,48),(UC_X86_REG_GS,0)]:
        u.reg_write(reg,value)
    u.reg_write(UC_X86_REG_ESP,stack-12)
    u.reg_write(UC_X86_REG_EFLAGS,flags&~0x300)
    model = test.Model(u,base)
    u.hook_add(UC_HOOK_CODE,model.trace)
    u.emu_start(base+test.RECORD['native_entry_rva'],ip+2,count=30000)
    expected = before.copy()
    expected[0],expected[3] = test.CYCLES&0xffffffff,test.CYCLES>>32
    assert [u.reg_read(r) for r in test.t.REGS] == expected
    assert u.reg_read(UC_X86_REG_EIP) == ip+2 and u.reg_read(UC_X86_REG_CS) == 8
    assert u.reg_read(UC_X86_REG_ESP) == stack and u.reg_read(UC_X86_REG_EFLAGS) == flags
    assert not model.calls and not any(model.resources.values())
    assert bytes(u.mem_read(copied_base,len(template))) == template
    return {'kernel_base':hex(base),'copied_template_base':hex(copied_base),'ip':hex(ip),
            'irql':irql,'flags':hex(flags),'registers_stack_flags_preserved':True,'mdl_api_calls':0,
            'mm_is_address_valid_modeled':True}


def main():
    source = RUN/'pe-normalized/nt486krn.exe'
    raw = source.read_bytes()
    assert sha256(raw) == '384a0900a5070a9e4555b1ebbf1d30a01c94573d38894f7a965574c7f707f89f'
    pe = pefile.PE(data=raw)
    native = pefile.PE(str(original.KERNEL))
    start, end, site = 0x486cb, 0x488e7, 0x48757
    before = pe.get_data(start,end-start)
    baseline = native.get_data(start,end-start)
    assert native.get_data(site,8) == bytes.fromhex('0f312b86d81b0000')
    assert pe.get_data(site,8) == bytes.fromhex('e9f04a3600909090')
    assert all(a == b or site-start <= i < site-start+8 for i,(a,b) in enumerate(zip(before,baseline)))
    displacement = struct.unpack('<i',pe.get_data(site+1,4))[0]
    copied_base = 0x806f5a50
    reproduced = (copied_base+site-start+5+displacement)&0xffffffff
    assert reproduced == 0x80a5a5d1
    fixed = bytearray(raw)
    offset = pe.get_offset_from_rva(site)
    fixed[offset:offset+8] = native.get_data(site,8)
    check_offset = pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    struct.pack_into('<I',fixed,check_offset,0)
    check_pe = pefile.PE(data=bytes(fixed))
    struct.pack_into('<I',fixed,check_offset,check_pe.generate_checksum())
    fixed = bytes(fixed)
    result = pefile.PE(data=fixed)
    assert result.get_data(start,end-start) == baseline
    assert native_file_checksum(fixed)[0] == native_file_checksum(fixed)[1]
    destination = RUN/'nt486krn.interrupt-template-r4.exe'
    destination.write_bytes(fixed)

    # Execute the actual Vista KiTrap06 -> global bridge -> IRETD path at
    # the copied ISR address. Hardware #UD stack entry and HAL QPC are modeled.
    import test_ud7 as test
    test.t.SOURCE = fixed
    test.t.kernel_image.cache_clear()
    previous_machine = test.machine
    cases = []
    copied_cases = []
    for irql in [0,2,14,31]:
        def machine(base,*args,**kwargs):
            u = previous_machine(base,*args,**kwargs)
            u.mem_write(test.t.KPCR+0x24,bytes([irql]))
            return u
        test.machine = machine
        for base in [0x400000,0x89c52000]:
            for flags in [0x2,0x46,0x202,0x246]:
                row = test.cpu_case(base,True,bytes.fromhex('0f31'),0x12345678,flags)
                row['irql'] = irql
                cases.append(row)
                copied_cases.append(copied_case(test,base,irql,flags,copied_base,baseline,site-start))
    report = {'generated_utc':utc_now(),'status':'isolated_tests_pass',
        'source':str(source),'source_sha256':sha256(raw),'destination':str(destination),
        'sha256':sha256(fixed),'bytes':len(fixed),'restored_rva':hex(site),
        'restored_bytes':native.get_data(site,8).hex(),'template_rva':hex(start),
        'template_bytes':end-start,'whole_template_matches_original':True,
        'copied_template_base':hex(copied_base),'bad_target_reproduced':hex(reproduced),
        'runtime_trap_eip':hex(copied_base+site-start),
        'native_ud_cases':cases,'copied_template_ud_cases':copied_cases,'qpc_and_hardware_transition_modeled':True,
        'physical_irq_delivery_validated':False,'runtime_boot_validated':False}
    (RUN/'interrupt-template-r4.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps({k:report[k] for k in ['status','destination','sha256','bad_target_reproduced']}))
    print('Native #UD/IRETD cases:',len(cases))


if __name__ == '__main__': main()
