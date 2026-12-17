"""Machine-code adapters versus each retained static Vista instruction encoding.

Uses known register values, not a Vista trap frame. No CPL3 execution bridge.
"""
import json
import struct
from common import *
import cx8_sites as sites
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32
from unicorn.x86_const import *

CODE, DATA, STACK, STOP = 0x100000, 0x200000, 0x300000, 0x100f00
REGISTERS = {'eax': UC_X86_REG_EAX, 'ebx': UC_X86_REG_EBX, 'ecx': UC_X86_REG_ECX,
             'edx': UC_X86_REG_EDX, 'esi': UC_X86_REG_ESI, 'edi': UC_X86_REG_EDI, 'ebp': UC_X86_REG_EBP}


def execute(code, model, pointer, match, flags):
    u = Uc(UC_ARCH_X86, UC_MODE_32)
    u.ctl_set_cpu_model(model)
    for address in [CODE, DATA, STACK]: u.mem_map(address, 4096)
    values = {'eax': 0x33334444 ^ int(not match), 'edx': 0x11112222,
              'ebx': 0xccccdddd, 'ecx': 0xaaaabbbb,
              'esi': DATA+0x80, 'edi': DATA+0x180, 'ebp': DATA+0x280}
    for name, reg in REGISTERS.items(): u.reg_write(reg, values[name])
    for offset in [0x80, 0x180, 0x280]:
        u.mem_write(DATA+offset, struct.pack('<Q', 0x1111222233334444))
    expected_data = bytearray(u.mem_read(DATA, 4096))
    if match:
        struct.pack_into('<Q', expected_data, pointer-DATA, 0xaaaabbbbccccdddd)
    u.mem_write(CODE, code)
    u.mem_write(STACK+0x800, struct.pack('<I', STOP))
    u.reg_write(UC_X86_REG_ESP, STACK+0x800)
    u.reg_write(UC_X86_REG_EFLAGS, flags)
    u.emu_start(CODE, STOP, count=100)
    assert u.reg_read(UC_X86_REG_EIP) == STOP
    assert bytes(u.mem_read(DATA, 4096)) == bytes(expected_data), 'Wrong effective address or collateral write'
    return {'registers': {name: u.reg_read(reg) for name, reg in REGISTERS.items()},
            'flags': u.reg_read(UC_X86_REG_EFLAGS), 'esp': u.reg_read(UC_X86_REG_ESP),
            'data': bytes(u.mem_read(DATA, 4096)).hex()}


def main():
    known = sites.sites()
    probe_regs = {'esi': DATA+0x80, 'edi': DATA+0x180, 'ebp': DATA+0x280}
    executions, decoder_positives = 0, 0
    for rva, info in known.items():
        instruction = bytes.fromhex(info['bytes'])
        decoded = sites.decode_site(sites.lfh_candidate.SOURCE_SHA256, rva, instruction, probe_regs, known)
        assert decoded['pointer'] == probe_regs[info['operand_register']]
        assert decoded['instruction_length'] == len(instruction) and decoded['lock_prefix']
        decoder_positives += 1
        for match in [True, False]:
            for flags in [0x202, 0xed7]:
                native = execute(instruction+b'\xc3', UC_CPU_X86_PENTIUM, decoded['pointer'], match, flags)
                adapted = execute(sites.wrapper(info['operand_register']), UC_CPU_X86_486,
                                  decoded['pointer'], match, flags)
                assert native == adapted, (hex(rva), info, match, flags)
                executions += 1
    rva, info = next(iter(known.items()))
    raw = bytes.fromhex(info['bytes'])
    negative_cases = [('0'*64, rva, raw, probe_regs),
                      (sites.lfh_candidate.SOURCE_SHA256, 0x12345678, raw, probe_regs),
                      (sites.lfh_candidate.SOURCE_SHA256, rva, raw[1:], probe_regs),
                      (sites.lfh_candidate.SOURCE_SHA256, rva, b'\x66'+raw, probe_regs),
                      (sites.lfh_candidate.SOURCE_SHA256, rva, raw[:-1], probe_regs),
                      (sites.lfh_candidate.SOURCE_SHA256, rva, raw, {})]
    for args in negative_cases:
        try: sites.decode_site(*args, known)
        except ValueError: pass
        else: raise AssertionError('Unknown source/site/encoding/register was admitted')
    report = {'generated_utc': utc_now(), 'status': 'pass', 'static_sites_checked': len(known),
        'native_adapter_differential_cases': executions, 'decoder_positive_cases': decoder_positives,
        'decoder_negative_cases': len(negative_cases), 'register_values_distinct': True,
        'actual_vista_trap_frames_used': False, 'cpl3_to_kernel_bridge_implemented': False,
        'scope': 'Pinned static instruction bytes, exact bounded operands, resident-memory CPL0 adapters only.'}
    write_json('pruebas-cx8-sitios.json', report)
    print(json.dumps({k: report[k] for k in ['status', 'static_sites_checked',
        'native_adapter_differential_cases', 'decoder_positive_cases', 'decoder_negative_cases']}))


if __name__ == '__main__':
    main()
