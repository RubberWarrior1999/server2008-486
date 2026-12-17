"""Bounded paired-PIT decoding tolerant of one counter tick of phase skew."""
from pathlib import Path
import json
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import PLAN, REPORTS, sha256, utc_now
from pe_stage4 import Overlay
from build_stage5 import ensure_header_slots
from vista_cx8_bridge import Code
import pit_dual7 as dual
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UcError
from unicorn.x86_const import *

RUN = PLAN / 'ejecuciones/20261128-I486-advanced-first'


def emit(code):
    code.label('phase_tolerant_crt')
    # Locals hold delta0, delta2, tag, modulus and best candidate.
    code.emit('9c5351565755 83ec14 89042489542404894c2408')
    code.emit('83f904')
    code.branch('0f84', 'hal_modulus')
    code.emit('83f902')
    code.branch('0f84', 'bios_modulus')
    code.emit('83f903')
    code.branch('0f85', 'clock_invalid')
    code.label('bios_modulus')
    code.emit('c744240c00000100')
    code.branch('e9', 'central')
    code.label('hal_modulus')
    code.emit('c744240cad2e0000')
    code.label('central')
    code.branch('e8', 'crt')
    code.emit('89442410 8b0424 85c0')
    code.branch('0f85', 'minus_one')
    code.emit('8b44240c')
    code.label('minus_one')
    code.emit('48 8b5424048b4c2408')
    code.branch('e8', 'crt')
    code.emit('3b442410')
    code.branch('0f83', 'plus_one')
    code.emit('89442410')
    code.label('plus_one')
    code.emit('8b0424403b44240c')
    code.branch('0f82', 'plus_ready')
    code.emit('31c0')
    code.label('plus_ready')
    code.emit('8b5424048b4c2408')
    code.branch('e8', 'crt')
    code.emit('3b442410')
    code.branch('0f82', 'minimum_ready')
    code.emit('8b442410')
    code.label('minimum_ready')
    code.emit('837c240804')
    code.branch('0f85', 'bios_bound')
    code.emit('3d' + struct.pack('<I', 80 * dual.HZ).hex())
    code.branch('e9', 'check_bound')
    code.label('bios_bound')
    code.emit('3d' + struct.pack('<I', 200 * dual.HZ).hex())
    code.label('check_bound')
    code.branch('0f83', 'clock_invalid')
    code.emit('31d2 83c4145d5f5e595b9dc3')
    dual.emit_crt(code)
    code.label('clock_invalid')
    code.emit('0f0b')


def run_native(payload, entry, delta0, delta2, tag):
    machine = Uc(UC_ARCH_X86, UC_MODE_32)
    machine.mem_map(0x100000, 0x10000)
    machine.mem_write(0x100000, payload)
    machine.mem_map(0x200000, 0x10000)
    machine.mem_map(0x300000, 0x1000)
    machine.mem_write(0x208000, struct.pack('<I', 0x300000))
    sentinels = {UC_X86_REG_EBX: 0x12345678, UC_X86_REG_ESI: 0x76543210,
                 UC_X86_REG_EDI: 0xabcdef01, UC_X86_REG_EBP: 0x87654321}
    for reg, value in sentinels.items():
        machine.reg_write(reg, value)
    machine.reg_write(UC_X86_REG_EAX, delta0)
    machine.reg_write(UC_X86_REG_EDX, delta2)
    machine.reg_write(UC_X86_REG_ECX, tag)
    machine.reg_write(UC_X86_REG_ESP, 0x208000)
    machine.reg_write(UC_X86_REG_EFLAGS, 0x246)
    machine.emu_start(entry, 0x300000, count=10000)
    assert machine.reg_read(UC_X86_REG_EIP) == 0x300000
    assert machine.reg_read(UC_X86_REG_ESP) == 0x208004
    assert machine.reg_read(UC_X86_REG_ECX) == tag
    assert machine.reg_read(UC_X86_REG_EDX) == 0
    assert machine.reg_read(UC_X86_REG_EFLAGS) == 0x246
    for reg, value in sentinels.items():
        assert machine.reg_read(reg) == value
    return machine.reg_read(UC_X86_REG_EAX)


def test():
    code = Code(0x100000)
    emit(code)
    payload = code.finish()
    cases = 0
    for tag, modulus, bound in [(2, 65536, 200), (3, 65536, 200), (4, dual.HAL_RELOAD, 80)]:
        # Fractional reset phases produce a one-tick discrepancy between the
        # channels' elapsed counts. This was absent from the older fixtures.
        for elapsed in [0, 1, 2, 16, modulus-1, modulus, dual.P2-1, dual.P2,
                        dual.HZ, 17*dual.HZ+23, bound*dual.HZ-1]:
            for phase_error in [-1, 0, 1]:
                actual = run_native(payload, code.labels['phase_tolerant_crt'],
                                    (elapsed + phase_error) % modulus, elapsed % dual.P2, tag)
                assert actual == elapsed, (tag, elapsed, phase_error, actual)
                cases += 1
        try:
            run_native(payload, code.labels['phase_tolerant_crt'],
                       (bound*dual.HZ) % modulus, (bound*dual.HZ) % dual.P2, tag)
        except UcError:
            cases += 1
        else:
            raise AssertionError('Admitted the excluded sampling boundary')
    observed_jump = 2791364227 - 2349621629
    reproduced = run_native(payload, code.labels['crt'], observed_jump % dual.HAL_RELOAD,
                            observed_jump % dual.P2, 4)
    corrected = run_native(payload, code.labels['phase_tolerant_crt'], observed_jump % dual.HAL_RELOAD,
                           observed_jump % dual.P2, 4)
    assert reproduced == observed_jump and corrected == 16
    return {'native_cases': cases, 'observed_jump_ticks': observed_jump,
            'observed_delta0': observed_jump % dual.HAL_RELOAD,
            'observed_delta2': observed_jump % dual.P2, 'corrected_ticks': corrected,
            'abi_and_flags_preserved': True, 'sampling_limit_bios_seconds': 200,
            'sampling_limit_hal_seconds': 80,
            'contract': 'At most one relative phase tick and calls inside the reduced sampling interval. '
                        'Minimum-candidate decoding is ambiguous after the interval. '
                        'A counter cannot independently detect all missed sampling deadlines.'}


def main():
    report = test()
    source = RUN / 'pe-normalized/hal486.dll'
    raw = source.read_bytes()
    assert sha256(raw) == '0419c5f9607f43f9d9f8970627baea588803ef18303bfb5b40549868b67c6e06'
    overlay = Overlay(ensure_header_slots(raw, 1))
    code = Code(overlay.rva)
    emit(code)
    site = 0x3d2cb
    assert overlay.pe.get_data(site, 5) == bytes.fromhex('9c53565755')
    overlay.edit(site, bytes.fromhex('9c53565755'), b'\xe9' + struct.pack('<i', code.rva-site-5),
                 'bounded_one_tick_phase_tolerance')
    result = overlay.finish(code.finish(), name=b'.v486g', writable=False)
    after = pefile.PE(data=result)
    assert after.OPTIONAL_HEADER.CheckSum == after.generate_checksum()
    output = RUN / 'hal486.phase-tolerant-r3.dll'
    output.write_bytes(result)
    report.update({'generated_utc': utc_now(), 'status': 'isolated_phase_tolerance_pass',
                   'source': str(source), 'source_sha256': sha256(raw),
                   'destination': str(output), 'sha256': sha256(result), 'bytes': len(result),
                   'hook_rva': hex(site), 'code_rva': hex(code.rva), 'code_labels': code.labels,
                   'hal_watchdog_retained': True, 'runtime_boot_validated': False})
    (RUN / 'pit-phase-r3.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps(report), flush=True)


if __name__ == '__main__':
    main()
